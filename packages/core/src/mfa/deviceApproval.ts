/**
 * SecureAuth — Device Authorization Service
 *
 * Implements the admin / superadmin "device approval gate":
 *   - A user device that is NOT yet trusted (no device_keys / trusted_devices
 *     record) is BLOCKED from completing sign-in until an admin/superadmin gets a
 *     fastest prompt to approve it.
 *   - Admins can approve through MULTIPLE methods:
 *       1. push    — push notification number-matching challenge (2 min TTL, fastest — one tap on the admin device)
 *       2. totp    — time-based one-time code from the admin authenticator app
 *       3. email_otp — one-time code delivered to the admin's email
 *   - The user device polls the challenge status and proceeds once approved.
 *
 * Flow:
 *   POST /api/sessions/device-approval            (admin)  → issue challenge (or auto-approve if trusted)
 *   GET  /api/sessions/device-approval/pending   (admin)  → list pending approvals
 *   GET  /api/sessions/device-approval/:id       (auth)   → device polls status
 *   POST /api/sessions/device-approval/:id/approve (admin) → admin decides (push | totp | email_otp)
 *   POST /api/sessions/device-approval/:id/deny   (admin) → admin denies
 *   POST /api/sessions/push-challenge/:id/respond (auth)   → admin push decision propagates to device approval
 */
import * as crypto from 'node:crypto';
import nodemailer from 'nodemailer';
import { query } from '../database/pool.js';
import { issuePushChallenge } from './hotp.js';
import { verifyTotp, decryptTotpSecret } from './totp.js';
import { pushToAdmins, pushToDevice, signDeviceChannel } from '../ws/server.js';

export type DeviceApprovalMethod = 'push' | 'totp' | 'email_otp';
export type DeviceApprovalStatus = 'pending' | 'approved' | 'denied';

export interface DeviceApprovalChallenge {
  id: string;
  userId: string;
  deviceId: string;
  action: string;
  status: DeviceApprovalStatus;
  method: DeviceApprovalMethod | null;
  number: number | null;      // push: 2-digit number (01–99) — fastest approval path
  pushChallengeId: string | null;
  codeHash: string | null;    // email_otp: sha256(code) — totp: verified live
  channelSig: string;         // HMAC channel signature for the device's /ws subscription
  expiresAt: number;           // epoch ms
  createdAt: number;
  decidedAt: number | null;
}

const DEVICE_APPROVAL_TTL_MS = 120_000; // 2 min — fastest possible approval window
const challenges = new Map<string, DeviceApprovalChallenge>();
const pushToDeviceApproval = new Map<string, string>(); // pushChallengeId -> deviceApprovalId

export function deviceApprovalId(): string {
  return crypto.randomBytes(16).toString('hex');
}

// ── Trusted device checks ─────────────────────────────────────

/** Is this user+device pair already trusted? (device_keys or trusted_devices) */
export async function isDeviceTrusted(userId: string, deviceId: string): Promise<boolean> {
  const keys = await query<{ id: string }>(
    `SELECT id FROM device_keys WHERE user_id = $1 AND device_id = $2 AND revoked_at IS NULL`,
    [userId, deviceId],
  );
  if (keys.length > 0) return true;

  const trusted = await query<{ id: string }>(
    `SELECT id FROM trusted_devices WHERE user_id = $1 AND device_id = $2 AND revoked_at IS NULL`,
    [userId, deviceId],
  );
  if (trusted.length > 0) return true;

  // Admin devices are tracked via admin_devices (device_hash = sha256(device))
  const hash = crypto.createHash('sha256').update(`secureauth-device:${deviceId}`).digest('hex');
  const adminDevices = await query<{ id: string }>(
    `SELECT id FROM admin_devices WHERE device_hash = $1 AND revoked_at IS NULL`,
    [hash],
  );
  if (adminDevices.length > 0) return true;

  return false;
}

// ── Issue ─────────────────────────────────────────────────────

export async function issueDeviceApproval(params: {
  userId: string;
  deviceId: string;
  action?: string;
  methods?: DeviceApprovalMethod[];
}): Promise<{ autoApproved: true } | { challenge: DeviceApprovalChallenge }> {
  const userId = params.userId;
  const deviceId = params.deviceId;
  const action = params.action ?? 'device_authorization';
  const methods = (params.methods ?? ['push']).filter((m) => m === 'push' || m === 'totp' || m === 'email_otp');

  if (await isDeviceTrusted(userId, deviceId)) {
    return { autoApproved: true };
  }

  const id = deviceApprovalId();
  const number = 1 + crypto.randomInt(99); // 01–99
  const method: DeviceApprovalMethod = methods.includes('totp') || methods.includes('email_otp') ? (methods[0] ?? 'push') : 'push';

  let pushChallengeId: string | null = null;
  if (methods.includes('push')) {
    const push = issuePushChallenge({ userId, action, deviceToken: deviceId });
    pushChallengeId = push.challengeId;
    pushToDeviceApproval.set(push.challengeId, id);
  }

  const challenge: DeviceApprovalChallenge = {
    id,
    userId,
    deviceId,
    action,
    status: 'pending',
    method,
    number,
    pushChallengeId,
    codeHash: null,
    channelSig: signDeviceChannel(deviceId, id),
    expiresAt: Date.now() + DEVICE_APPROVAL_TTL_MS,
    createdAt: Date.now(),
    decidedAt: null,
  };

  if (method === 'email_otp') {
    // Generate + persist hashed code for the admin/device-owner email OTP step
    const code = Math.floor(100000 + Math.random() * 900000).toString();
    challenge.codeHash = crypto.createHash('sha256').update(code).digest('hex');
    const users = await query<{ primary_email: string | null }>(
      `SELECT primary_email FROM users WHERE id = $1`,
      [userId],
    );
    const email = users[0]?.primary_email;
    if (email) { await deliverEmailOtp(email, code); }
  }

  challenges.set(id, challenge);

  // Instant push to every connected admin console (Electron / extension / web)
  // so the fastest approval path never has to wait for a poll cycle.
  pushToAdmins({
    type: 'device_approval_new',
    challengeId: challenge.id,
    userId: challenge.userId,
    deviceId: challenge.deviceId,
    action: challenge.action,
    method: challenge.method ?? 'push',
    number: challenge.number ?? 0,
    expiresAt: challenge.expiresAt,
    pushChannelSig: challenge.channelSig,
  });

  return { challenge };
}

/** Broadcast a resolved decision to admins and to the waiting device channel. */
function notifyResolved(c: DeviceApprovalChallenge): void {
  const frame = {
    type: 'device_approval_resolved',
    challengeId: c.id,
    userId: c.userId,
    deviceId: c.deviceId,
    status: c.status,
    method: c.method,
  };
  pushToAdmins(frame);
  pushToDevice(c.deviceId, frame);
}

async function deliverEmailOtp(email: string, code: string): Promise<void> {
  const host = process.env['SMTP_HOST'];
  if (!host) {
    console.info(`[SecureAuth DeviceApproval] Email OTP for ${email}: ${code}`);
    return;
  }
  const transport = nodemailer.createTransport({
    host,
    port: Number(process.env['SMTP_PORT'] ?? 587),
    secure: process.env['SMTP_SECURE'] === 'true',
    auth: process.env['SMTP_USER'] ? { user: process.env['SMTP_USER'], pass: process.env['SMTP_PASS'] } : undefined,
  });
  await transport.sendMail({
    from: process.env['SMTP_FROM'] ?? 'SecureAuth <noreply@secureauth.local>',
    to: email,
    subject: 'SecureAuth — device approval code',
    text: `Your SecureAuth device approval code is: ${code}\nExpires in 2 minutes.`,
  });
}

export function getDeviceApproval(id: string): DeviceApprovalChallenge | null {
  const c = challenges.get(id);
  if (!c) return null;
  if (Date.now() > c.expiresAt) { challenges.delete(id); return null; }
  return c;
}

export function listPendingDeviceApprovals(): DeviceApprovalChallenge[] {
  const now = Date.now();
  const pending: DeviceApprovalChallenge[] = [];
  for (const c of challenges.values()) {
    if (c.status !== 'pending') continue;
    if (now > c.expiresAt) { challenges.delete(c.id); continue; }
    pending.push(c);
  }
  return pending.sort((a, b) => b.createdAt - a.createdAt);
}

// ── Push decision propagation ──────────────────────────────────

/** Called when the admin's trusted device approves the linked push challenge */
export function markApprovedByPush(pushChallengeId: string): DeviceApprovalChallenge | null {
  const deviceApprovalIdValue = pushToDeviceApproval.get(pushChallengeId);
  if (!deviceApprovalIdValue) return null;
  const c = challenges.get(deviceApprovalIdValue);
  if (c && c.status === 'pending') {
    c.status = 'approved';
    c.method = 'push';
    c.decidedAt = Date.now();
    notifyResolved(c);
  }
  return c ?? null;
}

// ── Admin decision (totp | email_otp | push) ───────────────────

export async function decideDeviceApproval(
  challengeId: string,
  actor: { userId: string; method: DeviceApprovalMethod; totpCode?: string; emailOtp?: string },
): Promise<{ approved: boolean; reason?: string }> {
  const c = challenges.get(challengeId);
  if (!c) return { approved: false, reason: 'challenge_not_found' };
  if (c.status !== 'pending') return { approved: false, reason: 'challenge_already_decided' };
  if (Date.now() > c.expiresAt) { challenges.delete(challengeId); return { approved: false, reason: 'challenge_expired' }; }

  let approved = false;

  if (actor.method === 'push') {
    // Admin approved through their trusted push device
    c.status = 'approved';
    c.method = 'push';
    c.decidedAt = Date.now();
    approved = true;
    notifyResolved(c);
    return { approved };
  }

  if (actor.method === 'totp') {
    if (!actor.totpCode) return { approved: false, reason: 'totp_code_required' };
    const secret = await decryptTotpSecretForUser(actor.userId);
    const ok = secret ? verifyTotp(actor.totpCode, secret, actor.userId) : false;
    if (!ok) return { approved: false, reason: 'invalid_totp' };
    c.status = 'approved';
    c.method = 'totp';
    c.decidedAt = Date.now();
    approved = true;
    notifyResolved(c);
    return { approved };
  }

  if (actor.method === 'email_otp') {
    if (!actor.emailOtp || !c.codeHash) return { approved: false, reason: 'email_otp_required' };
    const submittedHash = crypto.createHash('sha256').update(actor.emailOtp).digest('hex');
    const ok = submittedHash.length === c.codeHash!.length
      && crypto.timingSafeEqual(Buffer.from(submittedHash), Buffer.from(c.codeHash!));
    if (!ok) return { approved: false, reason: 'invalid_email_otp' };
    c.status = 'approved';
    c.method = 'email_otp';
    c.decidedAt = Date.now();
    approved = true;
    notifyResolved(c);
    return { approved };
  }

  return { approved: false, reason: 'method_not_supported' };
}

async function decryptTotpSecretForUser(userId: string): Promise<string | null> {
  const rows = await query<{ totp_secret: string | null }>(
    `SELECT totp_secret FROM mfa_factors WHERE user_id = $1 AND type = 'Totp'`,
    [userId],
  );
  const row = rows[0];
  if (!row?.totp_secret) return null;
  try { return decryptTotpSecret(row.totp_secret); } catch { return null; }
}

export async function denyDeviceApproval(challengeId: string): Promise<{ denied: boolean }> {
  const c = challenges.get(challengeId);
  if (!c) return { denied: false };
  c.status = 'denied';
  c.decidedAt = Date.now();
  notifyResolved(c);
  return { denied: true };
}
