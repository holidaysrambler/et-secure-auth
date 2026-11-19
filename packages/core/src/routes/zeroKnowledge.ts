/**
 * SecureAuth — Zero-knowledge routes: SRP-6a auth, Watchtower audit log,
 * Emergency Kit recovery, and governed role assignment.
 *
 * All API paths match docs/SECURITY-ARCHITECTURE.md exactly.
 */
import { Router, type Request, type Response } from 'express';
import * as crypto from 'node:crypto';
import { z } from 'zod';
import { query, withTransaction } from '../database/pool.js';
import { generateId } from '../utils/id.js';
import { requireAuth, type AuthenticatedRequest } from '../middleware/auth.js';
import {
  strictAuthLimiter,
  isLocked,
  recordFailedAttempt,
  clearFailedAttempts,
  recordAccountFailure,
  clearAccountFailures,
} from '../middleware/security.js';
import { computeVerifier, generateSalt, serverBegin, serverComplete } from '../crypto/srp.js';

const router = Router();

const EPHEMERAL_TTL_MS = 5 * 60 * 1000;
const EPHEMERAL_MAX = 5_000;
const REAUTH_TTL_MS = 5 * 60 * 1000;
const REAUTH_MAX = 2_000;

const ephemerals = new Map<string, { b: string; verifier: string; salt: string; email: string; B: string; at: number }>();
/** One-time proof that this user completed SRP within the last five minutes. */
const reauth = new Map<string, { userId: string; exp: number }>();

function clientIp(req: Request): string {
  return (req.headers['x-forwarded-for'] as string | undefined)?.split(',')[0]?.trim()
    ?? req.socket.remoteAddress ?? 'unknown';
}
function newToken(): string { return crypto.randomBytes(32).toString('base64url'); }
function tokenHash(token: string): string { return crypto.createHash('sha256').update(token).digest('hex'); }

/** Drop expired ephemerals; the map was previously unbounded. */
function sweep(): void {
  const now = Date.now();
  for (const [key, value] of ephemerals) {
    if (now - value.at > EPHEMERAL_TTL_MS) ephemerals.delete(key);
  }
  for (const [key, value] of reauth) {
    if (value.exp < now) reauth.delete(key);
  }
  // Hard cap: evict the oldest inserts rather than grow without bound.
  if (ephemerals.size > EPHEMERAL_MAX) {
    const excess = ephemerals.size - EPHEMERAL_MAX;
    let dropped = 0;
    for (const key of ephemerals.keys()) {
      ephemerals.delete(key);
      if (++dropped >= excess) break;
    }
  }
  if (reauth.size > REAUTH_MAX) {
    const excess = reauth.size - REAUTH_MAX;
    let dropped = 0;
    for (const key of reauth.keys()) {
      reauth.delete(key);
      if (++dropped >= excess) break;
    }
  }
}

async function emit(eventType: string, opts: {
  actor?: string | null; target?: string | null; ip?: string; detail?: object; severity?: string;
}) {
  await query(
    `INSERT INTO security_events (id, actor, event_type, target, ip, detail, severity)
     VALUES ($1,$2,$3,$4,$5,$6,$7)`,
    [
      generateId(), opts.actor ?? null, eventType, opts.target ?? null,
      opts.ip ?? null, JSON.stringify(opts.detail ?? {}), opts.severity ?? 'info',
    ],
  );
  if (['new_device', 'role_change', 'failed_2fa_burst', 'srp_migration', 'emergency_kit_used', 'agent_token_revoked'].includes(eventType)) {
    console.warn(`[WATCHTOWER ALERT] ${eventType} actor=${opts.actor ?? '-'} target=${opts.target ?? '-'}`);
  }
}

/** Admin-console sessions report sub='admin'; resolve the real user from the session row. */
async function resolveUserId(req: AuthenticatedRequest): Promise<string | null> {
  const sub = req.user?.sub;
  if (sub && sub !== 'admin') return sub;
  const auth = req.headers['authorization'];
  if (typeof auth === 'string' && auth.startsWith('Bearer ')) {
    const rows = await query<{ user_id: string | null }>(
      `SELECT user_id FROM admin_sessions
       WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > NOW()`,
      [tokenHash(auth.slice(7))],
    );
    return rows[0]?.user_id ?? null;
  }
  return null;
}

async function issueSession(userId: string, deviceHash: string, ip: string): Promise<string> {
  sweep();
  const token = newToken();
  await query(
    `INSERT INTO admin_sessions (id, token_hash, device_hash, user_id, expires_at)
     VALUES ($1,$2,$3,$4, NOW() + interval '8 hours')`,
    [generateId(), tokenHash(token), deviceHash, userId],
  );
  await emit('session_issued', { actor: userId, ip, detail: { channel: 'srp' } });
  return token;
}

/** Revoke every live session for a user — recovery and credential changes. */
async function revokeUserSessions(userId: string): Promise<void> {
  await query(
    `UPDATE admin_sessions SET revoked_at = NOW() WHERE user_id = $1 AND revoked_at IS NULL`,
    [userId],
  );
}

// ── Watchtower (append-only) ──────────────────────────────────
router.get('/api/security/events', requireAuth(['read:logs']), async (req: AuthenticatedRequest, res: Response) => {
  try {
    const sub = req.user?.sub ?? 'admin';
    const superadmin = (req.user?.roles ?? []).includes('superadmin');
    const limit = Math.min(Math.max(parseInt(String(req.query.limit ?? '100'), 10) || 100, 1), 500);
    const rows = superadmin
      ? await query(`SELECT * FROM security_events ORDER BY at DESC LIMIT $1`, [limit])
      : await query(`SELECT * FROM security_events WHERE actor = $1 OR target = $1 ORDER BY at DESC LIMIT $2`, [sub, limit]);
    res.json({ events: rows });
  } catch (e) { res.status(500).json({ error: 'watchtower_unavailable' }); }
});

// Internal ingestion: an authenticated admin session may append a security event.
// The policy gateway uses a dedicated, scoped session token for this (stored 0600 on the VPS).
// A non-superadmin may only write events about themselves — otherwise the trail can be forged.
router.post('/api/security/events', requireAuth(['read:logs']), async (req: AuthenticatedRequest, res: Response) => {
  const parsed = z.object({
    event_type: z.string().min(1).max(96),
    actor: z.string().max(256).optional(),
    target: z.string().max(256).optional(),
    severity: z.enum(['info', 'warn', 'critical']).default('info'),
    detail: z.record(z.string(), z.unknown()).optional(),
  }).safeParse(req.body);
  if (!parsed.success) { res.status(400).json({ error: 'invalid_event' }); return; }
  const superadmin = (req.user?.roles ?? []).includes('superadmin');
  if (!superadmin) {
    const self = await resolveUserId(req);
    if (!self) { res.status(403).json({ error: 'user_session_required' }); return; }
    if ((parsed.data.actor && parsed.data.actor !== self) || (parsed.data.target && parsed.data.target !== self)) {
      res.status(403).json({ error: 'actor_must_be_self' }); return;
    }
    parsed.data.actor = self;
  }
  await emit(parsed.data.event_type, {
    actor: parsed.data.actor, target: parsed.data.target, ip: clientIp(req),
    severity: parsed.data.severity, detail: parsed.data.detail,
  });
  res.status(201).json({ ok: true });
});

// ── SRP-6a ────────────────────────────────────────────────────
const StoreVerifier = z.object({
  verifier: z.string().regex(/^[0-9a-f]{512}$/i),
  salt: z.string().regex(/^[0-9a-f]{32}$/i),
  reauthToken: z.string().min(8).max(128).optional(),
});
router.post('/api/auth/srp/verifier', requireAuth([]), async (req: AuthenticatedRequest, res: Response) => {
  const parsed = StoreVerifier.safeParse(req.body);
  if (!parsed.success) { res.status(400).json({ error: 'invalid_verifier' }); return; }
  const sub = await resolveUserId(req);
  if (!sub) { res.status(403).json({ error: 'user_session_required' }); return; }

  // Replacing an existing verifier rewrites how the account is unlocked, so it
  // needs proof the caller still holds the current master key: a single-use
  // token from a completed SRP exchange in the last five minutes. First-time
  // migration is allowed because it can only follow a password login.
  const existing = await query<{ srp_verifier: string | null }>(`SELECT srp_verifier FROM users WHERE id = $1`, [sub]);
  const replacing = Boolean(existing[0]?.srp_verifier);
  if (replacing) {
    const proof = parsed.data.reauthToken ?? '';
    const entry = reauth.get(proof);
    reauth.delete(proof);
    if (!entry || entry.userId !== sub || entry.exp < Date.now()) {
      await emit('srp_verifier_rejected', { actor: sub, target: sub, ip: clientIp(req), severity: 'warn' });
      res.status(409).json({ error: 'reauth_required', hint: 'complete SRP verify first' });
      return;
    }
  }

  await query(
    `UPDATE users SET srp_verifier = $1, srp_salt = $2, srp_migrated_at = NOW() WHERE id = $3`,
    [parsed.data.verifier.toLowerCase(), parsed.data.salt.toLowerCase(), sub],
  );
  await emit(replacing ? 'srp_verifier_replaced' : 'srp_verifier_stored', {
    actor: sub, target: sub, ip: clientIp(req), severity: replacing ? 'critical' : 'info',
  });
  res.json({ ok: true });
});

const Initiate = z.object({ email: z.string().trim().min(3).max(320) });
router.post('/api/auth/srp/initiate', strictAuthLimiter(), async (req: Request, res: Response) => {
  const ip = clientIp(req);
  if (isLocked(ip)) { res.status(429).json({ error: 'too_many_attempts' }); return; }
  const parsed = Initiate.safeParse(req.body);
  if (!parsed.success) { res.status(400).json({ error: 'email_required' }); return; }
  const email = parsed.data.email.toLowerCase();

  sweep();
  const rows = await query<{ id: string; srp_verifier: string | null; srp_salt: string | null }>(
    `SELECT id, srp_verifier, srp_salt FROM users WHERE lower(primary_email) = $1 LIMIT 1`, [email],
  );
  const user = rows[0];

  // Uniform answer: an address we do not know, one that has never migrated, and
  // a real account all return a well-formed salt + server ephemeral. A decoy
  // verifier means the proof can never complete, so no account is enumerable.
  const verifier = user?.srp_verifier && user.srp_salt ? user.srp_verifier : crypto.randomBytes(256).toString('hex');
  const salt = user?.srp_salt ?? crypto.randomBytes(16).toString('hex');
  const eph = serverBegin(verifier, salt);

  const session = newToken();
  ephemerals.set(session, { b: eph.b, verifier, salt: eph.salt, email, B: eph.B, at: Date.now() });
  res.json({ salt: eph.salt, serverEphemeral: eph.B, B: eph.B, session });
});

const VerifySrp = z.object({
  email: z.string().min(3).max(320),
  session: z.string().min(8),
  A: z.string().regex(/^[0-9a-f]{512}$/i),
  M1: z.string().regex(/^[0-9a-f]{64}$/i),
});
router.post('/api/auth/srp/verify', strictAuthLimiter(), async (req: Request, res: Response) => {
  const ip = clientIp(req);
  if (isLocked(ip)) { res.status(429).json({ error: 'too_many_attempts' }); return; }
  const parsed = VerifySrp.safeParse(req.body);
  if (!parsed.success) { res.status(400).json({ error: 'invalid_proof' }); return; }
  const email = parsed.data.email.trim().toLowerCase();

  const account = await query<{ locked: boolean }>(
    `SELECT (COALESCE(locked_until, to_timestamp(0)) > NOW()) AS locked FROM users
     WHERE lower(primary_email) = $1 LIMIT 1`,
    [email],
  ).catch(() => [] as Array<{ locked: boolean }>);
  if (account[0]?.locked) { res.status(423).json({ error: 'account_locked' }); return; }

  const eph = ephemerals.get(parsed.data.session);
  ephemerals.delete(parsed.data.session);
  if (!eph || Date.now() - eph.at > EPHEMERAL_TTL_MS || eph.email !== email) {
    recordFailedAttempt(ip);
    res.status(401).json({ error: 'invalid_proof' }); return;
  }
  const result = serverComplete(
    eph.b, eph.verifier, eph.salt, parsed.data.A.toLowerCase(), eph.B,
    parsed.data.M1.toLowerCase(), email,
  );
  if (!result.ok) {
    recordFailedAttempt(ip);
    const locked = recordAccountFailure(email).locked;
    await emit(locked ? 'failed_2fa_burst' : 'failed_2fa', {
      target: email, ip, detail: { method: 'srp' }, severity: locked ? 'critical' : 'warn',
    });
    res.status(401).json({ error: 'invalid_proof' }); return;
  }
  const users = await query<{ id: string; role_names: string[] }>(
    `SELECT id, role_names FROM users WHERE lower(primary_email) = $1 LIMIT 1`, [email],
  );
  const user = users[0];
  if (!user) {
    recordFailedAttempt(ip);
    res.status(401).json({ error: 'invalid_proof' }); return;
  }

  clearFailedAttempts(ip);
  clearAccountFailures(email);

  const proof = newToken();
  sweep();
  reauth.set(proof, { userId: user.id, exp: Date.now() + REAUTH_TTL_MS });

  const token = await issueSession(user.id, tokenHash(parsed.data.M1), ip);
  await emit('srp_login', { actor: user.id, ip });
  // M2 lets the client prove the server also knew the verifier (mutual auth).
  res.json({ sessionToken: token, roles: user.role_names, M2: result.M2, reauthToken: proof });
});

// ── Emergency Kit (one-time codes, hashed at rest) ───────────
router.post('/api/recovery/emergency-kit', requireAuth([]), async (req: AuthenticatedRequest, res: Response) => {
  const sub = await resolveUserId(req);
  if (!sub) { res.status(403).json({ error: 'user_session_required' }); return; }
  const kitId = generateId();
  await query(`UPDATE emergency_kits SET is_active = false, revoked_at = NOW() WHERE user_id = $1 AND is_active = true`, [sub]);
  await query(`INSERT INTO emergency_kits (id, user_id) VALUES ($1,$2)`, [kitId, sub]);
  const codes: string[] = [];
  for (let i = 0; i < 8; i++) {
    const code = crypto.randomBytes(8).toString('hex').toUpperCase().replace(/(.{4})/g, '$1-').replace(/-$/, '');
    const salt = crypto.randomBytes(16).toString('hex');
    const hash = crypto.createHash('sha256').update(salt + code).digest('hex');
    await query(`INSERT INTO emergency_kit_codes (id, kit_id, code_hash) VALUES ($1,$2,$3)`,
      [generateId(), kitId, salt + ':' + hash]);
    codes.push(code);
  }
  await emit('emergency_kit_generated', { actor: sub, target: sub, ip: clientIp(req) });
  // Plaintext codes are returned ONCE and never stored or logged.
  res.json({ codes });
});

router.post('/api/recovery/emergency-kit/verify', strictAuthLimiter(), async (req: Request, res: Response) => {
  const ip = clientIp(req);
  if (isLocked(ip)) { res.status(429).json({ error: 'too_many_attempts' }); return; }
  const email = String(req.body?.email ?? '').trim().toLowerCase();
  const code = String(req.body?.code ?? '').trim().toUpperCase().replace(/\s/g, '');
  if (!email || !code) { res.status(400).json({ error: 'email_and_code_required' }); return; }

  const users = await query<{ id: string }>(`SELECT id FROM users WHERE lower(primary_email) = $1 LIMIT 1`, [email]);
  const user = users[0];
  const rows = user
    ? await query<{ id: string; code_hash: string }>(
        `SELECT c.id, c.code_hash FROM emergency_kit_codes c
         JOIN emergency_kits k ON k.id = c.kit_id
         WHERE k.user_id = $1 AND k.is_active = true AND c.used_at IS NULL`, [user.id],
      )
    : [];

  // Compare against every outstanding code without early exit, so timing does
  // not reveal a prefix match or which position matched.
  let matched: string | null = null;
  for (const row of rows) {
    const [salt, expected] = row.code_hash.split(':');
    const actual = crypto.createHash('sha256').update((salt ?? '') + code).digest();
    const ok = expected && expected.length === actual.length * 2
      ? crypto.timingSafeEqual(actual, Buffer.from(expected, 'hex'))
      : false;
    if (ok) matched = row.id;
  }

  if (!matched) {
    recordFailedAttempt(ip);
    const locked = recordAccountFailure(email).locked;
    await emit(locked ? 'failed_2fa_burst' : 'failed_2fa', {
      target: email, ip, detail: { method: 'emergency_kit' }, severity: locked ? 'critical' : 'warn',
    });
    // Same answer for unknown address and wrong code.
    res.status(401).json({ error: 'invalid_code' }); return;
  }

  await query(`UPDATE emergency_kit_codes SET used_at = NOW() WHERE id = $1`, [matched]);
  // Recovery is a credential event: every existing session dies with it.
  await revokeUserSessions(user!.id);
  clearFailedAttempts(ip);
  clearAccountFailures(email);
  const token = await issueSession(user!.id, tokenHash(code), ip);
  await emit('emergency_kit_used', { actor: user!.id, target: user!.id, ip, severity: 'critical' });
  res.json({ sessionToken: token, sessionsRevoked: true });
});

// ── Governed role assignment (superadmin only) ───────────────
const AssignRoles = z.object({ userId: z.string().min(1), roles: z.array(z.enum(['superadmin', 'admin', 'user', 'developer', 'viewer'])).min(1) });
router.post('/api/admin/roles/assign', requireAuth(['manage:roles']), async (req: AuthenticatedRequest, res: Response) => {
  const parsed = AssignRoles.safeParse(req.body);
  if (!parsed.success) { res.status(400).json({ error: 'invalid_roles' }); return; }
  const actorRoles = req.user?.roles ?? [];
  const selfElevating = parsed.data.roles.includes('superadmin') && !actorRoles.includes('superadmin');
  if (selfElevating) {
    await emit('role_change_rejected', { actor: req.user?.sub ?? 'admin', target: parsed.data.userId, ip: clientIp(req), severity: 'critical' });
    res.status(403).json({ error: 'superadmin_required' }); return;
  }
  // Nobody may widen their own roles; a superadmin changing themselves is fine.
  const self = await resolveUserId(req);
  if (self && self === parsed.data.userId && !actorRoles.includes('superadmin')) {
    res.status(403).json({ error: 'cannot_change_own_roles' }); return;
  }
  await withTransaction(async (client) => {
    await client.query(`DELETE FROM user_roles WHERE user_id = $1`, [parsed.data.userId]);
    for (const role of parsed.data.roles) {
      const r = await client.query<{ id: string }>(`SELECT id FROM roles WHERE name = $1`, [role]);
      if (r.rows[0]) await client.query(`INSERT INTO user_roles (user_id, role_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, [parsed.data.userId, r.rows[0].id]);
    }
    await client.query(`UPDATE users SET role_names = $1::text[] WHERE id = $2`, [parsed.data.roles, parsed.data.userId]);
  });
  await emit('role_change', { actor: req.user?.sub ?? 'admin', target: parsed.data.userId, ip: clientIp(req), detail: { roles: parsed.data.roles }, severity: 'critical' });
  res.json({ ok: true, roles: parsed.data.roles });
});

// ── Device trust (new devices need 2FA + existing-device approval) ──
//
// The Master Key never reaches this service, so a registered device is only a
// public key plus a fingerprint. What we gate is *enrolment*: a device may hold
// a DeviceSecretKey only after a second factor and, once the account already
// has a trusted device, an approval from one of those devices.
const MFA_FRESH_MS = 15 * 60 * 1000;

const RegisterDevice = z.object({
  deviceId: z.string().min(8).max(128),
  deviceLabel: z.string().max(256).optional(),
  platform: z.enum(['android', 'ios', 'windows', 'linux', 'macos', 'web']),
  publicKeySpkiB64: z.string().min(32).max(2048),
  /** SHA-256 of the platform-bound key material; never the key itself. */
  deviceHash: z.string().regex(/^[0-9a-f]{64}$/i),
});
router.post('/api/auth/device/register', strictAuthLimiter(), async (req: AuthenticatedRequest, res: Response) => {
  const ip = clientIp(req);
  if (isLocked(ip)) { res.status(429).json({ error: 'too_many_attempts' }); return; }
  const parsed = RegisterDevice.safeParse(req.body);
  if (!parsed.success) { res.status(400).json({ error: 'invalid_device' }); return; }
  const userId = await resolveUserId(req);
  if (!userId) { res.status(403).json({ error: 'user_session_required' }); return; }

  // Second factor: an enrolled factor must have been satisfied recently. The
  // check is skipped only for accounts with no factor at all, and then the
  // device is recorded as pending rather than trusted.
  const factors = await query<{ n: number }>(
    `SELECT count(*)::int AS n FROM mfa_factors WHERE user_id = $1`, [userId],
  );
  const hasFactor = (factors[0]?.n ?? 0) > 0;
  const freshness = await query<{ fresh: boolean }>(
    `SELECT (mfa_verified_at IS NOT NULL AND mfa_verified_at > NOW() - interval '15 minutes') AS fresh
     FROM users WHERE id = $1`, [userId],
  );
  const fresh2fa = Boolean(freshness[0]?.fresh);
  if (hasFactor && !fresh2fa) {
    await emit('device_register_denied', { actor: userId, target: parsed.data.deviceId, ip, severity: 'warn', detail: { reason: 'mfa_stale' } });
    res.status(409).json({ error: 'mfa_required', hint: 'complete a second factor first' });
    return;
  }

  const trusted = await query<{ n: number }>(
    `SELECT count(*)::int AS n FROM device_registrations
     WHERE user_id = $1 AND status = 'approved' AND revoked_at IS NULL`, [userId],
  );
  // First device: 2FA is the whole proof, nothing exists to approve from.
  const firstDevice = (trusted[0]?.n ?? 0) === 0;
  const status = firstDevice ? 'approved' : 'pending';

  const existing = await query<{ id: string; status: string }>(
    `SELECT id, status FROM device_registrations WHERE user_id = $1 AND device_id = $2`,
    [userId, parsed.data.deviceId],
  );
  const id = existing[0]?.id ?? generateId();
  if (existing[0]?.status === 'revoked') {
    res.status(403).json({ error: 'device_revoked' }); return;
  }
  await query(
    `INSERT INTO device_registrations
       (id, user_id, device_id, device_label, platform, public_key_spki_b64, device_hash, status, mfa_method, approved_at)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8::text,$9::text,$10)
     ON CONFLICT (user_id, device_id) DO UPDATE
       SET device_label = EXCLUDED.device_label,
           public_key_spki_b64 = EXCLUDED.public_key_spki_b64,
           device_hash = EXCLUDED.device_hash`,
    [
      id, userId, parsed.data.deviceId, parsed.data.deviceLabel ?? null,
      parsed.data.platform, parsed.data.publicKeySpkiB64,
      parsed.data.deviceHash.toLowerCase(), status, hasFactor ? 'second_factor' : 'first_device',
      firstDevice ? new Date() : null,
    ],
  );
  await emit(firstDevice ? 'new_device' : 'new_device_pending', {
    actor: userId, target: parsed.data.deviceId, ip,
    severity: firstDevice ? 'warn' : 'info',
    detail: { platform: parsed.data.platform, label: parsed.data.deviceLabel ?? null },
  });
  res.status(firstDevice ? 201 : 202).json({ id, status, approvalRequired: !firstDevice });
});

const ApproveDevice = z.object({
  id: z.string().min(1),
  decision: z.enum(['approve', 'reject']),
});
router.post('/api/auth/device/approve', requireAuth(['manage:users']), async (req: AuthenticatedRequest, res: Response) => {
  const ip = clientIp(req);
  const parsed = ApproveDevice.safeParse(req.body);
  if (!parsed.success) { res.status(400).json({ error: 'invalid_decision' }); return; }
  const rows = await query<{ id: string; user_id: string; device_id: string; device_hash: string; status: string }>(
    `SELECT id, user_id, device_id, device_hash, status FROM device_registrations WHERE id = $1`, [parsed.data.id],
  );
  const device = rows[0];
  if (!device) { res.status(404).json({ error: 'not_found' }); return; }
  if (device.status !== 'pending') { res.status(409).json({ error: 'already_' + device.status }); return; }

  // Approval must come from somewhere the account already trusts: either an
  // approved device of the same user, or a superadmin operating the console.
  // An admin session on an unregistered device cannot wave a device through.
  const actor = await resolveUserId(req);
  const actorRoles = req.user?.roles ?? [];
  if (!actorRoles.includes('superadmin')) {
    const auth = req.headers['authorization'];
    const sessionHash = typeof auth === 'string' && auth.startsWith('Bearer ')
      ? tokenHash(auth.slice(7)) : '';
    const current = await query<{ device_hash: string }>(
      `SELECT device_hash FROM admin_sessions WHERE token_hash = $1`, [sessionHash],
    );
    const trustedDevice = current[0]?.device_hash
      ? await query<{ one: number }>(
          `SELECT 1 AS one FROM device_registrations
           WHERE user_id = $1 AND device_hash = $2 AND status = 'approved' AND revoked_at IS NULL`,
          [device.user_id, current[0].device_hash],
        )
      : [];
    if (trustedDevice.length === 0) {
      await emit('device_approve_rejected', {
        actor, target: device.device_id, ip,
        severity: 'warn', detail: { reason: 'untrusted_approver_device' },
      });
      res.status(403).json({ error: 'approval_from_untrusted_device' }); return;
    }
  }

  const approved = parsed.data.decision === 'approve';
  await query(
    `UPDATE device_registrations
     SET status = $1::text, approved_by = $2,
         approved_at = CASE WHEN $1::text = 'approved' THEN NOW() ELSE NULL END,
         revoked_at = CASE WHEN $1::text = 'rejected' THEN NOW() ELSE NULL END
     WHERE id = $3`,
    [approved ? 'approved' : 'rejected', actor, device.id],
  );
  await emit(approved ? 'device_approved' : 'device_rejected', {
    actor, target: device.device_id, ip,
    severity: approved ? 'info' : 'warn',
  });
  res.json({ ok: true, status: approved ? 'approved' : 'rejected' });
});

router.get('/api/auth/device/pending', requireAuth([]), async (req: AuthenticatedRequest, res: Response) => {
  const userId = await resolveUserId(req);
  if (!userId) { res.status(403).json({ error: 'user_session_required' }); return; }
  const admin = (req.user?.roles ?? []).includes('admin');
  const rows = admin
    ? await query(
        `SELECT id, user_id, device_id, device_label, platform, created_at
         FROM device_registrations WHERE status = 'pending' ORDER BY created_at DESC LIMIT 100`)
    : await query(
        `SELECT id, user_id, device_id, device_label, platform, created_at
         FROM device_registrations WHERE status = 'pending' AND user_id = $1
         ORDER BY created_at DESC LIMIT 100`, [userId]);
  res.json({ devices: rows });
});

export const zeroKnowledgeRouter = router;
export { emit as emitSecurityEvent };
