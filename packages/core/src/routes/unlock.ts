/**
 * SecureAuth — Remote Unlock Approval API
 *
 * A password alone never unlocks a locked/sleeping/restarted device. The
 * client opens a request here, a SUPERADMIN approves it from a different
 * device AND a different network, and the client redeems the one-time code.
 *
 * POST /api/experience/unlock/request  {interactionUid, deviceId, deviceLabel}
 * GET  /api/experience/unlock/status?requestId=
 * POST /api/experience/unlock/approve  {requestId}           (superadmin only)
 * POST /api/experience/unlock/redeem   {requestId, code}
 */
import { Router, type Request, type Response } from 'express';
import * as crypto from 'node:crypto';
import { query } from '../database/pool.js';
import { generateId } from '../utils/id.js';
import { writeLog } from './auditLog.js';
import { pushToAdmins } from '../ws/server.js';
import { issueOfflineAdminToken, verifyOfflineAdminToken, getPersistentOfflineKeyPair } from '../mfa/offlineAdmin.js';
import { appendLedger } from '../ledger/chain.js';

export const unlockRouter = Router();

const REQUEST_TTL_SECONDS = 10 * 60;
const CODE_TTL_SECONDS    = 5 * 60;
const MAX_ATTEMPTS        = 5;

function digest(v: string): string {
  return crypto.createHash('sha256').update(v).digest('hex');
}
function deviceFingerprint(deviceId: string): string {
  return digest(`secureauth-device:${deviceId}`);
}
function clientIp(req: Request): string {
  const fwd = req.headers['x-forwarded-for'];
  const first = Array.isArray(fwd) ? fwd[0] : fwd?.split(',')[0]?.trim();
  return first || req.socket.remoteAddress || 'unknown';
}
function normaliseIp(ip: string): string {
  return ip.replace(/^::ffff:/, '');
}
/** IPv4 /24 or IPv6 /64 — both must differ for approval to be allowed. */
function sameNetwork(a: string, b: string): boolean {
  const ia = normaliseIp(a);
  const ib = normaliseIp(b);
  if (ia.includes('.') && ib.includes('.')) {
    return ia.split('.').slice(0, 3).join('.') === ib.split('.').slice(0, 3).join('.');
  }
  if (ia.includes(':') && ib.includes(':')) {
    return ia.split(':').slice(0, 4).join(':') === ib.split(':').slice(0, 4).join(':');
  }
  return ia === ib;
}

interface AdminPrincipal { userId: string; deviceHash: string; roles: string[] }

async function approverFromRequest(req: Request): Promise<AdminPrincipal | null> {
  const bearer = req.headers.authorization?.startsWith('Bearer ')
    ? req.headers.authorization.slice(7).trim() : '';
  const body = typeof req.body?.adminToken === 'string' ? req.body.adminToken.trim() : '';
  const token = bearer || body;
  if (!token) return null;
  const rows = await query<{ user_id: string | null; device_hash: string }>(
    `SELECT user_id, device_hash FROM admin_sessions
     WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > NOW()`,
    [digest(token)],
  );
  const s = rows[0];
  if (!s) return null;
  if (s.user_id === 'env-admin' || !s.user_id) {
    return { userId: s.user_id ?? 'env-admin', deviceHash: s.device_hash,
             roles: s.user_id === 'env-admin' ? ['superadmin'] : [] };
  }
  const users = await query<{ role_names: string[] | null }>(
    `SELECT role_names FROM users WHERE id = $1`, [s.user_id],
  );
  return { userId: s.user_id, deviceHash: s.device_hash, roles: users[0]?.role_names ?? [] };
}

// ── POST /request ─────────────────────────────────────────────
unlockRouter.post('/request', async (req: Request, res: Response) => {
  const { interactionUid, deviceId, deviceLabel } = req.body as {
    interactionUid?: string; deviceId?: string; deviceLabel?: string;
  };
  if (!interactionUid || !deviceId) {
    res.status(400).json({ error: 'interactionUid_and_deviceId_required' }); return;
  }
  const sessions = await query<{ user_id: string | null; expires_at: Date }>(
    `SELECT user_id, expires_at FROM sign_in_sessions WHERE interaction_uid = $1`,
    [interactionUid],
  );
  const session = sessions[0];
  if (!session?.user_id || new Date(session.expires_at) < new Date()) {
    res.status(403).json({ error: 'authentication_required' }); return;
  }

  const id = generateId();
  const fp = deviceFingerprint(deviceId.slice(0, 128));
  const ip = clientIp(req);
  await query(
    `INSERT INTO unlock_requests
     (id, user_id, device_id, device_fp, device_label, source_ip, status, expires_at)
     VALUES ($1,$2,$3,$4,$5,$6,'pending',NOW() + ($7 * INTERVAL '1 second'))`,
    [id, session.user_id, deviceId.slice(0, 128), fp,
     typeof deviceLabel === 'string' ? deviceLabel.slice(0, 256) : null,
     ip.slice(0, 64), REQUEST_TTL_SECONDS],
  );

  const delivered = pushToAdmins({
    type: 'unlock_request',
    requestId: id,
    deviceLabel: typeof deviceLabel === 'string' ? deviceLabel.slice(0, 256) : null,
    sourceIp: ip.slice(0, 64),
    createdAt: new Date().toISOString(),
  });

  await writeLog({
    key: 'Unlock.Requested',
    payload: { requestId: id, deviceId: deviceId.slice(0, 128), pushDelivered: delivered },
    userId: session.user_id,
    result: 'Success',
  });
  res.status(201).json({ requestId: id, expiresInSeconds: REQUEST_TTL_SECONDS });
});

// ── GET /status ───────────────────────────────────────────────
unlockRouter.get('/status', async (req: Request, res: Response) => {
  const id = typeof req.query['requestId'] === 'string' ? req.query['requestId'] : '';
  if (!id) { res.json({ status: 'unknown', approved: false }); return; }
  const rows = await query<{ status: string; expires_at: Date }>(
    `SELECT status, expires_at FROM unlock_requests WHERE id = $1`, [id],
  );
  const row = rows[0];
  if (!row) { res.json({ status: 'unknown', approved: false }); return; }
  const expired = new Date(row.expires_at) < new Date() && row.status === 'pending';
  res.json({ status: expired ? 'expired' : row.status, approved: row.status === 'approved' });
});

// ── POST /approve (superadmin only, 2-device/2-network rule) ──
unlockRouter.post('/approve', async (req: Request, res: Response) => {
  const admin = await approverFromRequest(req);
  if (!admin || !admin.roles.some(r => r === 'superadmin' || r === 'admin')) {
    res.status(403).json({ error: 'admin_session_required' }); return;
  }
  const requestId = typeof req.body?.requestId === 'string' ? req.body.requestId : '';
  if (!requestId) { res.status(400).json({ error: 'requestId_required' }); return; }

  const rows = await query<{
    id: string; user_id: string; device_fp: string | null; source_ip: string | null;
    device_label: string | null; status: string; expires_at: Date;
  }>(`SELECT id, user_id, device_fp, source_ip, device_label, status, expires_at
      FROM unlock_requests WHERE id = $1`, [requestId]);
  const request = rows[0];
  if (!request) { res.status(404).json({ error: 'request_not_found' }); return; }
  if (request.status !== 'pending' || new Date(request.expires_at) < new Date()) {
    res.status(409).json({ error: 'request_not_pending' }); return;
  }

  // RBAC: a plain admin cannot approve a superadmin's unlock.
  if (!admin.roles.includes('superadmin')) {
    const target = await query<{ role_names: string[] | null }>(
      `SELECT role_names FROM users WHERE id = $1`, [request.user_id],
    );
    if ((target[0]?.role_names ?? []).includes('superadmin')) {
      res.status(403).json({ error: 'cannot_approve_superadmin_unlock' }); return;
    }
  }

  const approverIp = clientIp(req);
  if (request.device_fp && request.device_fp === admin.deviceHash) {
    await writeLog({ key: 'Unlock.Approval.Rejected',
      payload: { requestId, reason: 'same_device' }, userId: admin.userId, result: 'Error' });
    res.status(403).json({ error: 'different_device_and_network_required' }); return;
  }
  if (request.source_ip && sameNetwork(request.source_ip, approverIp)) {
    await writeLog({ key: 'Unlock.Approval.Rejected',
      payload: { requestId, reason: 'same_network' }, userId: admin.userId, result: 'Error' });
    res.status(403).json({ error: 'different_device_and_network_required' }); return;
  }

  const code = crypto.randomBytes(6).toString('base64url'); // 8 chars, single use
  const updated = await query<{ id: string }>(
    `UPDATE unlock_requests
     SET status='approved', code_hash=$1, code_expires_at=NOW() + ($2 * INTERVAL '1 second'),
         approved_by=$3, approved_at=NOW()
     WHERE id=$4 AND status='pending' AND expires_at > NOW()
     RETURNING id`,
    [digest(code), CODE_TTL_SECONDS, admin.userId, requestId],
  );
  if (!updated[0]) { res.status(409).json({ error: 'request_not_pending' }); return; }

  pushToAdmins({ type: 'unlock_approved', requestId, deviceLabel: request.device_label });
  await writeLog({
    key: 'Unlock.Approved',
    payload: { requestId, userId: request.user_id },
    userId: admin.userId,
    result: 'Success',
  });
  // The code is returned once, to the approver, to relay out-of-band.
  res.json({ requestId, code, expiresInSeconds: CODE_TTL_SECONDS });
});

// ── GET /admin/unlock/requests (superadmin console) ──────────
unlockRouter.get('/admin/requests', async (req: Request, res: Response) => {
  const admin = await approverFromRequest(req);
  if (!admin || !admin.roles.some(r => r === 'superadmin' || r === 'admin')) {
    res.status(403).json({ error: 'admin_session_required' }); return;
  }
  const isSuper = admin.roles.includes('superadmin');
  const rows = await query<{
    id: string; user_id: string; device_label: string | null; source_ip: string | null;
    status: string; expires_at: Date; created_at: Date; approved_at: Date | null;
    role_names: string[] | null;
  }>(
    `SELECT r.id, r.user_id, r.device_label, r.source_ip, r.status, r.expires_at,
            r.created_at, r.approved_at, u.role_names
     FROM unlock_requests r LEFT JOIN users u ON u.id = r.user_id
     ORDER BY r.created_at DESC LIMIT 100`,
  );
  // Admins see a scoped set: superadmin targets are hidden from them.
  const scoped = isSuper ? rows : rows.filter(r => !(r.role_names ?? []).includes('superadmin'));
  res.json({ requests: scoped.map(({ role_names: _roles, ...r }) => r) });
});

// ── POST /redeem ──────────────────────────────────────────────
unlockRouter.post('/redeem', async (req: Request, res: Response) => {
  const requestId = typeof req.body?.requestId === 'string' ? req.body.requestId : '';
  const code = typeof req.body?.code === 'string' ? req.body.code.trim() : '';
  if (!requestId || !code) { res.status(400).json({ error: 'requestId_and_code_required' }); return; }

  const rows = await query<{ user_id: string; attempts: number }>(
    `SELECT user_id, attempts FROM unlock_requests WHERE id = $1`, [requestId],
  );
  const request = rows[0];
  if (!request) { res.status(403).json({ error: 'invalid_code' }); return; }
  if (request.attempts >= MAX_ATTEMPTS) {
    await query(`UPDATE unlock_requests SET status='expired', code_hash=NULL WHERE id=$1`, [requestId]);
    res.status(429).json({ error: 'too_many_attempts' }); return;
  }

  const consumed = await query<{ user_id: string }>(
    `UPDATE unlock_requests
     SET status='redeemed', code_hash=NULL
     WHERE id=$1 AND status='approved' AND code_hash=$2
       AND code_expires_at > NOW()
     RETURNING user_id`,
    [requestId, digest(code)],
  );
  if (!consumed[0]) {
    await query(`UPDATE unlock_requests SET attempts = attempts + 1 WHERE id=$1`, [requestId]);
    res.status(403).json({ error: 'invalid_code' }); return;
  }
  await writeLog({ key: 'Unlock.Redeemed', payload: { requestId },
    userId: consumed[0].user_id, result: 'Success' });
  res.json({ success: true, userId: consumed[0].user_id });
});

// ── POST /admin/offline-codes (pre-issued offline approval JWTs) ──
unlockRouter.post('/admin/offline-codes', async (req: Request, res: Response) => {
  const admin = await approverFromRequest(req);
  if (!admin || !admin.roles.some(r => r === 'superadmin' || r === 'admin')) {
    res.status(403).json({ error: 'admin_session_required' }); return;
  }
  const { requestId, targetUserId, deviceFp, count } = req.body as {
    requestId?: string; targetUserId?: string; deviceFp?: string; count?: number;
  };
  if (!targetUserId || !deviceFp) {
    res.status(400).json({ error: 'targetUserId_and_deviceFp_required' }); return;
  }
  const n = Math.min(Math.max(1, Number(count) || 1), 5);

  // RBAC: plain admins cannot issue codes for superadmin accounts.
  if (!admin.roles.includes('superadmin')) {
    const target = await query<{ role_names: string[] | null }>(
      `SELECT role_names FROM users WHERE id = $1`, [targetUserId],
    );
    if ((target[0]?.role_names ?? []).includes('superadmin')) {
      res.status(403).json({ error: 'cannot_approve_superadmin_unlock' }); return;
    }
  }

  // When tied to a live request, enforce the two-device/two-network rule at
  // issuance time as well — an offline code must still originate elsewhere.
  if (requestId) {
    const reqRow = await query<{ user_id: string; device_fp: string | null; source_ip: string | null; status: string; expires_at: Date }>(
      `SELECT user_id, device_fp, source_ip, status, expires_at FROM unlock_requests WHERE id = $1`,
      [requestId],
    );
    const rr = reqRow[0];
    if (!rr || rr.status !== 'pending' || new Date(rr.expires_at) < new Date()) {
      res.status(409).json({ error: 'request_not_pending' }); return;
    }
    if (rr.user_id !== targetUserId) { res.status(403).json({ error: 'target_mismatch' }); return; }
    if (rr.device_fp && rr.device_fp === admin.deviceHash) {
      res.status(403).json({ error: 'different_device_and_network_required' }); return;
    }
    if (rr.source_ip && sameNetwork(rr.source_ip, clientIp(req))) {
      res.status(403).json({ error: 'different_device_and_network_required' }); return;
    }
  }

  const kp = await getPersistentOfflineKeyPair();
  const codes: string[] = [];
  for (let i = 0; i < n; i++) {
    const jti = crypto.randomUUID();
    const token = await issueOfflineAdminToken(kp.privateKeyPem, {
      sub: admin.userId,
      email: '',
      deviceId: admin.deviceHash.slice(0, 64),
      authMethod: 'totp',
      scope: 'offline:unlock',
      targetUserId,
      jti,
      deviceFp,
    });
    await query(
      `INSERT INTO offline_unlock_codes (jti_hash, user_id, device_fp, expires_at, issued_by)
       VALUES ($1,$2,$3,NOW() + INTERVAL '15 minutes',$4)`,
      [digest(jti), targetUserId, deviceFp, admin.userId],
    );
    codes.push(token);
  }
  await appendLedger({
    eventKey: 'Unlock.OfflineCode.Issued',
    payload: { targetUserId, deviceFp, count: n, issuedBy: admin.userId },
  });
  // Returned once — never stored or logged in plaintext.
  res.status(201).json({ codes, expiresInSeconds: 15 * 60 });
});

// ── POST /redeem-offline (online sync of a locally verified code) ──
unlockRouter.post('/redeem-offline', async (req: Request, res: Response) => {
  const { token, deviceId, interactionUid } = req.body as {
    token?: string; deviceId?: string; interactionUid?: string;
  };
  if (!token || !deviceId || !interactionUid) {
    res.status(400).json({ error: 'token_device_and_session_required' }); return;
  }
  const sessions = await query<{ user_id: string | null; expires_at: Date }>(
    `SELECT user_id, expires_at FROM sign_in_sessions WHERE interaction_uid = $1`, [interactionUid],
  );
  const session = sessions[0];
  if (!session?.user_id || new Date(session.expires_at) < new Date()) {
    res.status(403).json({ error: 'authentication_required' }); return;
  }
  let claims: { jti?: string; targetUserId?: string; deviceFp?: string; scope?: string };
  try {
    const kp = await getPersistentOfflineKeyPair();
    claims = await verifyOfflineAdminToken(kp.publicKeyPem, token);
  } catch {
    res.status(403).json({ error: 'invalid_offline_code' }); return;
  }
  if (claims.scope !== 'offline:unlock' || !claims.jti ||
      claims.targetUserId !== session.user_id ||
      claims.deviceFp !== deviceFingerprint(deviceId.slice(0, 128))) {
    res.status(403).json({ error: 'invalid_offline_code' }); return;
  }
  const used = await query<{ jti_hash: string }>(
    `UPDATE offline_unlock_codes SET used_at = NOW()
     WHERE jti_hash = $1 AND used_at IS NULL AND expires_at > NOW()
     RETURNING jti_hash`,
    [digest(claims.jti)],
  );
  if (!used[0]) { res.status(403).json({ error: 'invalid_offline_code' }); return; }
  await writeLog({ key: 'Unlock.OfflineCode.Redeemed',
    payload: { jtiHash: digest(claims.jti) }, userId: session.user_id, result: 'Success' });
  res.json({ success: true, userId: session.user_id });
});
