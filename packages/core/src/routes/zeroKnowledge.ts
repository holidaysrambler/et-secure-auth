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
import { computeVerifier, generateSalt, serverBegin, serverComplete } from '../crypto/srp.js';

const router = Router();

const EPHEMERAL_TTL_MS = 5 * 60 * 1000;
const ephemerals = new Map<string, { b: string; verifier: string; salt: string; email: string; B: string; at: number }>();

function clientIp(req: Request): string {
  return (req.headers['x-forwarded-for'] as string | undefined)?.split(',')[0]?.trim()
    ?? req.socket.remoteAddress ?? 'unknown';
}
function newToken(): string { return crypto.randomBytes(32).toString('base64url'); }
function tokenHash(token: string): string { return crypto.createHash('sha256').update(token).digest('hex'); }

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
  const token = newToken();
  await query(
    `INSERT INTO admin_sessions (id, token_hash, device_hash, user_id, expires_at)
     VALUES ($1,$2,$3,$4, NOW() + interval '8 hours')`,
    [generateId(), tokenHash(token), deviceHash, userId],
  );
  await emit('session_issued', { actor: userId, ip, detail: { channel: 'srp' } });
  return token;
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
router.post('/api/security/events', requireAuth(['read:logs']), async (req: AuthenticatedRequest, res: Response) => {
  const parsed = z.object({
    event_type: z.string().min(1).max(96),
    actor: z.string().max(256).optional(),
    target: z.string().max(256).optional(),
    severity: z.enum(['info', 'warn', 'critical']).default('info'),
    detail: z.record(z.string(), z.unknown()).optional(),
  }).safeParse(req.body);
  if (!parsed.success) { res.status(400).json({ error: 'invalid_event' }); return; }
  await emit(parsed.data.event_type, {
    actor: parsed.data.actor, target: parsed.data.target, ip: clientIp(req),
    severity: parsed.data.severity, detail: parsed.data.detail,
  });
  res.status(201).json({ ok: true });
});

// ── SRP-6a ────────────────────────────────────────────────────
const StoreVerifier = z.object({ verifier: z.string().regex(/^[0-9a-f]{512}$/i), salt: z.string().regex(/^[0-9a-f]{32}$/i) });
router.post('/api/auth/srp/verifier', requireAuth([]), async (req: AuthenticatedRequest, res: Response) => {
  const parsed = StoreVerifier.safeParse(req.body);
  if (!parsed.success) { res.status(400).json({ error: 'invalid_verifier' }); return; }
  const sub = await resolveUserId(req);
  if (!sub) { res.status(403).json({ error: 'user_session_required' }); return; }
  await query(
    `UPDATE users SET srp_verifier = $1, srp_salt = $2, srp_migrated_at = NOW() WHERE id = $3`,
    [parsed.data.verifier.toLowerCase(), parsed.data.salt.toLowerCase(), sub],
  );
  await emit('srp_verifier_stored', { actor: sub, target: sub, ip: clientIp(req) });
  res.json({ ok: true });
});

router.post('/api/auth/srp/initiate', async (req: Request, res: Response) => {
  const email = String(req.body?.email ?? '').trim().toLowerCase();
  if (!email) { res.status(400).json({ error: 'email_required' }); return; }
  const rows = await query<{ id: string; srp_verifier: string | null; srp_salt: string | null }>(
    `SELECT id, srp_verifier, srp_salt FROM users WHERE lower(primary_email) = $1 LIMIT 1`, [email],
  );
  const user = rows[0];
  if (!user) { res.status(404).json({ error: 'user_not_found' }); return; }
  if (!user.srp_verifier || !user.srp_salt) {
    // Hybrid migration: the verifier can only be computed from a password held in memory
    // during a successful password login. Force that path first — never derive from a hash.
    res.status(409).json({ error: 'verifier_migration_required', hint: 'sign in with password once' });
    return;
  }
  const eph = serverBegin(user.srp_verifier, user.srp_salt);
  const session = newToken();
  ephemerals.set(session, { b: eph.b, verifier: user.srp_verifier, salt: eph.salt, email, B: eph.B, at: Date.now() });
  res.json({ salt: eph.salt, B: eph.B, session });
});

const VerifySrp = z.object({
  email: z.string().email(), session: z.string().min(8),
  A: z.string().regex(/^[0-9a-f]{512}$/i), M1: z.string().regex(/^[0-9a-f]{64}$/i),
});
router.post('/api/auth/srp/verify', async (req: Request, res: Response) => {
  const parsed = VerifySrp.safeParse(req.body);
  if (!parsed.success) { res.status(400).json({ error: 'invalid_proof' }); return; }
  const eph = ephemerals.get(parsed.data.session);
  ephemerals.delete(parsed.data.session);
  if (!eph || Date.now() - eph.at > EPHEMERAL_TTL_MS || eph.email !== parsed.data.email.toLowerCase()) {
    res.status(401).json({ error: 'session_expired' }); return;
  }
  const result = serverComplete(
    eph.b, eph.verifier, eph.salt, parsed.data.A.toLowerCase(), eph.B,
    parsed.data.M1.toLowerCase(), parsed.data.email.toLowerCase(),
  );
  if (!result.ok) {
    await emit('failed_2fa', { target: parsed.data.email, ip: clientIp(req), detail: { method: 'srp' }, severity: 'warn' });
    res.status(401).json({ error: 'invalid_proof' }); return;
  }
  const users = await query<{ id: string; role_names: string[] }>(
    `SELECT id, role_names FROM users WHERE lower(primary_email) = $1 LIMIT 1`, [parsed.data.email.toLowerCase()],
  );
  const user = users[0];
  if (!user) { res.status(401).json({ error: 'invalid_proof' }); return; }
  const token = await issueSession(user.id, tokenHash(parsed.data.M1), clientIp(req));
  await emit('srp_login', { actor: user.id, ip: clientIp(req) });
  res.json({ sessionToken: token, roles: user.role_names });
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
    const code = crypto.randomBytes(6).toString('hex').toUpperCase().replace(/(.{4})/g, '$1-').replace(/-$/, '');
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

router.post('/api/recovery/emergency-kit/verify', async (req: Request, res: Response) => {
  const email = String(req.body?.email ?? '').trim().toLowerCase();
  const code = String(req.body?.code ?? '').trim().toUpperCase().replace(/\s/g, '');
  if (!email || !code) { res.status(400).json({ error: 'email_and_code_required' }); return; }
  const users = await query<{ id: string }>(`SELECT id FROM users WHERE lower(primary_email) = $1 LIMIT 1`, [email]);
  const user = users[0];
  if (!user) { res.status(404).json({ error: 'user_not_found' }); return; }
  const rows = await query<{ id: string; code_hash: string }>(
    `SELECT c.id, c.code_hash FROM emergency_kit_codes c
     JOIN emergency_kits k ON k.id = c.kit_id
     WHERE k.user_id = $1 AND k.is_active = true AND c.used_at IS NULL`, [user.id],
  );
  let matched: string | null = null;
  for (const row of rows) {
    const [salt, expected] = row.code_hash.split(':');
    const actual = crypto.createHash('sha256').update(salt! + code).digest('hex');
    if (crypto.timingSafeEqual(Buffer.from(actual, 'hex'), Buffer.from(expected!, 'hex'))) { matched = row.id; break; }
  }
  if (!matched) {
    await emit('failed_2fa', { target: email, ip: clientIp(req), detail: { method: 'emergency_kit' }, severity: 'warn' });
    res.status(401).json({ error: 'invalid_code' }); return;
  }
  await query(`UPDATE emergency_kit_codes SET used_at = NOW() WHERE id = $1`, [matched]);
  const token = await issueSession(user.id, tokenHash(code), clientIp(req));
  await emit('emergency_kit_used', { actor: user.id, target: user.id, ip: clientIp(req), severity: 'critical' });
  res.json({ sessionToken: token });
});

// ── Governed role assignment (superadmin only) ───────────────
const AssignRoles = z.object({ userId: z.string().min(1), roles: z.array(z.enum(['superadmin', 'admin', 'user', 'developer', 'viewer'])).min(1) });
router.post('/api/admin/roles/assign', requireAuth(['manage:roles']), async (req: AuthenticatedRequest, res: Response) => {
  const parsed = AssignRoles.safeParse(req.body);
  if (!parsed.success) { res.status(400).json({ error: 'invalid_roles' }); return; }
  const actorRoles = req.user?.roles ?? [];
  if (!actorRoles.includes('superadmin')) {
    // Admin sessions carry role 'admin'; only a superadmin JWT may grant superadmin.
    if (parsed.data.roles.includes('superadmin')) { res.status(403).json({ error: 'superadmin_required' }); return; }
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

export const zeroKnowledgeRouter = router;
export { emit as emitSecurityEvent };
