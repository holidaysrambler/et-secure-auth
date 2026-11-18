/**
 * SecureAuth — Invite & Device Setup API
 *
 * Admin (authenticated):
 *   POST /api/admin/invites            — create a one-time/expiring sign-up invite
 *   GET  /api/admin/invites            — list invites (metadata only; no raw tokens)
 *   POST /api/admin/invites/:id/revoke — revoke an invite
 *
 * Public (token-authenticated, rate limited by the global limiter):
 *   POST /api/experience/invites/validate — check an invite token
 *   POST /api/experience/device/setup     — register a native app's setup token
 *   GET  /api/experience/device/status    — poll whether a setup token was claimed
 *   POST /api/experience/device/claim     — claim a setup token after sign-in
 *
 * Security: only SHA-256 hashes of tokens are stored. Raw tokens exist only in
 * the generated URL/invite link. Invalid tokens always return the same generic
 * shape so random guessing reveals nothing about which tokens exist.
 */
import { Router, type Request, type Response } from 'express';
import * as crypto from 'node:crypto';
import { query, withTransaction } from '../database/pool.js';
import { generateId } from '../utils/id.js';
import { writeLog } from './auditLog.js';

export const invitesRouter = Router();
export const inviteExperienceRouter = Router();

const INVITE_TTL_SECONDS = Math.max(60, Number(process.env['INVITE_TTL_SECONDS'] ?? 7 * 24 * 3600));
const SETUP_TTL_SECONDS  = Math.max(60, Number(process.env['DEVICE_SETUP_TTL_SECONDS'] ?? 3600));
const HOSTED_BASE        = (process.env['INVITE_BASE_URL'] ?? 'https://secureauth.daddyai.online').replace(/\/$/, '');

function digest(value: string): string {
  return crypto.createHash('sha256').update(value).digest('hex');
}
function issueToken(): string {
  return crypto.randomBytes(32).toString('base64url');
}
function validTokenShape(token: unknown): token is string {
  return typeof token === 'string' && /^[A-Za-z0-9_-]{32,128}$/.test(token);
}

interface AdminPrincipal { userId: string; roles: string[] }

/** Bearer header or body.adminToken — matches the existing /api/admin/auth/signup pattern. */
async function adminFromRequest(req: Request): Promise<AdminPrincipal | null> {
  const bearer = req.headers.authorization?.startsWith('Bearer ')
    ? req.headers.authorization.slice(7).trim() : '';
  const bodyToken = typeof req.body?.adminToken === 'string' ? req.body.adminToken.trim() : '';
  const token = bearer || bodyToken;
  if (!token) return null;

  const rows = await query<{ user_id: string | null; expires_at: Date }>(
    `SELECT user_id, expires_at FROM admin_sessions
     WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > NOW()`,
    [digest(token)],
  );
  const session = rows[0];
  if (!session) return null;

  // Sessions created before the user_id column existed cannot be authorized
  // for privileged operations — require a fresh admin login instead.
  if (!session.user_id) return null;

  if (session.user_id === 'env-admin') {
    return { userId: 'env-admin', roles: ['superadmin'] };
  }
  const users = await query<{ role_names: string[] | null }>(
    `SELECT role_names FROM users WHERE id = $1`, [session.user_id],
  );
  const roles = users[0]?.role_names ?? [];
  if (!roles.some(r => r === 'superadmin' || r === 'admin')) return null;
  return { userId: session.user_id, roles };
}

function isSuperadmin(admin: AdminPrincipal): boolean {
  return admin.roles.includes('superadmin');
}

// ── POST /api/admin/invites ───────────────────────────────────
invitesRouter.post('/invites', async (req: Request, res: Response) => {
  const admin = await adminFromRequest(req);
  if (!admin) { res.status(403).json({ error: 'admin_session_required' }); return; }

  const { role, email, maxUses, ttlSeconds } = req.body as {
    role?: string; email?: string; maxUses?: number; ttlSeconds?: number;
  };
  const assignedRole = (role ?? 'user').trim().toLowerCase();

  if (!/^[a-z0-9_-]{1,64}$/.test(assignedRole)) {
    res.status(400).json({ error: 'invalid_role' }); return;
  }
  // RBAC: a plain admin may only create user/admin accounts.
  if (!isSuperadmin(admin) && !['user', 'admin'].includes(assignedRole)) {
    res.status(403).json({ error: 'role_not_allowed_for_admin' }); return;
  }
  const roleExists = await query<{ id: string }>(`SELECT id FROM roles WHERE name = $1`, [assignedRole]);
  if (!roleExists[0]) { res.status(400).json({ error: 'unknown_role' }); return; }

  const uses = Number.isInteger(maxUses) ? Math.min(Math.max(1, Number(maxUses)), 100) : 1;
  const ttl = Number.isFinite(ttlSeconds)
    ? Math.min(Math.max(60, Number(ttlSeconds)), 30 * 24 * 3600)
    : INVITE_TTL_SECONDS;

  const raw = issueToken();
  const id = generateId();
  const emailHint = typeof email === 'string' && email.trim() ? email.trim().toLowerCase().slice(0, 256) : null;

  await query(
    `INSERT INTO signup_invites
     (id, token_hash, role, email_hint, created_by, max_uses, uses, expires_at)
     VALUES ($1, $2, $3, $4, $5, $6, 0, NOW() + ($7 * INTERVAL '1 second'))`,
    [id, digest(raw), assignedRole, emailHint, admin.userId, uses, ttl],
  );

  await writeLog({
    key: 'Admin.Invite.Created',
    payload: { inviteId: id, role: assignedRole, maxUses: uses, ttlSeconds: ttl },
    userId: admin.userId === 'env-admin' ? undefined : admin.userId,
    result: 'Success',
  });

  res.status(201).json({
    id,
    url: `${HOSTED_BASE}/app/sign-up?invite=${raw}`,
    role: assignedRole,
    emailHint,
    maxUses: uses,
    expiresAt: new Date(Date.now() + ttl * 1000).toISOString(),
  });
});

// ── GET /api/admin/invites ────────────────────────────────────
invitesRouter.get('/invites', async (req: Request, res: Response) => {
  const admin = await adminFromRequest(req);
  if (!admin) { res.status(403).json({ error: 'admin_session_required' }); return; }
  const rows = await query<{
    id: string; role: string; email_hint: string | null; created_by: string | null;
    max_uses: number; uses: number; expires_at: Date; revoked_at: Date | null; created_at: Date;
  }>(
    `SELECT id, role, email_hint, created_by, max_uses, uses, expires_at, revoked_at, created_at
     FROM signup_invites ORDER BY created_at DESC LIMIT 200`,
  );
  res.json({ invites: rows.map(r => ({
    id: r.id,
    role: r.role,
    emailHint: r.email_hint,
    createdBy: r.created_by,
    maxUses: r.max_uses,
    uses: r.uses,
    expiresAt: r.expires_at,
    revokedAt: r.revoked_at,
    createdAt: r.created_at,
    // The raw token is never stored and can never be listed again.
    token: null,
  })) });
});

// ── POST /api/admin/invites/:id/revoke ────────────────────────
invitesRouter.post('/invites/:id/revoke', async (req: Request, res: Response) => {
  const admin = await adminFromRequest(req);
  if (!admin) { res.status(403).json({ error: 'admin_session_required' }); return; }
  const result = await query<{ id: string }>(
    `UPDATE signup_invites SET revoked_at = NOW()
     WHERE id = $1 AND revoked_at IS NULL RETURNING id`,
    [req.params['id']],
  );
  if (!result[0]) { res.status(404).json({ error: 'invite_not_found' }); return; }
  await writeLog({
    key: 'Admin.Invite.Revoked',
    payload: { inviteId: req.params['id'] },
    userId: admin.userId === 'env-admin' ? undefined : admin.userId,
    result: 'Success',
  });
  res.json({ success: true });
});

// ── POST /api/experience/invites/validate ─────────────────────
inviteExperienceRouter.post('/invites/validate', async (req: Request, res: Response) => {
  const token = (req.body as { token?: unknown })?.token;
  if (!validTokenShape(token)) { res.json({ valid: false }); return; }
  const rows = await query<{
    role: string; email_hint: string | null; max_uses: number; uses: number;
    expires_at: Date; revoked_at: Date | null;
  }>(
    `SELECT role, email_hint, max_uses, uses, expires_at, revoked_at
     FROM signup_invites WHERE token_hash = $1`,
    [digest(token)],
  );
  const inv = rows[0];
  const valid = !!inv && !inv.revoked_at && new Date(inv.expires_at) > new Date() && inv.uses < inv.max_uses;
  if (!valid) { res.json({ valid: false }); return; }
  res.json({ valid: true, role: inv!.role, emailHint: inv!.email_hint ?? null });
});

/** Reusable atomic consume for the sign-up endpoint. Returns null when invalid. */
export async function consumeInvite(rawToken: unknown): Promise<{ role: string; emailHint: string | null } | null> {
  if (!validTokenShape(rawToken)) return null;
  return withTransaction(async (client) => {
    const res = await client.query<{
      id: string; role: string; email_hint: string | null;
    }>(
      `UPDATE signup_invites
       SET uses = uses + 1
       WHERE token_hash = $1
         AND revoked_at IS NULL
         AND expires_at > NOW()
         AND uses < max_uses
       RETURNING id, role, email_hint`,
      [digest(rawToken)],
    );
    const inv = res.rows[0];
    if (!inv) return null;
    return { role: inv.role, emailHint: inv.email_hint ?? null };
  });
}

// ── POST /api/experience/device/setup ─────────────────────────
inviteExperienceRouter.post('/device/setup', async (req: Request, res: Response) => {
  const { setupToken, deviceLabel } = req.body as { setupToken?: unknown; deviceLabel?: unknown };
  if (!validTokenShape(setupToken)) { res.status(400).json({ error: 'invalid_setup_token' }); return; }
  const label = typeof deviceLabel === 'string' ? deviceLabel.slice(0, 256) : null;
  await query(
    `INSERT INTO device_setups (id, token_hash, device_label, expires_at)
     VALUES ($1, $2, $3, NOW() + ($4 * INTERVAL '1 second'))
     ON CONFLICT (token_hash) DO UPDATE SET
       device_label = EXCLUDED.device_label,
       expires_at   = EXCLUDED.expires_at`,
    [generateId(), digest(setupToken), label, SETUP_TTL_SECONDS],
  );
  res.json({ ok: true, expiresInSeconds: SETUP_TTL_SECONDS });
});

// ── GET /api/experience/device/status?token= ──────────────────
inviteExperienceRouter.get('/device/status', async (req: Request, res: Response) => {
  const token = typeof req.query['token'] === 'string' ? req.query['token'] : '';
  if (!validTokenShape(token)) { res.json({ claimed: false }); return; }
  const rows = await query<{ claimed_at: Date | null; expires_at: Date }>(
    `SELECT claimed_at, expires_at FROM device_setups WHERE token_hash = $1`,
    [digest(token)],
  );
  const row = rows[0];
  const claimed = !!row && !!row.claimed_at && new Date(row.expires_at) > new Date();
  res.json({ claimed });
});

// ── POST /api/experience/device/claim ─────────────────────────
// Requires a completed (authenticated) sign-in session identified by
// interactionUid — the same session mechanism the experience API uses.
inviteExperienceRouter.post('/device/claim', async (req: Request, res: Response) => {
  const { setupToken, interactionUid } = req.body as {
    setupToken?: unknown; interactionUid?: unknown;
  };
  if (!validTokenShape(setupToken) || typeof interactionUid !== 'string' || !interactionUid) {
    res.status(403).json({ error: 'invalid_claim_request' }); return;
  }

  const sessions = await query<{ user_id: string | null; completed_at: Date | null; expires_at: Date }>(
    `SELECT user_id, completed_at, expires_at FROM sign_in_sessions
     WHERE interaction_uid = $1`,
    [interactionUid],
  );
  const session = sessions[0];
  if (!session?.user_id || !session.completed_at || new Date(session.expires_at) < new Date()) {
    res.status(403).json({ error: 'authentication_required' }); return;
  }

  const result = await query<{ id: string; user_id: string | null }>(
    `UPDATE device_setups
     SET user_id = $1, claimed_at = NOW()
     WHERE token_hash = $2 AND claimed_at IS NULL AND expires_at > NOW()
     RETURNING id, user_id`,
    [session.user_id, digest(setupToken)],
  );
  if (!result[0]) { res.status(403).json({ error: 'invalid_or_expired_setup_token' }); return; }

  await writeLog({
    key: 'Device.Activated',
    payload: { setupId: result[0].id, interactionId: interactionUid },
    userId: session.user_id,
    result: 'Success',
  });
  res.json({ success: true, userId: session.user_id });
});
