/**
 * SecureAuth — Admin Authentication Routes
 *
 * POST /api/admin/auth/login        — Email + password → session token (or OTP challenge for new devices)
 * POST /api/admin/auth/verify-otp   — Verify device OTP → session token
 * GET  /api/admin/auth/session      — Validate existing session token
 * POST /api/admin/auth/logout       — Revoke session token
 * POST /api/admin/auth/offline      — Issue offline admin JWT (for Electron offline mode)
 *
 * Authentication priority:
 *   1. DB user with role 'superadmin' or 'admin' — full DB-backed lookup
 *   2. ADMIN_EMAIL / ADMIN_PASSWORD env vars — legacy fallback
 */
import { Router, type Request, type Response } from 'express';
import * as crypto from 'node:crypto';
import nodemailer from 'nodemailer';
import { query, withTransaction } from '../database/pool.js';
import { generateId } from '../utils/id.js';
import { verifyPassword } from '../utils/password.js';
import { issueOfflineAdminToken, generateOfflineKeyPair, type OfflineKeyPair } from '../mfa/offlineAdmin.js';

const router = Router();
const SESSION_MINUTES       = 60;   // 1 hour session
const OTP_MINUTES           = 10;
const OTP_MAX_ATTEMPTS      = 5;

// In-memory offline keypair (persist to disk/keychain in production)
let _offlineKP: OfflineKeyPair | null = null;
async function getOfflineKP(): Promise<OfflineKeyPair> {
  if (!_offlineKP) _offlineKP = await generateOfflineKeyPair();
  return _offlineKP;
}

function digest(value: string): string {
  return crypto.createHash('sha256').update(value).digest('hex');
}
function safeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  try {
    return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
  } catch { return false; }
}
function issueToken(): string { return crypto.randomBytes(32).toString('base64url'); }
function issueOtp(): string   { return String(crypto.randomInt(100000, 1000000)); }
function deviceHash(deviceId: string): string { return digest(`secureauth-device:${deviceId}`); }

async function deliverOtp(email: string, code: string): Promise<void> {
  const host = process.env['SMTP_HOST'];
  if (!host) {
    // In dev/offline: log to console. In production wire SMTP.
    console.info(`[SecureAuth] Admin OTP for ${email}: ${code}`);
    return;
  }
  const transport = nodemailer.createTransport({
    host,
    port: Number(process.env['SMTP_PORT'] ?? 587),
    secure: process.env['SMTP_SECURE'] === 'true',
    auth: process.env['SMTP_USER']
      ? { user: process.env['SMTP_USER'], pass: process.env['SMTP_PASS'] }
      : undefined,
  });
  await transport.sendMail({
    from: process.env['SMTP_FROM'] ?? `SecureAuth <noreply@secureauth.local>`,
    to: email,
    subject: 'SecureAuth admin device verification code',
    text: `Your verification code is: ${code}\nExpires in ${OTP_MINUTES} minutes.`,
    html: `<p>Your SecureAuth admin verification code is:</p><h2 style="letter-spacing:4px">${code}</h2><p>Expires in ${OTP_MINUTES} minutes.</p>`,
  });
}

/**
 * Lookup an admin user: checks DB first (superadmin/admin role), then env vars.
 * Returns { userId, email } or null.
 */
async function lookupAdminUser(
  email: string,
  password: string,
): Promise<{ userId: string; email: string; name: string | null } | null> {
  // 1. DB lookup — any user with role 'superadmin' or 'admin'
  const rows = await query<{
    id: string; primary_email: string | null; password_encrypted: string | null;
    name: string | null; role_names: string[]; is_suspended: boolean;
  }>(
    `SELECT id, primary_email, password_encrypted, name, role_names, is_suspended
     FROM users
     WHERE (primary_email = $1 OR username = $1)
       AND status = 'active'
       AND NOT is_suspended
       AND (role_names && ARRAY['superadmin','admin'])`,
    [email.trim().toLowerCase()],
  );

  const dbUser = rows[0];
  if (dbUser?.password_encrypted) {
    const valid = await verifyPassword(dbUser.password_encrypted, password);
    if (valid) {
      return {
        userId: dbUser.id,
        email: dbUser.primary_email ?? email,
        name: dbUser.name,
      };
    }
  }

  // 2. Env var fallback (legacy / bootstrap)
  const envEmail    = (process.env['ADMIN_EMAIL'] ?? '').trim().toLowerCase();
  const envPassword = process.env['ADMIN_PASSWORD'] ?? '';
  if (
    envEmail &&
    envPassword &&
    safeEqual(email.trim().toLowerCase(), envEmail) &&
    safeEqual(password, envPassword)
  ) {
    return { userId: 'env-admin', email: envEmail, name: 'Admin' };
  }

  return null;
}

async function createSession(deviceId: string, userId: string): Promise<string> {
  const token = issueToken();
  await query(
    `INSERT INTO admin_sessions (id, token_hash, device_hash, expires_at)
     VALUES ($1, $2, $3, NOW() + INTERVAL '${SESSION_MINUTES} minutes')`,
    [generateId(), digest(token), deviceHash(deviceId)],
  );
  // Update last seen on user
  if (userId !== 'env-admin') {
    await query(`UPDATE users SET last_sign_in_at = NOW() WHERE id = $1`, [userId])
      .catch(() => {}); // non-fatal
  }
  return token;
}

// ── POST /login ───────────────────────────────────────────────
router.post('/login', async (req: Request, res: Response) => {
  const { email, password, deviceId } = req.body as {
    email?: string; password?: string; deviceId?: string;
  };

  if (!email || !password || !deviceId) {
    res.status(400).json({ error: 'email, password and deviceId are required' });
    return;
  }

  const admin = await lookupAdminUser(email, password);
  if (!admin) {
    // Constant-time delay to prevent enumeration
    await new Promise(r => setTimeout(r, 300));
    res.status(401).json({ error: 'invalid_admin_credentials' });
    return;
  }

  const hash = deviceHash(deviceId);
  const knownDevice = await query<{ id: string }>(
    `SELECT id FROM admin_devices WHERE device_hash = $1 AND revoked_at IS NULL`,
    [hash],
  );

  if (knownDevice[0]) {
    // Known device — issue session directly
    const token = await createSession(deviceId, admin.userId);
    res.json({
      status: 'authenticated',
      token,
      email: admin.email,
      name: admin.name,
      expiresInSeconds: SESSION_MINUTES * 60,
    });
    return;
  }

  // New device — require OTP
  const code = issueOtp();
  await query(
    `INSERT INTO admin_otp_challenges (id, device_hash, code_hash, expires_at)
     VALUES ($1, $2, $3, NOW() + INTERVAL '${OTP_MINUTES} minutes')`,
    [generateId(), hash, digest(code)],
  );
  await deliverOtp(admin.email, code);

  res.json({
    status: 'otp_required',
    email: admin.email,
    challengeExpiresInSeconds: OTP_MINUTES * 60,
    // Only expose in non-production (dev/Electron offline convenience)
    ...(process.env['NODE_ENV'] !== 'production' ? { devOtp: code } : {}),
  });
});

// ── POST /verify-otp ──────────────────────────────────────────
router.post('/verify-otp', async (req: Request, res: Response) => {
  const { email, password, deviceId, otp, label } = req.body as {
    email?: string; password?: string; deviceId?: string; otp?: string; label?: string;
  };

  if (!email || !password || !deviceId || !otp) {
    res.status(400).json({ error: 'email, password, deviceId and otp are required' });
    return;
  }

  const admin = await lookupAdminUser(email, password);
  if (!admin) {
    await new Promise(r => setTimeout(r, 300));
    res.status(401).json({ error: 'invalid_admin_credentials' });
    return;
  }

  const hash = deviceHash(deviceId);
  const rows = await query<{ id: string; code_hash: string; attempts: number }>(
    `SELECT id, code_hash, attempts FROM admin_otp_challenges
     WHERE device_hash = $1 AND consumed_at IS NULL AND expires_at > NOW()
     ORDER BY created_at DESC LIMIT 1`,
    [hash],
  );

  const challenge = rows[0];
  if (!challenge || challenge.attempts >= OTP_MAX_ATTEMPTS) {
    res.status(422).json({ error: 'invalid_or_expired_otp' });
    return;
  }

  await query(
    `UPDATE admin_otp_challenges SET attempts = attempts + 1 WHERE id = $1`,
    [challenge.id],
  );

  const submittedHash = digest(otp.replace(/\s/g, ''));
  if (!safeEqual(submittedHash, challenge.code_hash)) {
    res.status(422).json({ error: 'invalid_or_expired_otp' });
    return;
  }

  const token = await withTransaction(async (client) => {
    await client.query(
      `UPDATE admin_otp_challenges SET consumed_at = NOW() WHERE id = $1`,
      [challenge.id],
    );
    await client.query(
      `INSERT INTO admin_devices (id, device_hash, label)
       VALUES ($1, $2, $3)
       ON CONFLICT (device_hash) DO UPDATE SET last_seen_at = NOW(), revoked_at = NULL`,
      [generateId(), hash, label?.slice(0, 256) ?? null],
    );
    const sessionToken = issueToken();
    await client.query(
      `INSERT INTO admin_sessions (id, token_hash, device_hash, expires_at)
       VALUES ($1, $2, $3, NOW() + INTERVAL '${SESSION_MINUTES} minutes')`,
      [generateId(), digest(sessionToken), hash],
    );
    return sessionToken;
  });

  if (admin.userId !== 'env-admin') {
    await query(`UPDATE users SET last_sign_in_at = NOW() WHERE id = $1`, [admin.userId])
      .catch(() => {});
  }

  res.json({
    status: 'authenticated',
    token,
    email: admin.email,
    name: admin.name,
    expiresInSeconds: SESSION_MINUTES * 60,
  });
});

// ── GET /session ──────────────────────────────────────────────
router.get('/session', async (req: Request, res: Response) => {
  const token = req.headers.authorization?.startsWith('Bearer ')
    ? req.headers.authorization.slice(7) : '';
  if (!token) { res.status(401).json({ error: 'unauthorized' }); return; }
  const rows = await query<{ expires_at: Date }>(
    `SELECT expires_at FROM admin_sessions
     WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > NOW()`,
    [digest(token)],
  );
  if (!rows[0]) { res.status(401).json({ error: 'session_expired' }); return; }
  res.json({ authenticated: true, expiresAt: rows[0].expires_at });
});

// ── POST /logout ──────────────────────────────────────────────
router.post('/logout', async (req: Request, res: Response) => {
  const token = req.headers.authorization?.startsWith('Bearer ')
    ? req.headers.authorization.slice(7) : '';
  if (token) {
    await query(
      `UPDATE admin_sessions SET revoked_at = NOW() WHERE token_hash = $1`,
      [digest(token)],
    );
  }
  res.json({ success: true });
});

// ── POST /offline ─────────────────────────────────────────────
// Issues a short-lived offline JWT for Electron/desktop when server is unreachable.
// No Bearer required — authenticates via email+password directly.
router.post('/offline', async (req: Request, res: Response) => {
  const { email, password, deviceId, authMethod } = req.body as {
    email?: string; password?: string; deviceId?: string; authMethod?: string;
  };

  if (!email || !password || !deviceId) {
    res.status(400).json({ error: 'email, password and deviceId are required' });
    return;
  }

  const admin = await lookupAdminUser(email, password);
  if (!admin) {
    await new Promise(r => setTimeout(r, 300));
    res.status(401).json({ error: 'invalid_admin_credentials' });
    return;
  }

  try {
    const kp = await getOfflineKP();
    const token = await issueOfflineAdminToken(kp.privateKeyPem, {
      sub: admin.userId,
      email: admin.email,
      deviceId,
      authMethod: (authMethod ?? 'password') as 'biometric' | 'usb_key' | 'totp',
      scope: 'offline:admin',
    });

    res.json({
      token,
      publicKey: kp.publicKeyPem,
      expiresIn: 900,
      isOffline: true,
    });
  } catch (err) {
    console.error('[offline token]', err);
    res.status(500).json({ error: 'internal_error' });
  }
});

export const adminAuthRouter = router;
export const adminAuthInternals = { digest, deviceHash };
