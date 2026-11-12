import { Router, type Request, type Response } from 'express';
import * as crypto from 'node:crypto';
import nodemailer from 'nodemailer';
import { query, withTransaction } from '../database/pool.js';
import { generateId } from '../utils/id.js';

const router = Router();
const SESSION_MINUTES = 15;
const OTP_MINUTES = 5;
const OTP_MAX_ATTEMPTS = 5;

function digest(value: string): string {
  return crypto.createHash('sha256').update(value).digest('hex');
}
function safeEqual(a: string, b: string): boolean {
  const aa = Buffer.from(a);
  const bb = Buffer.from(b);
  return aa.length === bb.length && crypto.timingSafeEqual(aa as unknown as Uint8Array, bb as unknown as Uint8Array);
}
function configuredAdmin(): { email: string; password: string } {
  return {
    email: process.env['ADMIN_EMAIL'] ?? 'admin@example.com',
    password: process.env['ADMIN_PASSWORD'] ?? '',
  };
}
function issueToken(): string { return crypto.randomBytes(32).toString('base64url'); }
function issueOtp(): string { return String(crypto.randomInt(100000, 1000000)); }
function deviceHash(deviceId: string): string { return digest(`secureauth-device:${deviceId}`); }
async function deliverOtp(email: string, code: string): Promise<void> {
  const host = process.env['SMTP_HOST'];
  if (!host) {
    console.info(`[SecureAuth] Admin device OTP for ${email}: ${code}`);
    return;
  }
  const transport = nodemailer.createTransport({
    host,
    port: Number(process.env['SMTP_PORT'] ?? 587),
    secure: process.env['SMTP_SECURE'] === 'true',
    auth: process.env['SMTP_USER'] ? { user: process.env['SMTP_USER'], pass: process.env['SMTP_PASS'] } : undefined,
  });
  await transport.sendMail({
    from: process.env['SMTP_FROM'] ?? `SecureAuth <${email}>`,
    to: email,
    subject: 'SecureAuth device verification code',
    text: `Your SecureAuth admin device verification code is ${code}. It expires in ${OTP_MINUTES} minutes.`,
  });
}

async function createSession(device: string): Promise<string> {
  const token = issueToken();
  await query(
    `INSERT INTO admin_sessions (id, token_hash, device_hash, expires_at)
     VALUES ($1, $2, $3, NOW() + INTERVAL '${SESSION_MINUTES} minutes')`,
    [generateId(), digest(token), deviceHash(device)],
  );
  return token;
}

router.post('/login', async (req: Request, res: Response) => {
  const { email, password, deviceId } = req.body as { email?: string; password?: string; deviceId?: string };
  const admin = configuredAdmin();
  if (!email || !password || !deviceId || !admin.password ||
      !safeEqual(email.trim().toLowerCase(), admin.email.trim().toLowerCase()) ||
      !safeEqual(password, admin.password)) {
    res.status(401).json({ error: 'invalid_admin_credentials' });
    return;
  }
  const hash = deviceHash(deviceId);
  const known = await query<{ id: string }>(
    `SELECT id FROM admin_devices WHERE device_hash = $1 AND revoked_at IS NULL`, [hash],
  );
  if (known[0]) {
    const token = await createSession(deviceId);
    res.json({ status: 'authenticated', token, expiresInSeconds: SESSION_MINUTES * 60 });
    return;
  }
  const code = issueOtp();
  await query(
    `INSERT INTO admin_otp_challenges (id, device_hash, code_hash, expires_at)
     VALUES ($1, $2, $3, NOW() + INTERVAL '${OTP_MINUTES} minutes')`,
    [generateId(), hash, digest(code)],
  );
  // Production deployments should wire this to SMTP/SMS. Never expose the code in production.
  await deliverOtp(admin.email, code);
  res.json({
    status: 'otp_required',
    challengeExpiresInSeconds: OTP_MINUTES * 60,
    ...(process.env['NODE_ENV'] !== 'production' ? { devOtp: code } : {}),
  });
});

router.post('/verify-otp', async (req: Request, res: Response) => {
  const { email, password, deviceId, otp, label } = req.body as {
    email?: string; password?: string; deviceId?: string; otp?: string; label?: string;
  };
  const admin = configuredAdmin();
  if (!email || !password || !deviceId || !otp || !admin.password ||
      !safeEqual(email.trim().toLowerCase(), admin.email.trim().toLowerCase()) ||
      !safeEqual(password, admin.password)) {
    res.status(401).json({ error: 'invalid_admin_credentials' });
    return;
  }
  const hash = deviceHash(deviceId);
  const rows = await query<{ id: string; code_hash: string; attempts: number }>(
    `SELECT id, code_hash, attempts FROM admin_otp_challenges
     WHERE device_hash = $1 AND consumed_at IS NULL AND expires_at > NOW()
     ORDER BY created_at DESC LIMIT 1`, [hash],
  );
  const challenge = rows[0];
  if (!challenge || challenge.attempts >= OTP_MAX_ATTEMPTS) {
    res.status(422).json({ error: 'invalid_or_expired_otp' });
    return;
  }
  await query(`UPDATE admin_otp_challenges SET attempts = attempts + 1 WHERE id = $1`, [challenge.id]);
  if (!safeEqual(digest(otp.replace(/\s/g, '')), challenge.code_hash)) {
    res.status(422).json({ error: 'invalid_or_expired_otp' });
    return;
  }
  const token = await withTransaction(async (client) => {
    await client.query(`UPDATE admin_otp_challenges SET consumed_at = NOW() WHERE id = $1`, [challenge.id]);
    await client.query(
      `INSERT INTO admin_devices (id, device_hash, label) VALUES ($1, $2, $3)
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
  res.json({ status: 'authenticated', token, expiresInSeconds: SESSION_MINUTES * 60 });
});

router.get('/session', async (req: Request, res: Response) => {
  const token = req.headers.authorization?.startsWith('Bearer ')
    ? req.headers.authorization.slice(7) : '';
  if (!token) { res.status(401).json({ error: 'unauthorized' }); return; }
  const rows = await query<{ expires_at: Date }>(
    `SELECT expires_at FROM admin_sessions WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > NOW()`,
    [digest(token)],
  );
  if (!rows[0]) { res.status(401).json({ error: 'session_expired' }); return; }
  res.json({ authenticated: true, expiresAt: rows[0].expires_at });
});

router.post('/logout', async (req: Request, res: Response) => {
  const token = req.headers.authorization?.startsWith('Bearer ')
    ? req.headers.authorization.slice(7) : '';
  if (token) await query(`UPDATE admin_sessions SET revoked_at = NOW() WHERE token_hash = $1`, [digest(token)]);
  res.json({ success: true });
});

export const adminAuthRouter = router;
export const adminAuthInternals = { digest, deviceHash };
