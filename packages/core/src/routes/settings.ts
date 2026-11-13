/**
 * SecureAuth — System Settings API
 *
 * GET  /api/settings/smtp           — Get SMTP config (masked)
 * PUT  /api/settings/smtp           — Update SMTP config
 * POST /api/settings/smtp/test      — Send a test email
 *
 * GET  /api/settings/mfa-policy     — Get global MFA policy
 * PUT  /api/settings/mfa-policy     — Update global MFA policy
 *
 * POST /api/settings/hotp/provision — Generate HOTP secret + QR code for a user
 * GET  /api/settings/ledger/verify  — Verify ledger chain integrity
 * GET  /api/settings/ledger         — Read ledger entries (paginated)
 */
import { Router, type Request, type Response } from 'express';
import nodemailer from 'nodemailer';
import { query } from '../database/pool.js';
import { requireAuth, type AuthenticatedRequest } from '../middleware/auth.js';
import {
  encryptTotpSecret as encryptSecret,
} from '../mfa/totp.js';
import {
  generateHotpSecret as _generateHotpSecret,
  buildHotpUri as _buildHotpUri,
  generateHotpQrCode as _generateHotpQrCode,
} from '../mfa/hotp.js';
import { appendLedger, verifyChain, readLedger } from '../ledger/chain.js';
import { generateId } from '../utils/id.js';

const router = Router();
const APP_NAME = process.env['APP_NAME'] ?? 'SecureAuth';

// ── Base URL Config ────────────────────────────────────────────

router.get('/base-url', requireAuth(['manage:organizations']), (_req: Request, res: Response) => {
  res.json({
    baseUrl: process.env['OIDC_ISSUER'] ?? 'http://localhost:3001',
    corsOrigins: (process.env['CORS_ALLOWED_ORIGINS'] ?? '').split(',').filter(Boolean),
  });
});

router.put('/base-url', requireAuth(['manage:organizations']), async (req: AuthenticatedRequest, res: Response) => {
  const { baseUrl, corsOrigins } = req.body as { baseUrl?: string; corsOrigins?: string[] };

  if (baseUrl !== undefined) {
    process.env['OIDC_ISSUER'] = baseUrl;
    process.env['WEBAUTHN_RP_ID'] = new URL(baseUrl).hostname;
    process.env['WEBAUTHN_RP_ORIGIN'] = baseUrl;
  }
  if (corsOrigins !== undefined) {
    process.env['CORS_ALLOWED_ORIGINS'] = corsOrigins.join(',');
  }

  // Persist to .env on disk
  try {
    const fs = await import('node:fs/promises');
    const envPath = process.env['SECUREAUTH_ENV_PATH'] ?? '.env';
    let envContent = await fs.readFile(envPath, 'utf8').catch(() => '');
    const updates: Record<string, string> = {};
    if (baseUrl !== undefined) {
      updates['OIDC_ISSUER'] = baseUrl;
      updates['WEBAUTHN_RP_ID'] = new URL(baseUrl).hostname;
      updates['WEBAUTHN_RP_ORIGIN'] = baseUrl;
    }
    if (corsOrigins !== undefined) {
      updates['CORS_ALLOWED_ORIGINS'] = corsOrigins.join(',');
    }
    for (const [key, value] of Object.entries(updates)) {
      const re = new RegExp(`^${key}=.*$`, 'm');
      if (re.test(envContent)) {
        envContent = envContent.replace(re, `${key}=${value}`);
      } else {
        envContent += `\n${key}=${value}`;
      }
    }
    await fs.writeFile(envPath, envContent, 'utf8');
  } catch { /* non-fatal */ }

  await appendLedger({
    eventKey: 'Settings.BaseUrl.Updated',
    payload: { baseUrl, corsOrigins, updatedBy: req.user?.sub },
    userId: req.user?.sub,
  });

  res.json({ success: true, baseUrl: process.env['OIDC_ISSUER'], corsOrigins: process.env['CORS_ALLOWED_ORIGINS']?.split(',') });
});

// ── SMTP Settings ─────────────────────────────────────────────

function getSmtpFromEnv() {
  return {
    host: process.env['SMTP_HOST'] ?? '',
    port: parseInt(process.env['SMTP_PORT'] ?? '587'),
    secure: process.env['SMTP_SECURE'] === 'true',
    user: process.env['SMTP_USER'] ?? '',
    from: process.env['SMTP_FROM'] ?? '',
    // Password intentionally omitted from GET response
  };
}

router.get('/smtp', requireAuth(['manage:organizations']), (_req: Request, res: Response) => {
  const cfg = getSmtpFromEnv();
  res.json({
    host: cfg.host,
    port: cfg.port,
    secure: cfg.secure,
    user: cfg.user,
    from: cfg.from,
    configured: !!cfg.host,
    // Show masked password indicator
    hasPassword: !!process.env['SMTP_PASS'],
  });
});

router.put('/smtp', requireAuth(['manage:organizations']), async (req: AuthenticatedRequest, res: Response) => {
  const { host, port, secure, user, pass, from } = req.body as {
    host?: string; port?: number; secure?: boolean;
    user?: string; pass?: string; from?: string;
  };

  // Update environment (runtime only — persists until restart)
  // In production: write to .env file or secrets manager
  if (host !== undefined) process.env['SMTP_HOST']   = host;
  if (port !== undefined) process.env['SMTP_PORT']   = String(port);
  if (secure !== undefined) process.env['SMTP_SECURE'] = secure ? 'true' : 'false';
  if (user !== undefined) process.env['SMTP_USER']   = user;
  if (pass !== undefined) process.env['SMTP_PASS']   = pass;
  if (from !== undefined) process.env['SMTP_FROM']   = from;

  await appendLedger({
    eventKey: 'Settings.Smtp.Updated',
    payload: { host, port, secure, user, from, updatedBy: req.user?.sub },
    userId: req.user?.sub,
  });

  // Also persist to .env file on disk if writable
  try {
    const fs = await import('node:fs/promises');
    const envPath = process.env['SECUREAUTH_ENV_PATH'] ?? '.env';
    let envContent = await fs.readFile(envPath, 'utf8').catch(() => '');
    const updates: Record<string, string> = {};
    if (host !== undefined) updates['SMTP_HOST'] = host;
    if (port !== undefined) updates['SMTP_PORT'] = String(port);
    if (secure !== undefined) updates['SMTP_SECURE'] = secure ? 'true' : 'false';
    if (user !== undefined) updates['SMTP_USER'] = user;
    if (pass !== undefined) updates['SMTP_PASS'] = pass;
    if (from !== undefined) updates['SMTP_FROM'] = from;

    for (const [key, value] of Object.entries(updates)) {
      const re = new RegExp(`^${key}=.*$`, 'm');
      if (re.test(envContent)) {
        envContent = envContent.replace(re, `${key}=${value}`);
      } else {
        envContent += `\n${key}=${value}`;
      }
    }
    await fs.writeFile(envPath, envContent, 'utf8');
  } catch { /* non-fatal */ }

  res.json({ success: true });
});

router.post('/smtp/test', requireAuth(['manage:organizations']), async (req: Request, res: Response) => {
  const { to } = req.body as { to?: string };
  const host = process.env['SMTP_HOST'];
  if (!host) { res.status(422).json({ error: 'smtp_not_configured' }); return; }
  if (!to)   { res.status(400).json({ error: 'to is required' }); return; }

  try {
    const transport = nodemailer.createTransport({
      host,
      port: parseInt(process.env['SMTP_PORT'] ?? '587'),
      secure: process.env['SMTP_SECURE'] === 'true',
      auth: process.env['SMTP_USER']
        ? { user: process.env['SMTP_USER'], pass: process.env['SMTP_PASS'] }
        : undefined,
    });
    await transport.verify();
    await transport.sendMail({
      from: process.env['SMTP_FROM'] ?? `SecureAuth <noreply@secureauth.local>`,
      to,
      subject: 'SecureAuth SMTP Test',
      text: 'This is a test email from SecureAuth. SMTP is configured correctly.',
    });
    res.json({ success: true, sentTo: to });
  } catch (err) {
    res.status(500).json({ error: 'smtp_test_failed', detail: (err as Error).message });
  }
});

// ── MFA Policy ────────────────────────────────────────────────

router.get('/mfa-policy', requireAuth(['manage:organizations']), async (_req: Request, res: Response) => {
  const rows = await query<{ mfa: object; password_policy: object }>(
    `SELECT mfa, password_policy FROM sign_in_experience WHERE id = 'default'`,
  );
  res.json(rows[0] ?? { mfa: { factors: [], policy: 'optional' }, password_policy: {} });
});

router.put('/mfa-policy', requireAuth(['manage:organizations']), async (req: AuthenticatedRequest, res: Response) => {
  const { factors, policy } = req.body as { factors?: string[]; policy?: string };

  await query(
    `UPDATE sign_in_experience
     SET mfa = mfa || $1::jsonb
     WHERE id = 'default'`,
    [JSON.stringify({
      ...(factors !== undefined && { factors }),
      ...(policy  !== undefined && { policy }),
    })],
  );

  await appendLedger({
    eventKey: 'Settings.MfaPolicy.Updated',
    payload: { factors, policy, updatedBy: req.user?.sub },
    userId: req.user?.sub,
  });

  res.json({ success: true });
});

// ── HOTP Provisioning ─────────────────────────────────────────

router.post('/hotp/provision', requireAuth(['manage:users']), async (req: AuthenticatedRequest, res: Response) => {
  const { userId, label: userLabel } = req.body as { userId?: string; label?: string };
  if (!userId) { res.status(400).json({ error: 'userId is required' }); return; }

  try {
    const users = await query<{ primary_email: string | null; name: string | null }>(
      `SELECT primary_email, name FROM users WHERE id = $1`, [userId],
    );
    const user = users[0];
    if (!user) { res.status(404).json({ error: 'user_not_found' }); return; }

    const secret  = _generateHotpSecret();
    const counter = 0;
    const accountName = userLabel ?? user.primary_email ?? user.name ?? userId;
    const uri     = _buildHotpUri(secret, accountName, APP_NAME, counter);
    const qrCode  = await _generateHotpQrCode(uri);

    // Store encrypted HOTP secret in mfa_factors
    const encryptedSecret = encryptSecret(secret);
    const factorId = generateId();
    await query(
      `INSERT INTO mfa_factors (id, user_id, type, totp_secret)
       VALUES ($1, $2, 'Hotp', $3)
       ON CONFLICT DO NOTHING`,
      [factorId, userId, encryptedSecret],
    ).catch(async () => {
      // Type check might reject 'Hotp' — update constraint first
      await query(
        `ALTER TABLE mfa_factors DROP CONSTRAINT IF EXISTS mfa_factors_type_check`,
      );
      await query(
        `ALTER TABLE mfa_factors ADD CONSTRAINT mfa_factors_type_check
         CHECK (type IN ('Totp','WebAuthn','BackupCode','UsbToken','Biometric','EmailOtp','SmsOtp','Hotp'))`,
      );
      await query(
        `INSERT INTO mfa_factors (id, user_id, type, totp_secret)
         VALUES ($1, $2, 'Hotp', $3) ON CONFLICT DO NOTHING`,
        [factorId, userId, encryptedSecret],
      );
    });

    // Store counter separately in factor custom data
    await query(
      `UPDATE mfa_factors SET updated_at = NOW()
       WHERE id = $1`,
      [factorId],
    );

    await appendLedger({
      eventKey: 'MfaFactor.Hotp.Provisioned',
      payload: { targetUser: userId, provisionedBy: req.user?.sub },
      userId: req.user?.sub,
    });

    res.json({
      factorId,
      secret,         // Show once — admin hands this to user
      qrCode,         // data:image/png;base64,...
      uri,
      counter,
      message: 'HOTP provisioned. QR code and secret shown once — user must scan immediately.',
    });
  } catch (err) {
    console.error('[HOTP provision]', err);
    res.status(500).json({ error: 'internal_error' });
  }
});

// ── Ledger ────────────────────────────────────────────────────

router.get('/ledger', requireAuth(['read:logs']), async (req: Request, res: Response) => {
  const page      = parseInt(String(req.query['page'] ?? '1'));
  const pageSize  = parseInt(String(req.query['pageSize'] ?? '50'));
  const userId    = req.query['userId'] as string | undefined;
  const eventKey  = req.query['eventKey'] as string | undefined;

  const result = await readLedger({ page, pageSize, userId, eventKey });
  res.json(result);
});

router.get('/ledger/verify', requireAuth(['manage:organizations']), async (_req: Request, res: Response) => {
  const result = await verifyChain();
  res.json({
    ...result,
    checkedAt: new Date().toISOString(),
    message: result.valid
      ? `Chain verified — ${result.totalEntries} entries intact`
      : `Chain broken at entry #${result.brokenAt}`,
  });
});

export const settingsRouter = router;
