/**
 * SecureAuth — MFA Routes (Experience API)
 *
 * POST /api/experience/mfa/totp/bind          — Begin TOTP enrollment
 * POST /api/experience/mfa/totp/verify        — Verify TOTP enrollment
 * POST /api/experience/mfa/totp/validate      — Validate TOTP during sign-in
 * DELETE /api/experience/mfa/totp             — Remove TOTP factor
 *
 * POST /api/experience/mfa/webauthn/register/begin    — Begin WebAuthn registration
 * POST /api/experience/mfa/webauthn/register/complete — Complete WebAuthn registration
 * POST /api/experience/mfa/webauthn/authenticate/begin    — Begin WebAuthn auth
 * POST /api/experience/mfa/webauthn/authenticate/complete — Complete WebAuthn auth
 * DELETE /api/experience/mfa/webauthn/:credentialId   — Remove WebAuthn credential
 *
 * POST /api/experience/mfa/backup-codes/generate  — Generate/regenerate backup codes
 * POST /api/experience/mfa/backup-codes/verify    — Verify a backup code during sign-in
 *
 * GET  /api/experience/mfa/status             — Get current user's MFA factor list
 */
import { Router, type Request, type Response } from 'express';
import { generateId } from '../utils/id.js';
import {
  generateTotpSecret,
  buildTotpUri,
  generateTotpQrCode,
  verifyTotp,
  encryptTotpSecret,
  decryptTotpSecret,
} from '../mfa/totp.js';
import {
  beginWebAuthnRegistration,
  completeWebAuthnRegistration,
  beginWebAuthnAuthentication,
  completeWebAuthnAuthentication,
  type WebAuthnCredential,
} from '../mfa/webauthn.js';
import {
  generateBackupCodes,
  hashBackupCodes,
  verifyBackupCode,
} from '../mfa/backupCodes.js';
import { query, withTransaction } from '../database/pool.js';
import { requireAuth, type AuthenticatedRequest } from '../middleware/auth.js';

const router = Router();
const APP_NAME = process.env['APP_NAME'] ?? 'SecureAuth';

async function recordInteractionFactor(req: Request, userId: string, factor: string): Promise<void> {
  const interactionUid = req.headers['x-interaction-uid'];
  if (typeof interactionUid !== 'string') return;
  await query(
    `UPDATE sign_in_sessions
     SET verified_factors = CASE WHEN $1 = ANY(verified_factors) THEN verified_factors ELSE array_append(verified_factors, $1) END
     WHERE interaction_uid = $2 AND user_id = $3 AND expires_at > NOW() AND completed_at IS NULL`,
    [factor, interactionUid, userId],
  );
}

// ── TOTP ──────────────────────────────────────────────────────

/** Step 1: Generate a TOTP secret and return QR code to the user */
router.post(
  '/totp/bind',
  requireAuth(),
  async (req: AuthenticatedRequest, res: Response) => {
    const userId = req.user!.sub;
    try {
      // Check if TOTP already enrolled
      const existing = await query(
        `SELECT id FROM mfa_factors WHERE user_id = $1 AND type = 'Totp'`,
        [userId],
      );
      if (existing.length > 0) {
        res.status(409).json({ error: 'totp_already_enrolled' });
        return;
      }

      // Fetch user's email/name for the QR code label
      const users = await query<{ primary_email: string | null; name: string | null }>(
        `SELECT primary_email, name FROM users WHERE id = $1`,
        [userId],
      );
      const user = users[0];
      const accountName = user?.primary_email ?? user?.name ?? userId;

      const secret = generateTotpSecret();
      const uri = buildTotpUri(secret, accountName, APP_NAME);
      const qrCode = await generateTotpQrCode(uri);

      // Store the plaintext secret in session temporarily (not in DB yet)
      // In production: store in encrypted session or Redis with TTL
      res.json({
        secret,         // show to user for manual entry
        qrCode,         // data:image/png;base64,...
        uri,            // otpauth:// URI
        message: 'Scan the QR code with your authenticator app, then verify with /totp/verify',
      });
    } catch (err) {
      console.error('[MFA TOTP bind]', err);
      res.status(500).json({ error: 'internal_error' });
    }
  },
);

/** Step 2: Verify TOTP code to complete enrollment */
router.post(
  '/totp/verify',
  requireAuth(),
  async (req: AuthenticatedRequest, res: Response) => {
    const userId = req.user!.sub;
    const { secret, code } = req.body as { secret?: string; code?: string };

    if (!secret || !code) {
      res.status(400).json({ error: 'secret and code are required' });
      return;
    }

    const isValid = verifyTotp(code, secret, userId);
    if (!isValid) {
      res.status(422).json({ error: 'invalid_totp_code' });
      return;
    }

    try {
      const encryptedSecret = encryptTotpSecret(secret);
      const id = generateId();
      await query(
        `INSERT INTO mfa_factors (id, user_id, type, totp_secret)
         VALUES ($1, $2, 'Totp', $3)`,
        [id, userId, encryptedSecret],
      );

      // Auto-generate backup codes on TOTP enrollment
      const plainCodes = generateBackupCodes();
      const hashedCodes = await hashBackupCodes(plainCodes);
      const backupId = generateId();
      await query(
        `INSERT INTO mfa_factors (id, user_id, type, backup_codes)
         VALUES ($1, $2, 'BackupCode', null)
         ON CONFLICT DO NOTHING`,
        [backupId, userId],
      );
      await query(
        `UPDATE mfa_factors SET backup_codes = $1 WHERE user_id = $2 AND type = 'BackupCode'`,
        [hashedCodes, userId],
      );

      res.json({
        success: true,
        factorId: id,
        backupCodes: plainCodes,  // show ONCE — user must save these
        message: 'TOTP enrolled successfully. Save your backup codes now.',
      });
    } catch (err) {
      console.error('[MFA TOTP verify]', err);
      res.status(500).json({ error: 'internal_error' });
    }
  },
);

/** Validate TOTP during sign-in MFA step */
router.post(
  '/totp/validate',
  requireAuth(),
  async (req: AuthenticatedRequest, res: Response) => {
    const userId = req.user!.sub;
    const { code } = req.body as { code?: string };

    if (!code) {
      res.status(400).json({ error: 'code is required' });
      return;
    }

    try {
      const rows = await query<{ totp_secret: string }>(
        `SELECT totp_secret FROM mfa_factors WHERE user_id = $1 AND type = 'Totp'`,
        [userId],
      );
      if (rows.length === 0) {
        res.status(404).json({ error: 'totp_not_enrolled' });
        return;
      }

      const secret = decryptTotpSecret(rows[0]!.totp_secret);
      const isValid = verifyTotp(code, secret, userId);

      if (!isValid) {
        res.status(422).json({ error: 'invalid_totp_code' });
        return;
      }

      await query(
        `UPDATE users SET mfa_verified_at = NOW() WHERE id = $1`,
        [userId],
      );
      await recordInteractionFactor(req, userId, 'Totp');
      res.json({ success: true, mfaMethod: 'Totp' });
    } catch (err) {
      console.error('[MFA TOTP validate]', err);
      res.status(500).json({ error: 'internal_error' });
    }
  },
);

/** Remove TOTP factor */
router.delete(
  '/totp',
  requireAuth(),
  async (req: AuthenticatedRequest, res: Response) => {
    const userId = req.user!.sub;
    await query(
      `DELETE FROM mfa_factors WHERE user_id = $1 AND type = 'Totp'`,
      [userId],
    );
    res.json({ success: true });
  },
);

// ── WebAuthn ─────────────────────────────────────────────────

router.post(
  '/webauthn/register/begin',
  requireAuth(),
  async (req: AuthenticatedRequest, res: Response) => {
    const userId = req.user!.sub;
    const users = await query<{ name: string | null; primary_email: string | null }>(
      `SELECT name, primary_email FROM users WHERE id = $1`,
      [userId],
    );
    const user = users[0];
    const displayName = user?.name ?? user?.primary_email ?? userId;

    const existing = await query<{ webauthn_credential_id: string }>(
      `SELECT webauthn_credential_id FROM mfa_factors
       WHERE user_id = $1 AND type = 'WebAuthn'`,
      [userId],
    );

    const credentials: WebAuthnCredential[] = existing.map((r) => ({
      id: r.webauthn_credential_id,
      publicKey: new Uint8Array(),
      counter: 0,
    }));

    const options = await beginWebAuthnRegistration(
      userId,
      user?.primary_email ?? userId,
      displayName,
      credentials,
    );

    res.json(options);
  },
);

router.post(
  '/webauthn/register/complete',
  requireAuth(),
  async (req: AuthenticatedRequest, res: Response) => {
    const userId = req.user!.sub;
    try {
      const verification = await completeWebAuthnRegistration(userId, req.body);
      if (!verification.verified || !verification.registrationInfo) {
        res.status(422).json({ error: 'webauthn_verification_failed' });
        return;
      }

      const { credentialID, credentialPublicKey, counter, aaguid } = verification.registrationInfo;
      const transports: string[] = [];
      const id = generateId();

      await query(
        `INSERT INTO mfa_factors
         (id, user_id, type, webauthn_credential_id, webauthn_public_key,
          webauthn_counter, webauthn_transports, webauthn_aaguid)
         VALUES ($1, $2, 'WebAuthn', $3, $4, $5, $6, $7)`,
        [
          id,
          userId,
          credentialID,
          Buffer.from(credentialPublicKey).toString('base64'),
          counter,
          transports ?? [],
          aaguid,
        ],
      );

      res.json({ success: true, factorId: id, credentialId: credentialID });
    } catch (err) {
      console.error('[WebAuthn register complete]', err);
      res.status(500).json({ error: 'internal_error' });
    }
  },
);

router.post(
  '/webauthn/authenticate/begin',
  requireAuth(),
  async (req: AuthenticatedRequest, res: Response) => {
    const userId = req.user!.sub;
    const sessionId = req.headers['x-session-id'] as string ?? userId;

    const rows = await query<{
      webauthn_credential_id: string;
      webauthn_transports: string[];
    }>(
      `SELECT webauthn_credential_id, webauthn_transports
       FROM mfa_factors WHERE user_id = $1 AND type = 'WebAuthn'`,
      [userId],
    );

    const credentials: WebAuthnCredential[] = rows.map((r) => ({
      id: r.webauthn_credential_id,
      publicKey: new Uint8Array(),
      counter: 0,
      transports: r.webauthn_transports,
    }));

    const options = await beginWebAuthnAuthentication(sessionId, credentials);
    res.json(options);
  },
);

router.post(
  '/webauthn/authenticate/complete',
  requireAuth(),
  async (req: AuthenticatedRequest, res: Response) => {
    const userId = req.user!.sub;
    const sessionId = req.headers['x-session-id'] as string ?? userId;
    const credentialId = (req.body as { id?: string }).id;

    if (!credentialId) {
      res.status(400).json({ error: 'credentialId is required' });
      return;
    }

    try {
      const rows = await query<{
        id: string;
        webauthn_credential_id: string;
        webauthn_public_key: string;
        webauthn_counter: number;
        webauthn_transports: string[];
      }>(
        `SELECT id, webauthn_credential_id, webauthn_public_key,
                webauthn_counter, webauthn_transports
         FROM mfa_factors
         WHERE user_id = $1 AND type = 'WebAuthn' AND webauthn_credential_id = $2`,
        [userId, credentialId],
      );

      const factor = rows[0];
      if (!factor) {
        res.status(404).json({ error: 'credential_not_found' });
        return;
      }

      const credential: WebAuthnCredential = {
        id: factor.webauthn_credential_id,
        publicKey: new Uint8Array(Buffer.from(factor.webauthn_public_key, 'base64')),
        counter: factor.webauthn_counter,
        transports: factor.webauthn_transports,
      };

      const verification = await completeWebAuthnAuthentication(
        sessionId,
        req.body,
        credential,
      );

      if (!verification.verified) {
        res.status(422).json({ error: 'webauthn_authentication_failed' });
        return;
      }

      // Update counter (replay prevention)
      await query(
        `UPDATE mfa_factors SET webauthn_counter = $1, updated_at = NOW()
         WHERE id = $2`,
        [verification.authenticationInfo.newCounter, factor.id],
      );

      await query(
        `UPDATE users SET mfa_verified_at = NOW() WHERE id = $1`,
        [userId],
      );
      await recordInteractionFactor(req, userId, 'WebAuthn');

      res.json({ success: true, mfaMethod: 'WebAuthn' });
    } catch (err) {
      console.error('[WebAuthn auth complete]', err);
      res.status(500).json({ error: 'internal_error' });
    }
  },
);

router.delete(
  '/webauthn/:credentialId',
  requireAuth(),
  async (req: AuthenticatedRequest, res: Response) => {
    const userId = req.user!.sub;
    const { credentialId } = req.params;
    await query(
      `DELETE FROM mfa_factors
       WHERE user_id = $1 AND type = 'WebAuthn' AND webauthn_credential_id = $2`,
      [userId, credentialId],
    );
    res.json({ success: true });
  },
);

// ── Backup Codes ──────────────────────────────────────────────

router.post(
  '/backup-codes/generate',
  requireAuth(),
  async (req: AuthenticatedRequest, res: Response) => {
    const userId = req.user!.sub;
    try {
      const plainCodes = generateBackupCodes();
      const hashedCodes = await hashBackupCodes(plainCodes);

      await withTransaction(async (client) => {
        await client.query(
          `DELETE FROM mfa_factors WHERE user_id = $1 AND type = 'BackupCode'`,
          [userId],
        );
        await client.query(
          `INSERT INTO mfa_factors (id, user_id, type, backup_codes)
           VALUES ($1, $2, 'BackupCode', $3)`,
          [generateId(), userId, hashedCodes],
        );
      });

      res.json({
        backupCodes: plainCodes,
        message: 'Save these codes securely. They will not be shown again.',
      });
    } catch (err) {
      console.error('[Backup codes generate]', err);
      res.status(500).json({ error: 'internal_error' });
    }
  },
);

router.post(
  '/backup-codes/verify',
  requireAuth(),
  async (req: AuthenticatedRequest, res: Response) => {
    const userId = req.user!.sub;
    const { code } = req.body as { code?: string };

    if (!code) {
      res.status(400).json({ error: 'code is required' });
      return;
    }

    try {
      const rows = await query<{ id: string; backup_codes: string[] }>(
        `SELECT id, backup_codes FROM mfa_factors
         WHERE user_id = $1 AND type = 'BackupCode'`,
        [userId],
      );
      const factor = rows[0];
      if (!factor?.backup_codes?.length) {
        res.status(404).json({ error: 'backup_codes_not_found' });
        return;
      }

      const matchIndex = await verifyBackupCode(code, factor.backup_codes);
      if (matchIndex === -1) {
        res.status(422).json({ error: 'invalid_backup_code' });
        return;
      }

      // Remove used code — but always keep at least 1 code so superadmin
      // permanent backup codes survive. If this was the last code, keep it.
      const updatedCodes = factor.backup_codes.length > 1
        ? factor.backup_codes.filter((_, i) => i !== matchIndex)
        : factor.backup_codes; // last code: keep it (permanent emergency access)
      await query(
        `UPDATE mfa_factors SET backup_codes = $1 WHERE id = $2`,
        [updatedCodes, factor.id],
      );

      await query(
        `UPDATE users SET mfa_verified_at = NOW() WHERE id = $1`,
        [userId],
      );
      await recordInteractionFactor(req, userId, 'BackupCode');

      res.json({
        success: true,
        mfaMethod: 'BackupCode',
        remainingCodes: updatedCodes.length,
        warning: updatedCodes.length <= 3
          ? 'You have few backup codes remaining. Consider regenerating them.'
          : undefined,
      });
    } catch (err) {
      console.error('[Backup codes verify]', err);
      res.status(500).json({ error: 'internal_error' });
    }
  },
);

// ── Backup Codes: Offline Verify (no session required) ───────
// Rate-limited endpoint for offline mode: accepts a code and finds the matching
// user by role (superadmin only). This is intentionally restrictive:
//   - Only superadmin backup codes can be verified this way
//   - Hard rate-limited to 5 attempts per minute per IP
//   - Code is normalised to uppercase before matching
import rateLimit from 'express-rate-limit';
const offlineBackupLimiter = rateLimit({ windowMs: 60_000, max: 5, message: { error: 'too_many_attempts' } });

router.post('/backup-codes/offline-verify', offlineBackupLimiter, async (req: Request, res: Response) => {
  const { code, role } = req.body as { code?: string; role?: string };
  if (!code) { res.status(400).json({ error: 'code is required' }); return; }

  // Only superadmin can use the unauthenticated offline path
  if (role !== 'superadmin') {
    res.status(403).json({ error: 'offline_verify_restricted_to_superadmin' });
    return;
  }

  try {
    const normalised = code.replace(/[\s-]/g, '').toUpperCase();

    // Find superadmin users (role_names contains 'superadmin')
    const admins = await query<{ id: string }>(
      `SELECT u.id FROM users u
       WHERE u.role_names && ARRAY['superadmin']
         AND u.status = 'active' AND NOT u.is_suspended`,
    );

    for (const admin of admins) {
      const rows = await query<{ id: string; backup_codes: string[] }>(
        `SELECT id, backup_codes FROM mfa_factors WHERE user_id = $1 AND type = 'BackupCode'`,
        [admin.id],
      );
      const factor = rows[0];
      if (!factor?.backup_codes?.length) continue;

      const matchIndex = await verifyBackupCode(normalised, factor.backup_codes);
      if (matchIndex !== -1) {
        // Keep the last code (permanent emergency access — never consume to empty)
        if (factor.backup_codes.length > 1) {
          const updated = factor.backup_codes.filter((_, i) => i !== matchIndex);
          await query(`UPDATE mfa_factors SET backup_codes = $1 WHERE id = $2`, [updated, factor.id]);
        }
        await query(`UPDATE users SET mfa_verified_at = NOW() WHERE id = $1`, [admin.id]);
        res.json({ success: true, userId: admin.id });
        return;
      }
    }

    res.status(422).json({ error: 'invalid_backup_code' });
  } catch (err) {
    console.error('[backup-codes/offline-verify]', err);
    res.status(500).json({ error: 'internal_error' });
  }
});

// ── MFA Status ────────────────────────────────────────────────

router.get(
  '/status',
  requireAuth(),
  async (req: AuthenticatedRequest, res: Response) => {
    const userId = req.user!.sub;
    const rows = await query<{
      type: string;
      created_at: Date;
      updated_at: Date;
      webauthn_credential_id: string | null;
      webauthn_aaguid: string | null;
      backup_codes: string[] | null;
    }>(
      `SELECT type, created_at, updated_at,
              webauthn_credential_id, webauthn_aaguid, backup_codes
       FROM mfa_factors WHERE user_id = $1`,
      [userId],
    );

    const factors = rows.map((r) => ({
      type: r.type,
      createdAt: r.created_at,
      updatedAt: r.updated_at,
      ...(r.type === 'WebAuthn' && {
        credentialId: r.webauthn_credential_id,
        aaguid: r.webauthn_aaguid,
      }),
      ...(r.type === 'BackupCode' && {
        remainingCodes: r.backup_codes?.length ?? 0,
      }),
    }));

    res.json({ factors });
  },
);



// ═══════════════════════════════════════════════════════════════
// BIOMETRIC, USB TOKEN, OTP, OFFLINE ADMIN — NEW ROUTES
// ═══════════════════════════════════════════════════════════════

import {
  generateBiometricChallenge,
  verifyBiometricSignature,
  validateDeviceKeyRegistration,
  type DeviceKeyRegistration,
} from '../mfa/biometric.js';
import {
  generateUsbChallenge,
  verifyUsbKeyResponse,
  hashUsbKey,
  generateUsbEncryptionKey,
} from '../mfa/usbToken.js';
import {
  issueOfflineAdminToken,
  generateOfflineKeyPair,
  createOfflineAuditEntry,
  type OfflineKeyPair,
} from '../mfa/offlineAdmin.js';
import * as crypto from 'node:crypto';

// In-memory offline keypair store — in production persist to encrypted file/keychain
let _offlineKeyPair: OfflineKeyPair | null = null;
async function getOfflineKeyPair(): Promise<OfflineKeyPair> {
  if (!_offlineKeyPair) _offlineKeyPair = await generateOfflineKeyPair();
  return _offlineKeyPair;
}

// ── Biometric: Issue challenge ────────────────────────────────
router.post('/biometric/challenge', async (req: Request, res: Response) => {
  const { deviceId } = req.body as { deviceId?: string };
  if (!deviceId) { res.status(400).json({ error: 'deviceId is required' }); return; }
  const challenge = generateBiometricChallenge(deviceId);
  res.json({ challenge, expiresIn: 90 });
});

// ── Biometric: Enroll device public key ───────────────────────
router.post('/biometric/enroll', requireAuth(), async (req: AuthenticatedRequest, res: Response) => {
  const userId = req.user!.sub;
  const reg = req.body as DeviceKeyRegistration & { deviceId: string; publicKeySpkiB64: string; algorithm?: string; platform?: string; deviceName?: string };

  const validation = validateDeviceKeyRegistration({
    deviceId: reg.deviceId,
    userId,
    publicKeySpkiB64: reg.publicKeySpkiB64,
    algorithm: (reg.algorithm ?? 'ES256') as 'ES256' | 'RS256',
    platform: (reg.platform ?? 'android') as 'android' | 'ios' | 'windows' | 'linux' | 'macos',
    deviceName: reg.deviceName ?? 'Unknown device',
  });
  if (!validation.valid) { res.status(400).json({ error: validation.reason }); return; }

  try {
    const id = generateId();
    await query(
      `INSERT INTO device_keys (id, user_id, device_id, device_name, platform, algorithm, public_key_spki_b64, attestation)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
       ON CONFLICT (user_id, device_id) DO UPDATE
         SET public_key_spki_b64 = $7, algorithm = $6, updated_at = NOW()`,
      [id, userId, reg.deviceId, reg.deviceName ?? 'Device', reg.platform ?? 'android',
       reg.algorithm ?? 'ES256', reg.publicKeySpkiB64, (reg as { attestation?: unknown }).attestation ?? null],
    ).catch(() =>
      // Fallback if updated_at column doesn't exist yet
      query(
        `INSERT INTO device_keys (id, user_id, device_id, device_name, platform, algorithm, public_key_spki_b64)
         VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (user_id, device_id) DO NOTHING`,
        [id, userId, reg.deviceId, reg.deviceName ?? 'Device', reg.platform ?? 'android',
         reg.algorithm ?? 'ES256', reg.publicKeySpkiB64],
      )
    );

    // Register as mfa_factors entry
    const factorId = generateId();
    await query(
      `INSERT INTO mfa_factors (id, user_id, type) VALUES ($1,$2,'Biometric') ON CONFLICT DO NOTHING`,
      [factorId, userId],
    );

    res.json({ success: true, deviceId: reg.deviceId });
  } catch (err) { console.error('[biometric enroll]', err); res.status(500).json({ error: 'internal_error' }); }
});

// ── Biometric: Verify signature ───────────────────────────────
router.post('/biometric/verify', requireAuth(), async (req: AuthenticatedRequest, res: Response) => {
  const userId = req.user!.sub;
  const { deviceId, signature } = req.body as { deviceId?: string; signature?: string };
  if (!deviceId || !signature) { res.status(400).json({ error: 'deviceId and signature required' }); return; }

  try {
    const rows = await query<{ public_key_spki_b64: string; algorithm: string }>(
      `SELECT public_key_spki_b64, algorithm FROM device_keys
       WHERE user_id = $1 AND device_id = $2 AND revoked_at IS NULL`,
      [userId, deviceId],
    );
    if (!rows[0]) { res.status(404).json({ error: 'device_not_enrolled' }); return; }

    const result = verifyBiometricSignature(
      deviceId, rows[0].public_key_spki_b64, signature,
      (rows[0].algorithm ?? 'ES256') as 'ES256' | 'RS256',
    );
    if (!result.valid) { res.status(422).json({ error: result.reason ?? 'biometric_verification_failed' }); return; }

    await query(`UPDATE device_keys SET last_used_at = NOW() WHERE user_id = $1 AND device_id = $2`, [userId, deviceId]);
    await query(`UPDATE users SET mfa_verified_at = NOW() WHERE id = $1`, [userId]);
    await recordInteractionFactor(req, userId, 'Biometric');
    res.json({ success: true, mfaMethod: 'Biometric' });
  } catch (err) { console.error('[biometric verify]', err); res.status(500).json({ error: 'internal_error' }); }
});

// ── USB: Generate new encryption key ─────────────────────────
router.post('/usb/generate', requireAuth(), async (_req: AuthenticatedRequest, res: Response) => {
  const { rawKeyHex } = generateUsbEncryptionKey();
  res.json({ rawKeyHex, message: 'Store this key on your USB drive. It will not be shown again.' });
});

// ── USB: Enroll key hash ──────────────────────────────────────
router.post('/usb/enroll', requireAuth(), async (req: AuthenticatedRequest, res: Response) => {
  const userId = req.user!.sub;
  const { rawKeyHex, label } = req.body as { rawKeyHex?: string; label?: string };
  if (!rawKeyHex) { res.status(400).json({ error: 'rawKeyHex is required' }); return; }

  try {
    const keyHash = hashUsbKey(rawKeyHex);
    const id = generateId();
    await query(
      `INSERT INTO usb_tokens (id, user_id, token_type, label, key_hash)
       VALUES ($1,$2,'symmetric',$3,$4) ON CONFLICT (key_hash) DO NOTHING`,
      [id, userId, label ?? 'USB Key', keyHash],
    );
    // Register as mfa_factors entry
    const factorId = generateId();
    await query(
      `INSERT INTO mfa_factors (id, user_id, type) VALUES ($1,$2,'UsbToken') ON CONFLICT DO NOTHING`,
      [factorId, userId],
    );
    res.json({ success: true, tokenId: id });
  } catch (err) { console.error('[usb enroll]', err); res.status(500).json({ error: 'internal_error' }); }
});

// ── USB: Issue challenge ──────────────────────────────────────
router.post('/usb/challenge', requireAuth(), async (req: AuthenticatedRequest, res: Response) => {
  const userId = req.user!.sub;
  const { tokenId } = req.body as { tokenId?: string };

  // Find first USB token for this user if no tokenId provided
  let resolvedTokenId = tokenId;
  if (!resolvedTokenId) {
    const rows = await query<{ id: string }>(
      `SELECT id FROM usb_tokens WHERE user_id = $1 AND token_type = 'symmetric' AND revoked_at IS NULL LIMIT 1`,
      [userId],
    );
    resolvedTokenId = rows[0]?.id;
  }
  if (!resolvedTokenId) { res.status(404).json({ error: 'no_usb_token_enrolled' }); return; }

  const challenge = generateUsbChallenge(resolvedTokenId);
  res.json({ challenge, tokenId: resolvedTokenId, expiresIn: 60 });
});

// ── USB: Verify HMAC response ─────────────────────────────────
router.post('/usb/verify', requireAuth(), async (req: AuthenticatedRequest, res: Response) => {
  const userId = req.user!.sub;
  const { tokenId, rawKeyHex, hmacResponse } = req.body as {
    tokenId?: string; rawKeyHex?: string; hmacResponse?: string;
  };
  if (!tokenId || !rawKeyHex || !hmacResponse) {
    res.status(400).json({ error: 'tokenId, rawKeyHex and hmacResponse are required' }); return;
  }

  try {
    // Verify token belongs to user
    const rows = await query<{ key_hash: string }>(
      `SELECT key_hash FROM usb_tokens WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL`,
      [tokenId, userId],
    );
    if (!rows[0]) { res.status(404).json({ error: 'token_not_found' }); return; }

    // Verify that rawKeyHex matches stored hash
    const submittedHash = hashUsbKey(rawKeyHex);
    if (submittedHash !== rows[0].key_hash) {
      res.status(422).json({ error: 'invalid_usb_key' }); return;
    }

    const result = verifyUsbKeyResponse(tokenId, rawKeyHex, hmacResponse);
    if (!result.valid) { res.status(422).json({ error: result.reason }); return; }

    await query(`UPDATE usb_tokens SET last_used_at = NOW() WHERE id = $1`, [tokenId]);
    await query(`UPDATE users SET mfa_verified_at = NOW() WHERE id = $1`, [userId]);
    await recordInteractionFactor(req, userId, 'UsbToken');
    res.json({ success: true, mfaMethod: 'UsbToken' });
  } catch (err) { console.error('[usb verify]', err); res.status(500).json({ error: 'internal_error' }); }
});

// ── OTP: Send email or SMS code ───────────────────────────────
router.post('/otp/send', requireAuth(), async (req: AuthenticatedRequest, res: Response) => {
  const userId = req.user!.sub;
  const { method } = req.body as { method?: 'email' | 'sms' };
  if (!method || !['email', 'sms'].includes(method)) {
    res.status(400).json({ error: 'method must be email or sms' }); return;
  }

  try {
    const users = await query<{ primary_email: string | null; primary_phone: string | null }>(
      `SELECT primary_email, primary_phone FROM users WHERE id = $1`, [userId],
    );
    const user = users[0];
    const identifier = method === 'email' ? user?.primary_email : user?.primary_phone;
    if (!identifier) {
      res.status(422).json({ error: `no_${method}_on_account` }); return;
    }

    // Rate limit: max 3 codes per 10 min
    const recent = await query<{ count: string }>(
      `SELECT COUNT(*) as count FROM verification_codes
       WHERE user_id = $1 AND type = $2 AND created_at > NOW() - INTERVAL '10 minutes'`,
      [userId, method === 'email' ? 'Email' : 'Sms'],
    );
    if (parseInt(recent[0]?.count ?? '0') >= 3) {
      res.status(429).json({ error: 'too_many_otp_requests' }); return;
    }

    const code = Math.floor(100000 + Math.random() * 900000).toString();
    const id = generateId();
    await query(
      `INSERT INTO verification_codes (id, user_id, identifier, type, code, expires_at)
       VALUES ($1,$2,$3,$4,$5, NOW() + INTERVAL '10 minutes')`,
      [id, userId, identifier, method === 'email' ? 'Email' : 'Sms', code],
    );

    if (method === 'email') {
      console.log(`[OTP] Email to ${identifier}: ${code}`);
      // TODO: wire to nodemailer/SendGrid
    } else {
      console.log(`[OTP] SMS to ${identifier}: ${code}`);
      // TODO: wire to Twilio/SNS
    }

    res.json({ success: true, sentTo: identifier.replace(/(.{2}).*(@|(?<=\+\d{2})\d+)/, '$1***$2') });
  } catch (err) { console.error('[otp send]', err); res.status(500).json({ error: 'internal_error' }); }
});

// ── OTP: Verify code (sign-in MFA step) ──────────────────────
router.post('/otp/verify', requireAuth(), async (req: AuthenticatedRequest, res: Response) => {
  const userId = req.user!.sub;
  const { method, code } = req.body as { method?: 'email' | 'sms'; code?: string };
  if (!method || !code) { res.status(400).json({ error: 'method and code are required' }); return; }

  try {
    const rows = await query<{ id: string; attempts: number }>(
      `SELECT id, attempts FROM verification_codes
       WHERE user_id = $1 AND type = $2 AND code = $3
         AND verified_at IS NULL AND expires_at > NOW()
       ORDER BY created_at DESC LIMIT 1`,
      [userId, method === 'email' ? 'Email' : 'Sms', code.replace(/\s/g, '')],
    );
    const vc = rows[0];
    if (!vc) { res.status(422).json({ error: 'invalid_or_expired_code' }); return; }
    if (vc.attempts >= 5) { res.status(429).json({ error: 'too_many_attempts' }); return; }

    await query(`UPDATE verification_codes SET verified_at = NOW() WHERE id = $1`, [vc.id]);
    await query(`UPDATE users SET mfa_verified_at = NOW() WHERE id = $1`, [userId]);

    const factor = method === 'email' ? 'EmailOtp' : 'SmsOtp';
    await recordInteractionFactor(req, userId, factor);
    res.json({ success: true, mfaMethod: factor });
  } catch (err) { console.error('[otp verify]', err); res.status(500).json({ error: 'internal_error' }); }
});

// ── OTP: Enroll (verify identity ownership) ──────────────────
router.post('/otp/enroll', requireAuth(), async (req: AuthenticatedRequest, res: Response) => {
  const userId = req.user!.sub;
  const { method, identifier } = req.body as { method?: 'email' | 'sms'; identifier?: string };
  if (!method || !identifier) { res.status(400).json({ error: 'method and identifier required' }); return; }

  try {
    const code = Math.floor(100000 + Math.random() * 900000).toString();
    const id = generateId();
    await query(
      `INSERT INTO verification_codes (id, user_id, identifier, type, code, expires_at)
       VALUES ($1,$2,$3,$4,$5, NOW() + INTERVAL '10 minutes')`,
      [id, userId, identifier, method === 'email' ? 'Email' : 'Sms', code],
    );
    console.log(`[OTP enroll] ${method} to ${identifier}: ${code}`);
    res.json({ success: true });
  } catch (err) { console.error('[otp enroll]', err); res.status(500).json({ error: 'internal_error' }); }
});

router.post('/otp/enroll/verify', requireAuth(), async (req: AuthenticatedRequest, res: Response) => {
  const userId = req.user!.sub;
  const { method, identifier, code } = req.body as { method?: 'email' | 'sms'; identifier?: string; code?: string };
  if (!method || !identifier || !code) {
    res.status(400).json({ error: 'method, identifier and code required' }); return;
  }

  try {
    const rows = await query<{ id: string }>(
      `SELECT id FROM verification_codes
       WHERE user_id = $1 AND identifier = $2 AND type = $3 AND code = $4
         AND verified_at IS NULL AND expires_at > NOW()
       ORDER BY created_at DESC LIMIT 1`,
      [userId, identifier, method === 'email' ? 'Email' : 'Sms', code],
    );
    if (!rows[0]) { res.status(422).json({ error: 'invalid_or_expired_code' }); return; }

    await query(`UPDATE verification_codes SET verified_at = NOW() WHERE id = $1`, [rows[0].id]);

    // Update user's email/phone
    if (method === 'email') {
      await query(`UPDATE users SET primary_email = $1, updated_at = NOW() WHERE id = $2`, [identifier, userId]);
    } else {
      await query(`UPDATE users SET primary_phone = $1, updated_at = NOW() WHERE id = $2`, [identifier, userId]);
    }

    // Register as mfa_factors entry
    const factorId = generateId();
    const factorType = method === 'email' ? 'EmailOtp' : 'SmsOtp';
    await query(
      `INSERT INTO mfa_factors (id, user_id, type) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`,
      [factorId, userId, factorType],
    ).catch(() => {}); // ignore if type check fails on old schema

    res.json({ success: true });
  } catch (err) { console.error('[otp enroll verify]', err); res.status(500).json({ error: 'internal_error' }); }
});

// ── Offline Admin: Issue token ────────────────────────────────
router.post('/offline/token', requireAuth(), async (req: AuthenticatedRequest, res: Response) => {
  const userId = req.user!.sub;
  const { deviceId, authMethod, targetUserId } = req.body as {
    deviceId?: string; authMethod?: string; targetUserId?: string;
  };
  if (!deviceId) { res.status(400).json({ error: 'deviceId required' }); return; }

  try {
    const users = await query<{ primary_email: string | null; role_names: string[] }>(
      `SELECT primary_email, role_names FROM users WHERE id = $1`, [userId],
    );
    const user = users[0];
    const isAdmin = user?.role_names?.includes('admin');
    if (!isAdmin) { res.status(403).json({ error: 'admin_required' }); return; }

    const keyPair = await getOfflineKeyPair();
    const token = await issueOfflineAdminToken(keyPair.privateKeyPem, {
      sub: userId,
      email: user?.primary_email ?? userId,
      deviceId,
      authMethod: (authMethod ?? 'totp') as 'biometric' | 'usb_key' | 'totp',
      scope: 'offline:admin',
      targetUserId: targetUserId ?? undefined,
    });

    // Store hash of token for revocation
    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
    await query(
      `INSERT INTO offline_sessions (id, admin_user_id, device_id, auth_method, token_hash, expires_at, issued_at)
       VALUES (gen_random_uuid(), $1, $2, $3, $4, NOW() + INTERVAL '15 minutes', NOW())
       ON CONFLICT DO NOTHING`,
      [userId, deviceId, authMethod ?? 'totp', tokenHash],
    ).catch(() => {}); // graceful if table not migrated yet

    // Offline device approval: when an offline-verified admin (biometric / USB / TOTP)
    // approves a target user device for offline access, mark it trusted locally.
    if (targetUserId) {
      await query(
        `INSERT INTO trusted_devices (id, user_id, device_id, device_label, approval_method, approved_by)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (user_id, device_id) DO UPDATE
           SET approval_method = EXCLUDED.approval_method,
               approved_by = EXCLUDED.approved_by,
               revoked_at = NULL,
               last_seen_at = NOW()`,
        [generateId(), targetUserId, deviceId, `offline:${authMethod ?? 'totp'}`, authMethod ?? 'totp', userId],
      ).catch(() => {});
    }

    const auditEntry = createOfflineAuditEntry('offline_session_issued', userId, deviceId, { authMethod, targetUserId });
    console.log('[offline audit]', JSON.stringify(auditEntry));

    res.json({ token, expiresIn: 900, publicKey: keyPair.publicKeyPem });
  } catch (err) { console.error('[offline token]', err); res.status(500).json({ error: 'internal_error' }); }
});

export const mfaRouter = router;
