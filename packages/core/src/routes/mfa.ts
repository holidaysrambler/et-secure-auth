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

      // Remove used code
      const updatedCodes = factor.backup_codes.filter((_, i) => i !== matchIndex);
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

export const mfaRouter = router;
