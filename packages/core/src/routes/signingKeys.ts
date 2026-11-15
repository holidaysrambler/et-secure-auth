/**
 * SecureAuth — Signing-Key Registration Handshake
 *
 * POST /api/signing-keys — register the device's ECDSA P-256 public key
 * during login/handshake so offline queue entries signed by the matching
 * non-extractable private key can later be verified by /api/audit/sync.
 *
 * Authentication: any of the three principals recognized by requireAuth()
 * (with no required scopes):
 *   - opaque admin session Bearer token (console login)
 *   - OIDC JWT (access token)
 *   - X-Interaction-Uid (right after password verification — the sign-in
 *     interaction has user_id set before the password response returns)
 *
 * The endpoint is idempotent: re-registering the same publicKeyId refreshes
 * last_seen_at / owner metadata. Private keys never leave the device; this
 * table stores public keys only, so a database leak grants no signing power.
 *
 * Validation is strict: the SPKI must import as an EC key on the P-256
 * curve, and the claimed publicKeyId must equal sha256(SPKI DER) — the
 * server recomputes it rather than trusting the client's claim.
 */
import { Router, type Request, type Response } from 'express';
import * as crypto from 'node:crypto';
import { query } from '../database/pool.js';
import { requireAuth, type AuthenticatedRequest } from '../middleware/auth.js';
import { SigningKeyRegistrationSchema } from '@secure-auth/schemas';
import { computePublicKeyId } from '../utils/entrySignature.js';

const router = Router();

// ── POST /api/signing-keys — register a device public key ─────
router.post(
  '/',
  requireAuth(),
  async (req: AuthenticatedRequest, res: Response): Promise<void> => {
    const parsed = SigningKeyRegistrationSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'validation_error', issues: parsed.error.issues });
      return;
    }
    const { publicKeyId, publicKeySpki } = parsed.data;

    // Decode and import the SPKI; must be a P-256 EC public key.
    let spkiDer: Buffer;
    try {
      spkiDer = Buffer.from(publicKeySpki, 'base64');
    } catch {
      res.status(400).json({ error: 'invalid_public_key' });
      return;
    }
    let key: crypto.KeyObject;
    try {
      key = crypto.createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
    } catch {
      res.status(400).json({ error: 'invalid_public_key' });
      return;
    }
    if (
      key.asymmetricKeyType !== 'ec' ||
      key.asymmetricKeyDetails?.namedCurve !== 'prime256v1' // Node's name for P-256
    ) {
      res.status(400).json({ error: 'invalid_public_key', error_description: 'P-256 EC key required' });
      return;
    }

    // Canonical id: recompute from the DER rather than trusting the claim.
    const canonicalId = computePublicKeyId(spkiDer);
    if (canonicalId !== publicKeyId) {
      res.status(400).json({ error: 'public_key_id_mismatch' });
      return;
    }

    // A revoked key stays revoked — never silently resurrect it.
    const existing = await query<{ revoked_at: Date | null }>(
      `SELECT revoked_at FROM admin_signing_keys WHERE public_key_id = $1`,
      [canonicalId],
    );
    if (existing[0]?.revoked_at) {
      res.status(409).json({ error: 'signing_key_revoked' });
      return;
    }

    // Who is registering? (metadata for audit/forensics)
    const userSub = req.user?.sub ?? 'unknown';
    const ownerKind =
      userSub === 'admin'
        ? 'admin_session'
        : typeof req.headers['x-interaction-uid'] === 'string'
          ? 'interaction'
          : 'oidc';

    await query(
      `INSERT INTO admin_signing_keys
         (public_key_id, public_key_spki, owner_id, owner_kind, registered_ip, last_seen_at)
       VALUES ($1, $2, $3, $4, $5, NOW())
       ON CONFLICT (public_key_id) DO UPDATE SET
         public_key_spki = EXCLUDED.public_key_spki,
         owner_id        = EXCLUDED.owner_id,
         owner_kind      = EXCLUDED.owner_kind,
         registered_ip   = EXCLUDED.registered_ip,
         last_seen_at    = NOW()`,
      [canonicalId, spkiDer.toString('base64'), userSub, ownerKind, req.ip ?? null],
    );

    res.json({ success: true, publicKeyId: canonicalId });
  },
);

export const signingKeysRouter = router;
