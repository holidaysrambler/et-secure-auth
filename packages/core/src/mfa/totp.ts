/**
 * SecureAuth — TOTP (Time-based One-Time Password) MFA
 *
 * Implements RFC 6238 TOTP via the `otplib` library (same as Logto).
 * Key security fixes vs vanilla TOTP:
 *   - Used-code replay prevention (nonce store with 1-step window)
 *   - Short window (±30s, 1 step) to minimize replay surface
 *   - Encrypted secret at rest (AES-256-GCM via encryptSecret/decryptSecret)
 *   - QR code generation for authenticator app enrollment
 */
import { authenticator } from 'otplib';
import * as crypto from 'crypto';
import * as qrcode from 'qrcode';

// Window of ±1 step (30s each side) = 90s total tolerance
authenticator.options = {
  window: 1,
  step: 30,
};

// In-memory replay-prevention store (use Redis in production)
const usedTotpCodes = new Map<string, Set<string>>();

/** Generate a new TOTP secret for a user */
export function generateTotpSecret(): string {
  return authenticator.generateSecret(20); // 160-bit secret
}

/** Build the otpauth:// URI for QR code enrollment */
export function buildTotpUri(
  secret: string,
  accountName: string,
  issuer: string,
): string {
  return authenticator.keyuri(accountName, issuer, secret);
}

/** Render a QR code data URL for the TOTP URI */
export async function generateTotpQrCode(uri: string): Promise<string> {
  return qrcode.toDataURL(uri, { errorCorrectionLevel: 'M' });
}

/**
 * Verify a TOTP code.
 * Returns false if code is invalid OR has been used before (replay attack).
 */
export function verifyTotp(
  token: string,
  secret: string,
  userId: string,
): boolean {
  const normalizedToken = token.replace(/\s/g, '');

  // Check replay prevention
  const userUsed = usedTotpCodes.get(userId);
  if (userUsed?.has(normalizedToken)) {
    return false; // Replay attack blocked
  }

  const isValid = authenticator.verify({ token: normalizedToken, secret });
  if (isValid) {
    // Mark this code as used for this user
    if (!usedTotpCodes.has(userId)) {
      usedTotpCodes.set(userId, new Set());
    }
    usedTotpCodes.get(userId)!.add(normalizedToken);

    // Prune the replay store every step (keep memory bounded)
    setTimeout(() => {
      const codes = usedTotpCodes.get(userId);
      if (codes) {
        codes.delete(normalizedToken);
        if (codes.size === 0) usedTotpCodes.delete(userId);
      }
    }, 90_000); // Clear after 90s (beyond any valid window)
  }

  return isValid;
}

// ── TOTP Secret Encryption (AES-256-GCM) ─────────────────────
// Use SECURE_AUTH_ENCRYPTION_KEY env var (32-byte hex string)

function getEncryptionKey(): Buffer {
  const key = process.env['SECURE_AUTH_ENCRYPTION_KEY'];
  if (!key || key.length !== 64) {
    throw new Error('[SecureAuth] SECURE_AUTH_ENCRYPTION_KEY must be a 64-char hex string (32 bytes)');
  }
  return Buffer.from(key, 'hex');
}

/** Encrypt a TOTP secret before storing in database */
export function encryptTotpSecret(plaintext: string): string {
  const key = getEncryptionKey();
  const iv = crypto.randomBytes(12);
  const cipher = (crypto.createCipheriv as any)('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()] as any);
  const tag = cipher.getAuthTag();
  // Format: iv(12):tag(16):ciphertext — all base64url
  return [iv, tag, encrypted]
    .map((b) => b.toString('base64url'))
    .join(':');
}

/** Decrypt a TOTP secret from database */
export function decryptTotpSecret(ciphertext: string): string {
  const key = getEncryptionKey();
  const parts = ciphertext.split(':');
  if (parts.length !== 3) throw new Error('Invalid encrypted secret format');
  const [ivB64, tagB64, encB64] = parts as [string, string, string];
  const iv = Buffer.from(ivB64, 'base64url');
  const tag = Buffer.from(tagB64, 'base64url');
  const enc = Buffer.from(encB64, 'base64url');
  const decipher = (crypto.createDecipheriv as any)('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag as unknown as Uint8Array);
  return decipher.update(enc as unknown as Uint8Array).toString('utf8') + decipher.final('utf8');
}
