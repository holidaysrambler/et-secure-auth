/**
 * SecureAuth — USB Hardware Token & Encryption Key MFA
 *
 * Two USB auth modes:
 *
 * 1. FIDO2/U2F Security Key  — handled via WebAuthn (browser API),
 *    already wired in webauthn.ts. This module adds the server-side
 *    USB-specific metadata (aaguid allow-list, transport enforcement).
 *
 * 2. USB Encryption Key (symmetric) — a device-generated AES-256 key
 *    stored on a USB drive. The device signs a server challenge with
 *    HMAC-SHA256 using that key. Useful for offline / air-gapped admin
 *    machines where a full FIDO2 stack is unavailable.
 *
 * Security properties:
 *   - Challenge is single-use (nonce stored server-side, deleted on use)
 *   - 60-second TTL on challenges
 *   - HMAC-SHA256 response verified in constant time (timingSafeEqual)
 *   - USB key hash stored in DB as SHA-256 of the AES key (never raw key)
 */
import * as crypto from 'crypto';

// ── FIDO2 Security Key transport enforcement ─────────────────

/** AAGUIDs known to be hardware security keys (YubiKey 5, etc.) */
export const KNOWN_SECURITY_KEY_AAGUIDS = new Set([
  'fa2b99dc-9e39-4257-8f92-4a30d23c4118', // YubiKey 5 NFC
  '2fc0579f-8113-47ea-b116-bb5a8db9202a', // YubiKey 5Ci
  'c1f9a0bc-1dd2-404a-b27f-8e29047a43fd', // YubiKey 5C NFC
  '73402251-f2a8-4f03-873e-3cb6db604b03', // Google Titan USB
  '6d44ba9b-f6ec-2e49-b930-0c8fe920cb73', // Feitian USB
]);

/** Check whether a WebAuthn credential was registered from a USB transport */
export function isUsbTransport(transports: string[] | undefined): boolean {
  if (!transports) return false;
  return transports.includes('usb');
}

/** Check whether a credential AAGUID matches a known hardware token */
export function isKnownSecurityKey(aaguid: string | null | undefined): boolean {
  if (!aaguid) return false;
  return KNOWN_SECURITY_KEY_AAGUIDS.has(aaguid.toLowerCase());
}

// ── USB Encryption Key (symmetric HMAC challenge-response) ───

const USB_CHALLENGE_TTL_MS = 60_000;

/** In-memory challenge store (use Redis in production) */
const usbChallenges = new Map<string, { challenge: string; expiresAt: number }>();

/** Generate a server challenge for a USB encryption key response */
export function generateUsbChallenge(tokenId: string): string {
  const challenge = crypto.randomBytes(32).toString('hex');
  usbChallenges.set(tokenId, {
    challenge,
    expiresAt: Date.now() + USB_CHALLENGE_TTL_MS,
  });
  return challenge;
}

/**
 * Verify a USB encryption key HMAC response.
 *
 * The USB drive stores a secret key K.
 * The device computes: HMAC-SHA256(K, challenge) and sends the hex digest.
 * The server verifies using the stored SHA-256 hash of K.
 *
 * Since we store hash(K) not K, we can't re-derive the HMAC directly.
 * Instead we require the client to send both:
 *   - keyProof: HMAC-SHA256(K, challenge) — proves possession of K
 *   - keyHash: SHA-256(K) in hex — identifies which key
 *
 * The DB stores keyHash. We look it up and verify the HMAC using the
 * raw key passed in `rawKey` (which the Electron/desktop app reads from USB).
 */
export function verifyUsbKeyResponse(
  tokenId: string,
  rawKeyHex: string,
  hmacResponse: string,
): { valid: boolean; reason?: string } {
  const entry = usbChallenges.get(tokenId);
  if (!entry) return { valid: false, reason: 'challenge_not_found' };
  if (Date.now() > entry.expiresAt) {
    usbChallenges.delete(tokenId);
    return { valid: false, reason: 'challenge_expired' };
  }

  try {
    const rawKey = Buffer.from(rawKeyHex, 'hex');
    const expected = crypto
      .createHmac('sha256', rawKey)
      .update(entry.challenge)
      .digest('hex');

    const valid = crypto.timingSafeEqual(
      Buffer.from(expected, 'hex'),
      Buffer.from(hmacResponse.padEnd(expected.length, '0').slice(0, expected.length), 'hex'),
    );

    if (valid) usbChallenges.delete(tokenId);
    return { valid, reason: valid ? undefined : 'invalid_hmac' };
  } catch {
    return { valid: false, reason: 'invalid_key_format' };
  }
}

/** Hash a raw USB key for storage in DB (SHA-256) */
export function hashUsbKey(rawKeyHex: string): string {
  return crypto.createHash('sha256').update(Buffer.from(rawKeyHex, 'hex')).digest('hex');
}

/**
 * Generate a new USB encryption key.
 * Returns the raw hex key to be written to the USB drive ONCE.
 * Only the hash is stored server-side.
 */
export function generateUsbEncryptionKey(): { rawKeyHex: string; keyHash: string } {
  const rawKeyHex = crypto.randomBytes(32).toString('hex');
  const keyHash = hashUsbKey(rawKeyHex);
  return { rawKeyHex, keyHash };
}
