/**
 * SecureAuth — HOTP (HMAC-based One-Time Password) — RFC 4226
 *
 * Counter-based OTP for provisioning via Google Authenticator or any HOTP app.
 * Unlike TOTP (time-based), HOTP is counter-based — the counter increments
 * on each successful verification and must be kept in sync with the client.
 *
 * Also includes:
 *   - Push notification number matching (6-digit challenge for high-risk actions)
 *   - Push approval session management
 */
import * as crypto from 'node:crypto';
import * as qrcode from 'qrcode';

const HOTP_DIGITS  = 6;
const LOOKAHEAD    = 10; // accept up to 10 future counter values (resync window)

/** Generate a random HOTP secret (160-bit base32) */
export function generateHotpSecret(): string {
  const bytes = crypto.randomBytes(20);
  return base32Encode(bytes);
}

/** Build the otpauth:// URI for QR code (hotp variant) */
export function buildHotpUri(
  secret: string,
  accountName: string,
  issuer: string,
  counter: number,
): string {
  const encoded = encodeURIComponent(accountName);
  return `otpauth://hotp/${encodeURIComponent(issuer)}:${encoded}?secret=${secret}&issuer=${encodeURIComponent(issuer)}&counter=${counter}&digits=${HOTP_DIGITS}&algorithm=SHA1`;
}

/** Render a QR code data URL for the HOTP URI */
export async function generateHotpQrCode(uri: string): Promise<string> {
  return qrcode.toDataURL(uri, { errorCorrectionLevel: 'M' });
}

/**
 * Compute HOTP value for a given secret + counter.
 * Returns a zero-padded 6-digit string.
 */
export function computeHotp(secret: string, counter: number): string {
  const keyBytes   = base32Decode(secret);
  const counterBuf = Buffer.alloc(8);
  // Write counter as 64-bit big-endian
  const hi = Math.floor(counter / 0x100000000);
  const lo = counter >>> 0;
  counterBuf.writeUInt32BE(hi, 0);
  counterBuf.writeUInt32BE(lo, 4);

  const hmac  = crypto.createHmac('sha1', keyBytes).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1]! & 0x0f;
  const code   = (
    ((hmac[offset]!   & 0x7f) << 24) |
    ((hmac[offset+1]! & 0xff) << 16) |
    ((hmac[offset+2]! & 0xff) <<  8) |
    ((hmac[offset+3]! & 0xff))
  ) % Math.pow(10, HOTP_DIGITS);

  return String(code).padStart(HOTP_DIGITS, '0');
}

/**
 * Verify an HOTP token against a stored counter.
 * Returns the new counter value if valid, or null if invalid.
 * Uses a lookahead window to handle counter desync.
 */
export function verifyHotp(
  token: string,
  secret: string,
  storedCounter: number,
): number | null {
  const normalized = token.replace(/\s/g, '');
  for (let delta = 0; delta <= LOOKAHEAD; delta++) {
    const expected = computeHotp(secret, storedCounter + delta);
    if (crypto.timingSafeEqual(
      Buffer.from(expected.padEnd(10, '0')),
      Buffer.from(normalized.padEnd(10, '0')),
    )) {
      // Return the new counter (increment past the used value)
      return storedCounter + delta + 1;
    }
  }
  return null;
}

// ── Push Notification Number Matching ────────────────────────

export interface PushChallenge {
  challengeId: string;
  number: number;      // 2-digit number shown on device (01–99)
  expiresAt: number;
  approved: boolean | null;
  userId: string;
  action: string;      // e.g. 'role_change', 'ledger_wipe'
  deviceToken?: string;
}

// In-memory store (replace with Redis in production)
const pushChallenges = new Map<string, PushChallenge>();

/** Issue a push approval challenge with a random 2-digit number */
export function issuePushChallenge(params: {
  userId: string;
  action: string;
  deviceToken?: string;
  ttlMs?: number;
}): PushChallenge {
  const challengeId = crypto.randomBytes(16).toString('hex');
  const number      = 1 + crypto.randomInt(99); // 01–99
  const challenge: PushChallenge = {
    challengeId,
    number,
    expiresAt: Date.now() + (params.ttlMs ?? 120_000), // 2 min
    approved: null,
    userId: params.userId,
    action: params.action,
    deviceToken: params.deviceToken,
  };
  pushChallenges.set(challengeId, challenge);
  setTimeout(() => pushChallenges.delete(challengeId), params.ttlMs ?? 120_000);
  return challenge;
}

/** Poll a push challenge status */
export function getPushChallenge(challengeId: string): PushChallenge | null {
  const c = pushChallenges.get(challengeId);
  if (!c) return null;
  if (Date.now() > c.expiresAt) { pushChallenges.delete(challengeId); return null; }
  return c;
}

/** Approve or deny a push challenge (called by the mobile device) */
export function respondPushChallenge(
  challengeId: string,
  submittedNumber: number,
  approve: boolean,
): { success: boolean; reason?: string } {
  const c = pushChallenges.get(challengeId);
  if (!c) return { success: false, reason: 'challenge_not_found' };
  if (Date.now() > c.expiresAt) {
    pushChallenges.delete(challengeId);
    return { success: false, reason: 'challenge_expired' };
  }
  if (c.approved !== null) return { success: false, reason: 'already_responded' };

  // Number matching verification
  if (c.number !== submittedNumber) {
    c.approved = false;
    return { success: false, reason: 'number_mismatch' };
  }

  c.approved = approve;
  return { success: true };
}

// ── Base32 helpers ────────────────────────────────────────────

const BASE32_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32Encode(bytes: Buffer): string {
  let bits = 0, value = 0, output = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_CHARS[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) output += BASE32_CHARS[(value << (5 - bits)) & 31];
  return output;
}

function base32Decode(encoded: string): Buffer {
  const clean = encoded.replace(/=+$/, '').toUpperCase();
  let bits = 0, value = 0;
  const output: number[] = [];
  for (const char of clean) {
    const idx = BASE32_CHARS.indexOf(char);
    if (idx === -1) continue;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      output.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(output);
}
