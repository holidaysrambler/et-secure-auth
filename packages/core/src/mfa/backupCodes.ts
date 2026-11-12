/**
 * SecureAuth — Backup Codes
 *
 * Generates 10 random 8-char backup codes (like Logto/GitHub).
 * Each code is hashed with Argon2id before storage.
 * One-time use: verified codes are deleted from the set.
 */
import * as crypto from 'crypto';
import argon2 from 'argon2';

const CODE_COUNT  = 10;
const CODE_LENGTH = 8;
const CODE_ALPHABET = 'ABCDEFGHIJKLMNPQRSTUVWXYZ23456789'; // avoids 0/O/1/I confusion

/** Generate a set of plaintext backup codes to show the user once */
export function generateBackupCodes(): string[] {
  return Array.from({ length: CODE_COUNT }, () => {
    const bytes = crypto.randomBytes(CODE_LENGTH);
    return Array.from(bytes)
      .map((b) => CODE_ALPHABET[b % CODE_ALPHABET.length]!)
      .join('');
  });
}

/** Hash all codes before storing in database */
export async function hashBackupCodes(codes: string[]): Promise<string[]> {
  return Promise.all(
    codes.map((code) =>
      argon2.hash(code, {
        type: argon2.argon2id,
        memoryCost: 19_456, // 19 MiB — lighter than password hash since codes are high-entropy
        timeCost: 2,
        parallelism: 1,
      }),
    ),
  );
}

/**
 * Verify a backup code against the stored hashes.
 * Returns the index of the matching hash if valid, -1 if not found.
 * The caller must remove the used code from the array.
 */
export async function verifyBackupCode(
  code: string,
  hashedCodes: string[],
): Promise<number> {
  const normalizedCode = code.toUpperCase().replace(/[\s-]/g, '');

  // Check all in parallel but short-circuit on first match
  const results = await Promise.all(
    hashedCodes.map(async (hash, index) => {
      const match = await argon2.verify(hash, normalizedCode);
      return match ? index : -1;
    }),
  );

  return results.find((r) => r !== -1) ?? -1;
}
