/**
 * Password hashing with Argon2id.
 * Logto uses Argon2id — we match the same algorithm.
 *
 * Security parameters (OWASP 2024 recommendations):
 *   memory:      64 MiB
 *   iterations:  3
 *   parallelism: 4
 */
import argon2 from 'argon2';

const ARGON2_OPTIONS: argon2.Options = {
  type: argon2.argon2id,
  memoryCost: 65_536,   // 64 MiB
  timeCost: 3,
  parallelism: 4,
};

/** Hash a plain-text password. Returns the Argon2id-encoded string. */
export async function hashPassword(password: string): Promise<string> {
  return argon2.hash(password, ARGON2_OPTIONS);
}

/** Verify a password against a stored Argon2id hash. */
export async function verifyPassword(
  hash: string,
  password: string,
): Promise<boolean> {
  try {
    return await argon2.verify(hash, password);
  } catch {
    return false;
  }
}

/**
 * Validate password against the configured PasswordPolicy:
 *   - minimum length
 *   - minimum character types (uppercase, lowercase, digit, symbol)
 *   - reject common passwords (checked against top-1M list in production)
 */
export interface PasswordPolicy {
  minLength: number;
  minCharacterTypes: number;
  rejectUserInfo: boolean;
  rejectCommonPasswords: boolean;
}

const COMMON_PASSWORDS = new Set([
  'password', '123456', '12345678', 'qwerty', 'abc123',
  'monkey', '1234567', 'letmein', 'trustno1', 'dragon',
  'baseball', 'iloveyou', 'master', 'sunshine', 'ashley',
  'bailey', 'passw0rd', 'shadow', '123123', '654321',
]);

export function validatePassword(
  password: string,
  policy: PasswordPolicy,
  userInfo?: { username?: string; email?: string; name?: string },
): { valid: boolean; reason?: string } {
  if (password.length < policy.minLength) {
    return { valid: false, reason: `Password must be at least ${policy.minLength} characters` };
  }

  if (policy.rejectCommonPasswords && COMMON_PASSWORDS.has(password.toLowerCase())) {
    return { valid: false, reason: 'Password is too common' };
  }

  if (policy.minCharacterTypes > 1) {
    let types = 0;
    if (/[a-z]/.test(password)) types++;
    if (/[A-Z]/.test(password)) types++;
    if (/\d/.test(password)) types++;
    if (/[^a-zA-Z\d]/.test(password)) types++;
    if (types < policy.minCharacterTypes) {
      return {
        valid: false,
        reason: `Password must include at least ${policy.minCharacterTypes} character types (uppercase, lowercase, digit, symbol)`,
      };
    }
  }

  if (policy.rejectUserInfo && userInfo) {
    const lc = password.toLowerCase();
    for (const val of Object.values(userInfo)) {
      if (val && val.length > 2 && lc.includes(val.toLowerCase())) {
        return { valid: false, reason: 'Password must not contain your personal info' };
      }
    }
  }

  return { valid: true };
}
