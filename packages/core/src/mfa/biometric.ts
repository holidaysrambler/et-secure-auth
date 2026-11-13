/**
 * SecureAuth — Biometric Cryptography
 *
 * Device-bound biometric auth works like this:
 *
 *   Enroll:
 *     1. Device generates an ECDSA P-256 keypair inside the TEE/Secure Enclave
 *        (gated by biometric). The private key NEVER leaves the device.
 *     2. Device sends the public key (SPKI, base64) + deviceId to server.
 *     3. Server stores pubKey + deviceId in device_keys table.
 *
 *   Authenticate:
 *     1. Server sends a random challenge (32 bytes, base64url).
 *     2. Device prompts biometric → Secure Enclave signs challenge with privKey.
 *     3. Device sends signature (DER, base64) back to server.
 *     4. Server verifies ECDSA signature against stored pubKey.
 *
 * Platform implementations:
 *   - Android: BiometricPrompt + Android Keystore (KeyPairGenerator)
 *   - iOS:     LocalAuthentication + Secure Enclave (SecKeyCreateRandomKey)
 *   - Windows: Windows Hello (WebAuthn platform authenticator)
 *   - Linux:   TPM2 via tpm2-tools or fallback to WebAuthn platform auth
 *   - Electron: delegates to platform via ipcMain 'biometric-sign' handler
 *
 * This module handles the SERVER side (challenge generation + signature verification).
 * The client-side is in:
 *   - electron/src/main.ts (IPC + Windows Hello)
 *   - android/ (BiometricCryptoManager.kt)
 *   - iOS capacitor plugin (BiometricPlugin.swift)
 */
import * as crypto from 'crypto';

const BIOMETRIC_CHALLENGE_TTL_MS = 90_000; // 90 seconds

/** In-memory challenge store (replace with Redis in production) */
const biometricChallenges = new Map<string, { challenge: string; expiresAt: number }>();

// ── Challenge ─────────────────────────────────────────────────

/** Issue a biometric challenge for a given device */
export function generateBiometricChallenge(deviceId: string): string {
  const challenge = crypto.randomBytes(32).toString('base64url');
  biometricChallenges.set(deviceId, {
    challenge,
    expiresAt: Date.now() + BIOMETRIC_CHALLENGE_TTL_MS,
  });
  // Auto-expire
  setTimeout(() => biometricChallenges.delete(deviceId), BIOMETRIC_CHALLENGE_TTL_MS);
  return challenge;
}

// ── Verification ──────────────────────────────────────────────

export interface BiometricVerifyResult {
  valid: boolean;
  reason?: string;
}

/**
 * Verify a biometric signature.
 *
 * @param deviceId     - unique device identifier
 * @param publicKeyB64 - SPKI public key in base64 (stored in DB)
 * @param signatureB64 - ECDSA-P256 signature in base64 (DER format)
 * @param algorithm    - 'ES256' (default) or 'RS256' for Windows Hello
 */
export function verifyBiometricSignature(
  deviceId: string,
  publicKeyB64: string,
  signatureB64: string,
  algorithm: 'ES256' | 'RS256' = 'ES256',
): BiometricVerifyResult {
  const entry = biometricChallenges.get(deviceId);
  if (!entry) return { valid: false, reason: 'challenge_not_found_or_expired' };
  if (Date.now() > entry.expiresAt) {
    biometricChallenges.delete(deviceId);
    return { valid: false, reason: 'challenge_expired' };
  }

  try {
    const publicKey = crypto.createPublicKey({
      key: Buffer.from(publicKeyB64, 'base64'),
      format: 'der',
      type: 'spki',
    });

    const nodeAlg = algorithm === 'ES256' ? 'SHA256' : 'SHA256'; // both use SHA256
    const cryptoAlg = algorithm === 'ES256' ? 'ec' : 'rsa';
    void cryptoAlg; // used implicitly via the key type

    const signature = Buffer.from(signatureB64, 'base64');
    const challengeBuffer = Buffer.from(entry.challenge, 'base64url');

    const valid = crypto.verify(nodeAlg, challengeBuffer, publicKey, signature);

    if (valid) biometricChallenges.delete(deviceId);
    return { valid, reason: valid ? undefined : 'signature_invalid' };
  } catch (err) {
    return { valid: false, reason: `verification_error: ${(err as Error).message}` };
  }
}

// ── Key Attestation ───────────────────────────────────────────

export interface DeviceKeyRegistration {
  deviceId: string;
  userId: string;
  publicKeySpkiB64: string;   // SPKI base64 of the ECDSA P-256 public key
  algorithm: 'ES256' | 'RS256';
  platform: 'android' | 'ios' | 'windows' | 'linux' | 'macos';
  deviceName: string;
  attestationStatement?: string; // optional platform attestation JSON
}

/** Validate a device key registration before storing */
export function validateDeviceKeyRegistration(
  reg: DeviceKeyRegistration,
): { valid: boolean; reason?: string } {
  if (!reg.deviceId || reg.deviceId.length < 8) {
    return { valid: false, reason: 'deviceId too short' };
  }
  if (!reg.publicKeySpkiB64) {
    return { valid: false, reason: 'publicKey is required' };
  }
  try {
    const key = crypto.createPublicKey({
      key: Buffer.from(reg.publicKeySpkiB64, 'base64'),
      format: 'der',
      type: 'spki',
    });
    const keyType = key.asymmetricKeyType;
    if (reg.algorithm === 'ES256' && keyType !== 'ec') {
      return { valid: false, reason: 'ES256 requires an EC key' };
    }
    if (reg.algorithm === 'RS256' && keyType !== 'rsa') {
      return { valid: false, reason: 'RS256 requires an RSA key' };
    }
    return { valid: true };
  } catch {
    return { valid: false, reason: 'invalid_public_key_format' };
  }
}
