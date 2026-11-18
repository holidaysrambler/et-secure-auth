/**
 * SecureAuth — Offline Admin Device Prompt
 *
 * When the server is unreachable (air-gapped / offline desktop), the
 * Electron app falls back to this local authentication mode.
 *
 * Flow:
 *   1. Admin opens the app offline.
 *   2. App issues a local challenge signed by an offline JWT.
 *   3. Admin proves identity via:
 *      a. Biometric (Windows Hello / macOS Touch ID / Linux PAM)
 *      b. USB encryption key HMAC response
 *      c. Offline TOTP (device already enrolled)
 *   4. On success, a short-lived local access token is issued (RS256 JWT,
 *      signed by a local RSA key stored in the OS keychain).
 *   5. The token is scoped to 'offline:admin' and expires in 15 minutes.
 *   6. All offline actions are written to a local audit queue that syncs
 *      to the server when connectivity is restored.
 */
import * as crypto from 'crypto';
import { SignJWT, jwtVerify, importPKCS8, importSPKI, generateKeyPair } from 'jose';

const OFFLINE_TOKEN_TTL_S = 15 * 60; // 15 minutes
const OFFLINE_ISSUER = 'secureauth:offline';
const OFFLINE_AUDIENCE = 'secureauth:local-admin';

export interface OfflineKeyPair {
  privateKeyPem: string;
  publicKeyPem: string;
  createdAt: string;
}

/** Generate an RSA-2048 keypair for offline JWT signing */
export async function generateOfflineKeyPair(): Promise<OfflineKeyPair> {
  const { privateKey, publicKey } = await generateKeyPair('RS256', {
    modulusLength: 2048,
    extractable: true,
  });
  // Export as PEM
  const { createPrivateKey, createPublicKey } = crypto;
  void createPrivateKey; void createPublicKey;

  // jose gives us CryptoKey objects — export via jose
  const { exportPKCS8, exportSPKI } = await import('jose');
  const privateKeyPem = await exportPKCS8(privateKey);
  const publicKeyPem  = await exportSPKI(publicKey);

  return { privateKeyPem, publicKeyPem, createdAt: new Date().toISOString() };
}

export interface OfflineAdminTokenPayload {
  sub: string;              // admin user ID
  email: string;
  deviceId: string;
  authMethod: 'biometric' | 'usb_key' | 'totp';
  scope: string;
  targetUserId?: string;   // when set, this offline session authorizes the target user's device (offline device approval)
  jti?: string;            // single-use id for offline unlock approval codes
  deviceFp?: string;       // fingerprint of the device the code may unlock
  iss: string;
  aud: string;
}

/** Issue a short-lived offline admin JWT */
export async function issueOfflineAdminToken(
  privateKeyPem: string,
  payload: Omit<OfflineAdminTokenPayload, 'iss' | 'aud'>,
): Promise<string> {
  const privateKey = await importPKCS8(privateKeyPem, 'RS256');

  return new SignJWT({
    sub: payload.sub,
    email: payload.email,
    deviceId: payload.deviceId,
    authMethod: payload.authMethod,
    scope: payload.scope ?? 'offline:admin',
    ...(payload.targetUserId ? { targetUserId: payload.targetUserId } : {}),
    ...(payload.jti ? { jti: payload.jti } : {}),
    ...(payload.deviceFp ? { deviceFp: payload.deviceFp } : {}),
  })
    .setProtectedHeader({ alg: 'RS256' })
    .setIssuer(OFFLINE_ISSUER)
    .setAudience(OFFLINE_AUDIENCE)
    .setIssuedAt()
    .setExpirationTime(`${OFFLINE_TOKEN_TTL_S}s`)
    .sign(privateKey);
}

/** Verify an offline admin JWT */
export async function verifyOfflineAdminToken(
  publicKeyPem: string,
  token: string,
): Promise<OfflineAdminTokenPayload> {
  const publicKey = await importSPKI(publicKeyPem, 'RS256');

  const { payload } = await jwtVerify(token, publicKey, {
    issuer: OFFLINE_ISSUER,
    audience: OFFLINE_AUDIENCE,
  });

  return payload as unknown as OfflineAdminTokenPayload;
}

// ── Offline Audit Queue ───────────────────────────────────────

export interface OfflineAuditEntry {
  id: string;
  event: string;
  adminId: string;
  deviceId: string;
  timestamp: string;
  payload: Record<string, unknown>;
  synced: boolean;
}

/** Create an offline audit entry (stored locally, synced later) */
export function createOfflineAuditEntry(
  event: string,
  adminId: string,
  deviceId: string,
  payload: Record<string, unknown> = {},
): OfflineAuditEntry {
  return {
    id: crypto.randomUUID(),
    event,
    adminId,
    deviceId,
    timestamp: new Date().toISOString(),
    payload,
    synced: false,
  };
}

// ── Device Attestation ────────────────────────────────────────

export interface DeviceAttestationStatement {
  deviceId: string;
  platform: string;
  osVersion: string;
  appVersion: string;
  timestamp: string;
  nonce: string;
  signature: string;   // ECDSA-P256 signature of the above fields (hex)
}

/** Verify a device attestation statement */
export function verifyDeviceAttestation(
  attestation: DeviceAttestationStatement,
  publicKeySpkiB64: string,
): boolean {
  try {
    const publicKey = crypto.createPublicKey({
      key: Buffer.from(publicKeySpkiB64, 'base64'),
      format: 'der',
      type: 'spki',
    });

    const message = JSON.stringify({
      deviceId: attestation.deviceId,
      platform: attestation.platform,
      osVersion: attestation.osVersion,
      appVersion: attestation.appVersion,
      timestamp: attestation.timestamp,
      nonce: attestation.nonce,
    });

    return crypto.verify(
      'SHA256',
      Buffer.from(message),
      publicKey,
      Buffer.from(attestation.signature, 'hex'),
    );
  } catch {
    return false;
  }
}


import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';

const OFFLINE_KEY_PATH = process.env['OFFLINE_UNLOCK_KEY_PATH']
  ?? '/opt/et-secure-auth/keys/offline-unlock.json';

/**
 * Stable RS256 keypair for offline-approval JWTs. The public half is embedded
 * in native builds so a locked device can verify an approval locally; the
 * private half never leaves the server. Persisting it keeps issued codes
 * verifiable across core restarts.
 */
export async function getPersistentOfflineKeyPair(): Promise<OfflineKeyPair> {
  try {
    if (existsSync(OFFLINE_KEY_PATH)) {
      return JSON.parse(readFileSync(OFFLINE_KEY_PATH, 'utf8')) as OfflineKeyPair;
    }
  } catch { /* regenerate below */ }
  const kp = await generateOfflineKeyPair();
  try {
    mkdirSync(dirname(OFFLINE_KEY_PATH), { recursive: true, mode: 0o700 });
    writeFileSync(OFFLINE_KEY_PATH, JSON.stringify(kp), { mode: 0o600 });
  } catch { /* read-only host: in-memory fallback */ }
  return kp;
}
