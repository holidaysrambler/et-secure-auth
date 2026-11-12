/**
 * SecureAuth — WebAuthn / FIDO2 / Passkeys MFA
 *
 * Uses @simplewebauthn/server (the same library recommended
 * by the WebAuthn spec working group).
 *
 * Covers:
 *   - Registration ceremony (enrollment of hardware key / passkey)
 *   - Authentication ceremony (MFA verification)
 *   - Authenticator counter tracking (replay prevention)
 *   - Multi-device credential support (passkeys)
 */
import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
  type VerifiedRegistrationResponse,
  type VerifiedAuthenticationResponse,
} from '@simplewebauthn/server';

import type {
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
  AuthenticationResponseJSON,
} from '@simplewebauthn/types';

export interface WebAuthnCredential {
  id: string;             // base64url credential ID
  publicKey: Uint8Array;  // COSE public key
  counter: number;
  transports?: string[];
  aaguid?: string;
}

// In-memory challenge store (use Redis in production, keyed by session/user)
const challengeStore = new Map<string, string>();

const RP_NAME   = process.env['WEBAUTHN_RP_NAME']   ?? 'SecureAuth';
const RP_ID     = process.env['WEBAUTHN_RP_ID']     ?? 'localhost';
const RP_ORIGIN = process.env['WEBAUTHN_RP_ORIGIN'] ?? 'http://localhost:3001';

// ── Registration ─────────────────────────────────────────────

/** Generate registration options to send to the browser */
export async function beginWebAuthnRegistration(
  userId: string,
  userName: string,
  userDisplayName: string,
  existingCredentials: WebAuthnCredential[] = [],
): Promise<PublicKeyCredentialCreationOptionsJSON> {
  const options = await generateRegistrationOptions({
    rpName: RP_NAME,
    rpID: RP_ID,
    userID: new TextEncoder().encode(userId),
    userName,
    userDisplayName,
    attestationType: 'none',  // 'direct' for hardware security keys in high-sec environments
    excludeCredentials: existingCredentials.map((c) => ({
      id: c.id,
      transports: c.transports as AuthenticatorTransport[] | undefined,
    })),
    authenticatorSelection: {
      residentKey: 'preferred',   // enables passkeys
      userVerification: 'preferred',
      authenticatorAttachment: undefined,  // allow both platform + cross-platform
    },
    supportedAlgorithmIDs: [-7, -257], // ES256, RS256
  });

  // Store challenge for verification (1 minute TTL)
  challengeStore.set(`reg:${userId}`, options.challenge);
  setTimeout(() => challengeStore.delete(`reg:${userId}`), 60_000);

  return options;
}

/** Verify the browser's registration response */
export async function completeWebAuthnRegistration(
  userId: string,
  response: RegistrationResponseJSON,
): Promise<VerifiedRegistrationResponse> {
  const expectedChallenge = challengeStore.get(`reg:${userId}`);
  if (!expectedChallenge) {
    throw new Error('WebAuthn registration challenge not found or expired');
  }

  const verification = await verifyRegistrationResponse({
    response,
    expectedChallenge,
    expectedOrigin: RP_ORIGIN,
    expectedRPID: RP_ID,
    requireUserVerification: false,
  });

  if (verification.verified) {
    challengeStore.delete(`reg:${userId}`);
  }

  return verification;
}

// ── Authentication ────────────────────────────────────────────

/** Generate authentication options to send to the browser */
export async function beginWebAuthnAuthentication(
  sessionId: string,
  allowedCredentials: WebAuthnCredential[] = [],
): Promise<PublicKeyCredentialRequestOptionsJSON> {
  const options = await generateAuthenticationOptions({
    rpID: RP_ID,
    allowCredentials: allowedCredentials.map((c) => ({
      id: c.id,
      transports: c.transports as AuthenticatorTransport[] | undefined,
    })),
    userVerification: 'preferred',
  });

  challengeStore.set(`auth:${sessionId}`, options.challenge);
  setTimeout(() => challengeStore.delete(`auth:${sessionId}`), 60_000);

  return options;
}

/** Verify the browser's authentication response */
export async function completeWebAuthnAuthentication(
  sessionId: string,
  response: AuthenticationResponseJSON,
  credential: WebAuthnCredential,
): Promise<VerifiedAuthenticationResponse> {
  const expectedChallenge = challengeStore.get(`auth:${sessionId}`);
  if (!expectedChallenge) {
    throw new Error('WebAuthn authentication challenge not found or expired');
  }

  const verification = await verifyAuthenticationResponse({
    response,
    expectedChallenge,
    expectedOrigin: RP_ORIGIN,
    expectedRPID: RP_ID,
    authenticator: {
      credentialID: credential.id,
      credentialPublicKey: credential.publicKey,
      counter: credential.counter,
      transports: credential.transports as AuthenticatorTransport[] | undefined,
    },
    requireUserVerification: false,
  });

  if (verification.verified) {
    challengeStore.delete(`auth:${sessionId}`);
  }

  return verification;
}
