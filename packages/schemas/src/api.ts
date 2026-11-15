// ============================================================
// SecureAuth — Zod API Contracts
// Single source of truth for request/response payloads shared
// between packages/core, packages/ui, packages/console and the
// native/Electron admin clients. Validated at the edge with
// safeParse() so malformed offline-sync or approval payloads are
// rejected before they touch the ledger or device-approval gate.
// ============================================================
import { z } from 'zod';

// ── Offline sync (PWA IndexedDB queue → /api/audit/sync) ─────
//
// Zero-trust signing protocol (single source of truth — the message
// construction below is mirrored EXACTLY by:
//   client: packages/{ui,console}/src/lib/secureStore.ts signedEntryMessage()
//   server: packages/core/src/utils/entrySignature.ts signedEntryMessage()
// and must stay byte-identical on both sides):
//
//   message    = UTF-8 bytes of
//                JSON.stringify({ id, event, timestamp, payload })
//                — field order id → event → timestamp → payload is part of
//                the contract; `id` is omitted (undefined ⇒ dropped) when
//                absent. Nested `payload` key order is preserved by JSON
//                round-tripping on both engines.
//   signature  = Web Crypto ECDSA P-256 / SHA-256 over `message`,
//                raw r‖s (64 bytes), base64-encoded.
//   publicKeyId = lowercase hex of SHA-256(SPKI DER), registered at the
//                login handshake via POST /api/signing-keys.
//
// /api/audit/sync verifies every entry against its registered key BEFORE
// touching the ledger; unsigned or unregistered entries are rejected.
export const OfflineSyncEntrySchema = z.object({
  // Client-generated UUID used for per-entry idempotency (dedupe on retry).
  id: z.string().min(1).max(128).optional(),
  event: z.string().min(1).max(256),
  timestamp: z.string().min(1).max(64),
  payload: z.record(z.string(), z.unknown()).default({}),
  // base64 raw ECDSA P-256 signature over the signed-entry message.
  signature: z.string().min(1).max(256),
  // hex sha256 of the registered SPKI public key that produced `signature`.
  publicKeyId: z.string().min(1).max(128),
});
export type OfflineSyncEntry = z.infer<typeof OfflineSyncEntrySchema>;

export const OfflineSyncRequestSchema = z.object({
  entries: z.array(OfflineSyncEntrySchema).min(1).max(500),
});
export type OfflineSyncRequest = z.infer<typeof OfflineSyncRequestSchema>;

export const OfflineSyncResponseSchema = z.object({
  success: z.boolean(),
  synced: z.number().int().nonnegative(),
  total: z.number().int().nonnegative(),
  duplicate: z.boolean().optional(),
});
export type OfflineSyncResponse = z.infer<typeof OfflineSyncResponseSchema>;

// ── Signing-key registration handshake (login → POST /api/signing-keys) ──
// Called while the login is authenticated (admin session Bearer, OIDC JWT,
// or X-Interaction-Uid after password verification). Idempotent: the same
// publicKeyId may be re-registered (updates last_seen_at).
export const SigningKeyRegistrationSchema = z.object({
  publicKeyId: z.string().min(32).max(128),   // hex sha256 of SPKI DER
  publicKeySpki: z.string().min(64).max(1024), // base64 DER SubjectPublicKeyInfo
});
export type SigningKeyRegistration = z.infer<typeof SigningKeyRegistrationSchema>;

export const SigningKeyRegistrationResponseSchema = z.object({
  success: z.boolean(),
  publicKeyId: z.string(),
});
export type SigningKeyRegistrationResponse = z.infer<typeof SigningKeyRegistrationResponseSchema>;

// ── Device approval gate ─────────────────────────────────────
export const DeviceApprovalMethodSchema = z.enum(['push', 'totp', 'email_otp']);
export type DeviceApprovalMethodInput = z.infer<typeof DeviceApprovalMethodSchema>;

export const DeviceApprovalIssueSchema = z.object({
  userId: z.string().min(1),
  deviceId: z.string().min(1).max(128),
  action: z.string().min(1).max(64).default('device_authorization'),
  methods: z.array(DeviceApprovalMethodSchema).min(1).default(['push']),
});
export type DeviceApprovalIssue = z.infer<typeof DeviceApprovalIssueSchema>;

export const DeviceApprovalDecisionSchema = z.object({
  method: DeviceApprovalMethodSchema.default('push'),
  totpCode: z.string().min(6).max(8).optional(),
  emailOtp: z.string().min(6).max(8).optional(),
});
export type DeviceApprovalDecision = z.infer<typeof DeviceApprovalDecisionSchema>;

// ── Push number-matching challenge ───────────────────────────
export const PushChallengeIssueSchema = z.object({
  userId: z.string().min(1),
  action: z.string().min(1).max(64),
  deviceToken: z.string().max(256).optional(),
});
export type PushChallengeIssue = z.infer<typeof PushChallengeIssueSchema>;

export const PushChallengeRespondSchema = z.object({
  number: z.coerce.number().int().min(0).max(99),
  approve: z.boolean(),
});
export type PushChallengeRespond = z.infer<typeof PushChallengeRespondSchema>;

// ── WebSocket push frames (server → admin console / device) ──
export const WsServerFrameSchema = z.discriminatedUnion('type', [
  z.object({ type: z.literal('ready'), role: z.enum(['admin', 'device']) }),
  z.object({ type: z.literal('pong'), ts: z.number() }),
  z.object({
    type: z.literal('device_approval_new'),
    challengeId: z.string(),
    userId: z.string(),
    deviceId: z.string(),
    action: z.string(),
    method: DeviceApprovalMethodSchema,
    number: z.number(),
    expiresAt: z.number(),
    pushChannelSig: z.string(),
  }),
  z.object({
    type: z.literal('device_approval_resolved'),
    challengeId: z.string(),
    userId: z.string(),
    deviceId: z.string(),
    status: z.enum(['approved', 'denied']),
    method: DeviceApprovalMethodSchema.nullable(),
  }),
  z.object({
    type: z.literal('push_challenge_new'),
    challengeId: z.string(),
    userId: z.string(),
    action: z.string(),
    number: z.number(),
    expiresAt: z.number(),
  }),
]);
export type WsServerFrame = z.infer<typeof WsServerFrameSchema>;
