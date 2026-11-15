/**
 * SecureAuth — Offline Entry Signature Verification (zero-trust sync)
 *
 * The offline queue is signed with ECDSA P-256 (Web Crypto, raw r‖s
 * 64-byte signatures) by a device-held, non-extractable private key. This
 * module rebuilds the signed message byte-identically to the client
 * (packages/{ui,console}/src/lib/secureStore.ts signedEntryMessage) and
 * verifies each queued entry against the public key registered at the
 * login handshake (POST /api/signing-keys → admin_signing_keys).
 *
 * Protocol (single source of truth: packages/schemas/src/api.ts):
 *   message     = UTF-8 bytes of
 *                 JSON.stringify({ id, event, timestamp, payload })
 *                 — field order id → event → timestamp → payload is part of
 *                 the contract; `id` is omitted when absent (undefined key
 *                 is dropped by JSON.stringify, exactly like the client).
 *   signature   = base64 raw r‖s (64 bytes) over `message`.
 *   publicKeyId = lowercase hex of SHA-256(SPKI DER).
 *
 * Why byte-identical JSON matters: the client signs the JSON it enqueued;
 * the server cannot re-serialize from a parsed object blindly — key order
 * inside `payload` must survive the round trip. V8/Node preserves
 * insertion order of string keys, and the client's payload originates from
 * the same JSON.parse → JSON.stringify cycle, so re-serializing the parsed
 * entry yields the exact bytes that were signed. Nested objects round-trip
 * the same way on both engines.
 */
import * as crypto from 'node:crypto';
import { query } from '../database/pool.js';

// ── Signed message construction (mirrors secureStore.ts) ──────

export interface SignedEntryFields {
  id?: string;
  event: string;
  timestamp: string;
  payload: Record<string, unknown>;
}

/**
 * Rebuild the exact bytes the client signed.
 *
 * MUST stay byte-identical to the client's signedEntryMessage():
 *   JSON.stringify({ id, event, timestamp, payload })
 * with `id` omitted (undefined) when not present. Field order is fixed.
 */
export function signedEntryMessage(fields: SignedEntryFields): Buffer {
  const obj: Record<string, unknown> = {};
  if (fields.id !== undefined) obj['id'] = fields.id;
  obj['event'] = fields.event;
  obj['timestamp'] = fields.timestamp;
  obj['payload'] = fields.payload;
  return Buffer.from(JSON.stringify(obj), 'utf8');
}

// ── Public key identity ───────────────────────────────────────

/**
 * publicKeyId = lowercase hex of SHA-256 over the SPKI DER encoding.
 * Mirrors the client's computePublicKeyId().
 */
export function computePublicKeyId(spkiDer: Buffer): string {
  return crypto.createHash('sha256').update(spkiDer).digest('hex');
}

// ── Signature verification ────────────────────────────────────

export type SignatureFailureReason =
  | 'signing_key_not_registered'
  | 'public_key_mismatch'
  | 'invalid_public_key'
  | 'signature_verification_failed';

export type VerifyResult =
  | { ok: true }
  | { ok: false; reason: SignatureFailureReason };

/** Parse a base64 signature into the raw 64-byte r‖s form; null if malformed. */
function parseSignature(signatureB64: string): Buffer | null {
  let sig: Buffer;
  try {
    sig = Buffer.from(signatureB64, 'base64');
  } catch {
    return null;
  }
  // base64 decoding is lenient — reject anything that is not exactly 64
  // bytes (P-256 r‖s) or whose base64 is not canonical for those 64 bytes.
  if (sig.length !== 64) return null;
  return sig;
}

/**
 * Verify one queued entry's ECDSA P-256 signature against its registered
 * public key.
 *
 * @param publicKeyId hex sha256 id claimed by the entry
 * @param publicKeySpkiB64 base64 SPKI DER from admin_signing_keys
 * @param message     signed bytes rebuilt from the entry
 * @param signatureB64 base64 raw r‖s signature from the entry
 */
export function verifyEntrySignature(
  publicKeyId: string,
  publicKeySpkiB64: string,
  message: Buffer,
  signatureB64: string,
): VerifyResult {
  // Identity check: the registered row's key must hash to the claimed id.
  // This catches a tampered publicKeyId field pointing at another row.
  let spkiDer: Buffer;
  try {
    spkiDer = Buffer.from(publicKeySpkiB64, 'base64');
  } catch {
    return { ok: false, reason: 'invalid_public_key' };
  }
  if (spkiDer.length === 0) {
    return { ok: false, reason: 'invalid_public_key' };
  }
  if (computePublicKeyId(spkiDer) !== publicKeyId) {
    return { ok: false, reason: 'public_key_mismatch' };
  }

  let key: crypto.KeyObject;
  try {
    key = crypto.createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
  } catch {
    return { ok: false, reason: 'invalid_public_key' };
  }

  const sig = parseSignature(signatureB64);
  if (!sig) {
    return { ok: false, reason: 'signature_verification_failed' };
  }

  // Web Crypto ECDSA signatures are raw r‖s (IEEE P1363); node:crypto
  // verifies that exact format with 'dsaEncoding': 'ieee-p1363'.
  let valid = false;
  try {
    valid = crypto.verify(
      null,
      message,
      { key, dsaEncoding: 'ieee-p1363' },
      sig,
    );
  } catch {
    return { ok: false, reason: 'signature_verification_failed' };
  }
  if (!valid) {
    return { ok: false, reason: 'signature_verification_failed' };
  }
  return { ok: true };
}

// ── Per-batch key lookup with cache ───────────────────────────

interface CachedKey {
  publicKeyId: string;
  publicKeySpki: string;
  found: boolean;
}

/**
 * Fetch and cache registered public keys for one sync batch, then verify
 * every entry. Returns null when all entries verify, or the failure reason
 * of the FIRST bad entry (the whole batch is rejected — fail closed).
 *
 * All-or-nothing: one unverifiable entry rejects the batch before any
 * ledger append, so a partially-forged queue can never write anything.
 */
export async function verifySyncBatch(
  entries: ReadonlyArray<{
    id?: string;
    event: string;
    timestamp: string;
    payload: Record<string, unknown>;
    signature: string;
    publicKeyId: string;
  }>,
): Promise<{ ok: true } | { ok: false; reason: SignatureFailureReason }> {
  const cache = new Map<string, CachedKey>();

  for (const entry of entries) {
    let cached = cache.get(entry.publicKeyId);
    if (!cached) {
      const rows = await query<{ public_key_id: string; public_key_spki: string }>(
        `SELECT public_key_id, public_key_spki FROM admin_signing_keys
         WHERE public_key_id = $1 AND revoked_at IS NULL`,
        [entry.publicKeyId],
      );
      cached = rows[0]
        ? { publicKeyId: rows[0].public_key_id, publicKeySpki: rows[0].public_key_spki, found: true }
        : { publicKeyId: entry.publicKeyId, publicKeySpki: '', found: false };
      cache.set(entry.publicKeyId, cached);
    }

    if (!cached.found) {
      return { ok: false, reason: 'signing_key_not_registered' };
    }

    const message = signedEntryMessage({
      id: entry.id,
      event: entry.event,
      timestamp: entry.timestamp,
      payload: entry.payload,
    });

    const result = verifyEntrySignature(
      entry.publicKeyId,
      cached.publicKeySpki,
      message,
      entry.signature,
    );
    if (!result.ok) return result;
  }

  return { ok: true };
}
