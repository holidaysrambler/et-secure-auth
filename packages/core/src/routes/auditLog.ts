/**
 * SecureAuth — Audit Log API
 *
 * GET /api/logs            — List audit logs (paginated, filterable)
 * GET /api/logs/:id        — Get single log entry
 *
 * Also exports writeLog() for use by other modules.
 */
import { Router, type Request, type Response } from 'express';
import * as crypto from 'node:crypto';
import { query } from '../database/pool.js';
import { generateId } from '../utils/id.js';
import { requireAuth } from '../middleware/auth.js';
import { appendLedger } from '../ledger/chain.js';
import { verifySyncBatch } from '../utils/entrySignature.js';
import { OfflineSyncRequestSchema } from '@secure-auth/schemas';

const router = Router();

// ── Write Log ─────────────────────────────────────────────────

export interface WriteLogParams {
  key: string;
  payload?: Record<string, unknown>;
  userId?: string;
  applicationId?: string;
  sessionId?: string;
  ip?: string;
  userAgent?: string;
  result?: 'Success' | 'Error';
  interactionId?: string;
}

export async function writeLog(params: WriteLogParams): Promise<void> {
  const id = generateId();
  await query(
    `INSERT INTO audit_logs
     (id, interaction_id, key, payload, user_id, application_id,
      session_id, ip, user_agent, result)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8::inet, $9, $10)`,
    [
      id,
      params.interactionId ?? null,
      params.key,
      JSON.stringify(params.payload ?? {}),
      params.userId ?? null,
      params.applicationId ?? null,
      params.sessionId ?? null,
      params.ip ?? null,
      params.userAgent ?? null,
      params.result ?? 'Success',
    ],
  );
}

// ── POST /sync — Sync offline audit entries from devices ─────
// Idempotent: validated against the shared Zod contract and de-duplicated via
// the Idempotency-Key header (request-level) plus a per-entry dedupe marker so
// a retried offline queue can never double-append to the hash-chained ledger.
router.post('/sync', async (req: Request, res: Response) => {
  const parsed = OfflineSyncRequestSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'invalid_payload', issues: parsed.error.issues });
    return;
  }
  const entries = parsed.data.entries;

  const idempotencyKeyHeader = req.headers['idempotency-key'];
  const idempotencyKey =
    typeof idempotencyKeyHeader === 'string' &&
    idempotencyKeyHeader.length > 0 &&
    idempotencyKeyHeader.length <= 255
      ? idempotencyKeyHeader
      : null;

  // Request-level fast path: if this Idempotency-Key was already processed,
  // acknowledge without touching the ledger again.
  if (idempotencyKey) {
    const existing = await query<{ id: string }>(
      `SELECT id FROM offline_sync_receipts WHERE idempotency_key = $1`,
      [idempotencyKey],
    );
    if (existing[0]) {
      res.json({ success: true, synced: 0, total: entries.length, duplicate: true });
      return;
    }
  }

  // Zero-trust gate: verify EVERY entry's ECDSA P-256 signature against the
  // public key registered at the device's login handshake, BEFORE any
  // receipt/claim/ledger write. All-or-nothing — one unverifiable entry
  // rejects the whole batch (fail closed), so a forged queue can never
  // append anything to the hash-chained ledger. (Placed after the
  // idempotency fast path so an already-processed batch still
  // acknowledges as duplicate even if its key was later revoked.)
  const verified = await verifySyncBatch(entries);
  if (!verified.ok) {
    res.status(403).json({ error: verified.reason });
    return;
  }

  let synced = 0;
  for (const entry of entries) {
    // Per-entry idempotency: use the client-provided id when present, else a
    // deterministic content hash, so retries never write the same entry twice.
    const derivedId = crypto
      .createHash('sha256')
      .update(`${entry.event}|${entry.timestamp}|${JSON.stringify(entry.payload)}`)
      .digest('hex');
    const entryId = (entry.id ?? derivedId).slice(0, 128);

    // Atomically claim the entry. Empty result ⇒ already synced on a prior attempt.
    const claimed = await query<{ entry_id: string }>(
      `INSERT INTO offline_sync_entries (entry_id) VALUES ($1)
       ON CONFLICT (entry_id) DO NOTHING
       RETURNING entry_id`,
      [entryId],
    );
    if (claimed.length === 0) continue;

    try {
      await appendLedger({
        eventKey: `OfflineSync.${entry.event}`,
        payload: {
          ...entry.payload,
          originalTimestamp: entry.timestamp,
          idempotencyKey,
          // Provenance: which registered device key signed this entry
          // (verified above before any write).
          signedBy: entry.publicKeyId,
        },
      });
      synced++;
    } catch {
      // Release the claim so a later retry can attempt this entry again.
      await query(`DELETE FROM offline_sync_entries WHERE entry_id = $1`, [entryId]).catch(() => {});
    }
  }

  // Record the receipt so subsequent retries with the same key short-circuit.
  if (idempotencyKey) {
    await query(
      `INSERT INTO offline_sync_receipts (idempotency_key, entry_count) VALUES ($1, $2)
       ON CONFLICT (idempotency_key) DO NOTHING`,
      [idempotencyKey, entries.length],
    ).catch(() => {});
  }

  res.json({ success: true, synced, total: entries.length, duplicate: false });
});

// ── Read Logs ─────────────────────────────────────────────────

router.get('/', requireAuth(['read:logs']), async (req: Request, res: Response) => {
  const page     = Math.max(1, parseInt(String(req.query['page'] ?? '1'), 10));
  const pageSize = Math.min(100, Math.max(1, parseInt(String(req.query['pageSize'] ?? '20'), 10)));
  const userId   = req.query['userId'] as string | undefined;
  const key      = req.query['key'] as string | undefined;
  const result   = req.query['result'] as string | undefined;
  const offset   = (page - 1) * pageSize;

  const conditions: string[] = [];
  const params: unknown[] = [pageSize, offset];

  if (userId) { params.push(userId);  conditions.push(`user_id = $${params.length}`); }
  if (key)    { params.push(`%${key}%`); conditions.push(`key ILIKE $${params.length}`); }
  if (result) { params.push(result);  conditions.push(`result = $${params.length}`); }

  const where = conditions.length ? `WHERE ${conditions.join(' AND ')}` : '';

  const logs = await query<{
    id: string; key: string; result: string; created_at: Date;
    user_id: string | null; application_id: string | null;
    ip: string | null; user_agent: string | null;
  }>(
    `SELECT id, key, result, created_at, user_id, application_id, ip, user_agent
     FROM audit_logs ${where}
     ORDER BY created_at DESC LIMIT $1 OFFSET $2`,
    params,
  );

  const countResult = await query<{ count: string }>(
    `SELECT COUNT(*) AS count FROM audit_logs ${where}`,
    conditions.length ? params.slice(2) : [],
  );

  res.json({
    logs,
    total: parseInt(countResult[0]?.count ?? '0', 10),
    page,
    pageSize,
  });
});

router.get('/:id', requireAuth(['read:logs']), async (req: Request, res: Response) => {
  const rows = await query<{
    id: string; interaction_id: string | null; key: string; payload: object;
    created_at: Date; user_id: string | null; application_id: string | null;
    session_id: string | null; ip: string | null; user_agent: string | null; result: string;
  }>(
    `SELECT * FROM audit_logs WHERE id = $1`,
    [req.params['id']],
  );
  if (!rows[0]) {
    res.status(404).json({ error: 'log_not_found' });
    return;
  }
  res.json(rows[0]);
});

export const auditLogRouter = router;
