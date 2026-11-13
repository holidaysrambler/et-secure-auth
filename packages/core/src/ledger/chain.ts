/**
 * SecureAuth — Hash-Chained Immutable Ledger
 *
 * Every ledger entry is SHA-256 hashed and chained to the previous entry.
 * Tampering with any entry breaks the chain — detectable via verifyChain().
 *
 * Schema (ledger_entries table):
 *   id, seq (auto-increment), event_key, payload_json, user_id, ip,
 *   entry_hash (SHA-256 of content + prev_hash), prev_hash, created_at
 *
 * Properties:
 *   - Append-only: no UPDATE or DELETE — enforced at DB level (ROW SECURITY)
 *   - Tamper-evident: changing any field changes entry_hash → breaks all subsequent entries
 *   - Single-instance: optimised for sub-5ms writes with covering indexes
 */
import * as crypto from 'node:crypto';
import { query } from '../database/pool.js';
import { generateId } from '../utils/id.js';

export interface LedgerEntry {
  id: string;
  seq: number;
  event_key: string;
  payload: Record<string, unknown>;
  user_id: string | null;
  ip: string | null;
  entry_hash: string;
  prev_hash: string;
  created_at: Date;
}

/** Compute SHA-256 hash of an entry's content fields + prev_hash */
function computeEntryHash(
  id: string,
  seq: number,
  eventKey: string,
  payloadJson: string,
  userId: string | null,
  ip: string | null,
  createdAt: string,
  prevHash: string,
): string {
  const content = `${id}|${seq}|${eventKey}|${payloadJson}|${userId ?? ''}|${ip ?? ''}|${createdAt}|${prevHash}`;
  return crypto.createHash('sha256').update(content).digest('hex');
}

/** Get the hash of the latest ledger entry (or genesis hash if empty) */
async function getLatestHash(): Promise<{ prevHash: string; nextSeq: number }> {
  const rows = await query<{ entry_hash: string; seq: number }>(
    `SELECT entry_hash, seq FROM ledger_entries ORDER BY seq DESC LIMIT 1`,
  );
  if (!rows[0]) {
    // Genesis: hash of the constant genesis string
    return {
      prevHash: crypto.createHash('sha256').update('SecureAuth:genesis:0').digest('hex'),
      nextSeq: 1,
    };
  }
  return { prevHash: rows[0].entry_hash, nextSeq: rows[0].seq + 1 };
}

/** Append an entry to the ledger. Returns the entry hash. */
export async function appendLedger(params: {
  eventKey: string;
  payload: Record<string, unknown>;
  userId?: string | null;
  ip?: string | null;
}): Promise<string> {
  const id = generateId();
  const { prevHash, nextSeq } = await getLatestHash();
  const createdAt = new Date().toISOString();
  const payloadJson = JSON.stringify(params.payload);

  const entryHash = computeEntryHash(
    id, nextSeq, params.eventKey, payloadJson,
    params.userId ?? null, params.ip ?? null, createdAt, prevHash,
  );

  await query(
    `INSERT INTO ledger_entries
     (id, seq, event_key, payload_json, user_id, ip, entry_hash, prev_hash, created_at)
     VALUES ($1, $2, $3, $4, $5, $6::inet, $7, $8, $9)`,
    [
      id, nextSeq, params.eventKey, payloadJson,
      params.userId ?? null, params.ip ?? null,
      entryHash, prevHash, createdAt,
    ],
  );

  return entryHash;
}

/** Verify the full chain integrity. Returns { valid, brokenAt } */
export async function verifyChain(): Promise<{ valid: boolean; brokenAt: number | null; totalEntries: number }> {
  const entries = await query<{
    id: string; seq: number; event_key: string; payload_json: string;
    user_id: string | null; ip: string | null; entry_hash: string;
    prev_hash: string; created_at: string;
  }>(
    `SELECT id, seq, event_key, payload_json, user_id, ip, entry_hash, prev_hash, created_at
     FROM ledger_entries ORDER BY seq ASC`,
  );

  if (entries.length === 0) return { valid: true, brokenAt: null, totalEntries: 0 };

  let expectedPrevHash = crypto.createHash('sha256').update('SecureAuth:genesis:0').digest('hex');

  for (const entry of entries) {
    // Verify prev_hash continuity
    if (entry.prev_hash !== expectedPrevHash) {
      return { valid: false, brokenAt: entry.seq, totalEntries: entries.length };
    }

    // Recompute entry hash
    const computed = computeEntryHash(
      entry.id, entry.seq, entry.event_key, entry.payload_json,
      entry.user_id, entry.ip,
      typeof entry.created_at === 'string' ? entry.created_at : new Date(entry.created_at as string).toISOString(),
      entry.prev_hash,
    );

    if (computed !== entry.entry_hash) {
      return { valid: false, brokenAt: entry.seq, totalEntries: entries.length };
    }

    expectedPrevHash = entry.entry_hash;
  }

  return { valid: true, brokenAt: null, totalEntries: entries.length };
}

/** Read paginated ledger entries */
export async function readLedger(params: {
  page?: number; pageSize?: number; userId?: string; eventKey?: string;
}): Promise<{ entries: LedgerEntry[]; total: number }> {
  const page     = Math.max(1, params.page ?? 1);
  const pageSize = Math.min(200, params.pageSize ?? 50);
  const offset   = (page - 1) * pageSize;

  const conditions: string[] = [];
  const args: unknown[]      = [pageSize, offset];

  if (params.userId) {
    args.push(params.userId);
    conditions.push(`user_id = $${args.length}`);
  }
  if (params.eventKey) {
    args.push(`%${params.eventKey}%`);
    conditions.push(`event_key ILIKE $${args.length}`);
  }

  const where = conditions.length ? `WHERE ${conditions.join(' AND ')}` : '';

  const rows = await query(
    `SELECT id, seq, event_key,
            payload_json::jsonb as payload,
            user_id, ip, entry_hash, prev_hash, created_at
     FROM ledger_entries ${where}
     ORDER BY seq DESC LIMIT $1 OFFSET $2`,
    args,
  ) as unknown as LedgerEntry[];

  const countRows = await query<{ count: string }>(
    `SELECT COUNT(*) as count FROM ledger_entries ${where}`,
    conditions.length ? args.slice(2) : [],
  );

  return {
    entries: rows,
    total: parseInt(countRows[0]?.count ?? '0', 10),
  };
}
