/**
 * SecureAuth — Audit Log API
 *
 * GET /api/logs            — List audit logs (paginated, filterable)
 * GET /api/logs/:id        — Get single log entry
 *
 * Also exports writeLog() for use by other modules.
 */
import { Router, type Request, type Response } from 'express';
import { query } from '../database/pool.js';
import { generateId } from '../utils/id.js';
import { requireAuth } from '../middleware/auth.js';
import { appendLedger } from '../ledger/chain.js';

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
router.post('/sync', async (req: Request, res: Response) => {
  const { entries } = req.body as { entries?: Array<{ event: string; timestamp: string; payload: Record<string, unknown> }> };

  if (!entries || !Array.isArray(entries)) {
    res.status(400).json({ error: 'entries array required' });
    return;
  }

  let synced = 0;
  for (const entry of entries) {
    try {
      await appendLedger({
        eventKey: `OfflineSync.${entry.event}`,
        payload: { ...entry.payload, originalTimestamp: entry.timestamp },
      });
      synced++;
    } catch { /* continue on error */ }
  }

  res.json({ success: true, synced, total: entries.length });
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
