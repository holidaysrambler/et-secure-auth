/**
 * SecureAuth — Session Management API
 *
 * GET  /api/sessions              — List all active sessions (admin)
 * GET  /api/sessions/:userId      — Sessions for a specific user
 * DELETE /api/sessions/:sessionId — Revoke a specific session
 * DELETE /api/sessions/user/:userId — Revoke all sessions for a user
 * GET  /api/sessions/online       — Real-time online status (last-seen within 5 min)
 *
 * Push approval:
 * POST /api/sessions/push-challenge         — Issue push number-matching challenge
 * GET  /api/sessions/push-challenge/:id     — Poll challenge status
 * POST /api/sessions/push-challenge/:id/respond — Approve/deny from mobile device
 */
import { Router, type Request, type Response } from 'express';
import { query } from '../database/pool.js';
import { requireAuth, type AuthenticatedRequest } from '../middleware/auth.js';
import { issuePushChallenge, getPushChallenge, respondPushChallenge } from '../mfa/hotp.js';
import { appendLedger } from '../ledger/chain.js';

const router = Router();

// ── List all active sessions ──────────────────────────────────
router.get('/', requireAuth(['read:users']), async (_req: Request, res: Response) => {
  const rows = await query<{
    id: string; device_hash: string; created_at: Date;
    last_seen_at: Date; expires_at: Date; user_id: string | null; label: string | null;
  }>(
    `SELECT as2.id, as2.device_hash, as2.created_at, as2.last_seen_at,
            as2.expires_at,
            ad.label,
            u.id as user_id, u.primary_email, u.name
     FROM admin_sessions as2
     LEFT JOIN admin_devices ad ON ad.device_hash = as2.device_hash
     LEFT JOIN users u ON u.id = (
       SELECT user_id FROM sign_in_sessions s2
       WHERE s2.completed_at IS NOT NULL
       ORDER BY s2.completed_at DESC LIMIT 1
     )
     WHERE as2.revoked_at IS NULL AND as2.expires_at > NOW()
     ORDER BY as2.last_seen_at DESC`,
  );
  res.json({ sessions: rows, total: rows.length });
});

// ── List sessions for a specific user ─────────────────────────
router.get('/user/:userId', requireAuth(['read:users']), async (req: Request, res: Response) => {
  const rows = await query<{
    id: string; interaction_uid: string; created_at: Date;
    expires_at: Date; completed_at: Date | null; verified_factors: string[];
    ip: string | null; user_agent: string | null;
  }>(
    `SELECT id, interaction_uid, created_at, expires_at, completed_at,
            verified_factors, ip, user_agent
     FROM sign_in_sessions
     WHERE user_id = $1
     ORDER BY created_at DESC LIMIT 50`,
    [req.params['userId']],
  );
  res.json({ sessions: rows, total: rows.length });
});

// ── Online status (users active within last 5 minutes) ────────
router.get('/online', requireAuth(['read:users']), async (_req: Request, res: Response) => {
  const rows = await query<{
    user_id: string; primary_email: string | null; name: string | null;
    last_sign_in_at: Date | null; session_count: string;
  }>(
    `SELECT u.id as user_id, u.primary_email, u.name, u.last_sign_in_at,
            COUNT(s.id) as session_count
     FROM users u
     JOIN sign_in_sessions s ON s.user_id = u.id
     WHERE s.completed_at IS NOT NULL
       AND s.created_at > NOW() - INTERVAL '5 minutes'
       AND s.expires_at > NOW()
     GROUP BY u.id, u.primary_email, u.name, u.last_sign_in_at
     ORDER BY u.last_sign_in_at DESC NULLS LAST`,
  );
  res.json({ online: rows, count: rows.length, checkedAt: new Date().toISOString() });
});

// ── Revoke a specific admin session ──────────────────────────
router.delete('/:sessionId', requireAuth(['manage:users']), async (req: AuthenticatedRequest, res: Response) => {
  await query(
    `UPDATE admin_sessions SET revoked_at = NOW()
     WHERE id = $1 AND revoked_at IS NULL`,
    [req.params['sessionId']],
  );
  await appendLedger({
    eventKey: 'AdminSession.Revoked',
    payload: { sessionId: req.params['sessionId'], revokedBy: req.user?.sub },
    userId: req.user?.sub,
  });
  res.json({ success: true });
});

// ── Revoke all sessions for a user ────────────────────────────
router.delete('/user/:userId/all', requireAuth(['manage:users']), async (req: AuthenticatedRequest, res: Response) => {
  await query(
    `UPDATE sign_in_sessions SET completed_at = NOW()
     WHERE user_id = $1 AND completed_at IS NULL`,
    [req.params['userId']],
  );
  await appendLedger({
    eventKey: 'UserSessions.RevokedAll',
    payload: { targetUserId: req.params['userId'], revokedBy: req.user?.sub },
    userId: req.user?.sub,
  });
  res.json({ success: true });
});

// ── Push challenge: issue ─────────────────────────────────────
router.post('/push-challenge', requireAuth(['manage:users']), async (req: AuthenticatedRequest, res: Response) => {
  const { userId, action, deviceToken } = req.body as {
    userId?: string; action?: string; deviceToken?: string;
  };
  if (!userId || !action) {
    res.status(400).json({ error: 'userId and action are required' }); return;
  }

  const challenge = issuePushChallenge({ userId, action, deviceToken });

  await appendLedger({
    eventKey: 'PushChallenge.Issued',
    payload: { challengeId: challenge.challengeId, action, number: challenge.number, targetUser: userId },
    userId: req.user?.sub,
  });

  // In production: send push notification to deviceToken here
  console.log(`[PUSH] Challenge for ${userId} action=${action} number=${challenge.number}`);

  res.json({
    challengeId: challenge.challengeId,
    number: challenge.number,
    expiresIn: 120,
    action,
  });
});

// ── Push challenge: poll status ───────────────────────────────
router.get('/push-challenge/:id', requireAuth(), async (req: Request, res: Response) => {
  const c = getPushChallenge(req.params['id']!);
  if (!c) { res.status(404).json({ error: 'challenge_not_found_or_expired' }); return; }
  res.json({
    challengeId: c.challengeId,
    approved: c.approved,
    expired: Date.now() > c.expiresAt,
    action: c.action,
  });
});

// ── Push challenge: respond (from mobile device) ──────────────
router.post('/push-challenge/:id/respond', async (req: Request, res: Response) => {
  const { number, approve } = req.body as { number?: number; approve?: boolean };
  if (number === undefined || approve === undefined) {
    res.status(400).json({ error: 'number and approve are required' }); return;
  }

  const result = respondPushChallenge(req.params['id']!, Number(number), Boolean(approve));
  if (!result.success) {
    res.status(422).json({ error: result.reason }); return;
  }

  const c = getPushChallenge(req.params['id']!);
  await appendLedger({
    eventKey: approve ? 'PushChallenge.Approved' : 'PushChallenge.Denied',
    payload: { challengeId: req.params['id'], action: c?.action, numberMatched: result.success },
    userId: c?.userId,
  });

  res.json({ success: true, approved: approve });
});

export const sessionsRouter = router;
