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
 *
 * Device Authorization Gate (admin / superadmin approval for user devices):
 * POST /api/sessions/device-approval              — Issue approval challenge (admin)
 * GET  /api/sessions/device-approval/pending     — List pending approvals (admin)
 * GET  /api/sessions/device-approval/:id         — Poll approval status (device / admin)
 * POST /api/sessions/device-approval/:id/approve — Admin decides: push | totp | email_otp
 * POST /api/sessions/device-approval/:id/deny    — Admin denies
 */
import { Router, type Request, type Response } from 'express';
import { query } from '../database/pool.js';
import { requireAuth, type AuthenticatedRequest } from '../middleware/auth.js';
import { issuePushChallenge, getPushChallenge, respondPushChallenge } from '../mfa/hotp.js';
import {
  issueDeviceApproval, getDeviceApproval, listPendingDeviceApprovals,
  decideDeviceApproval, denyDeviceApproval, markApprovedByPush,
  type DeviceApprovalMethod,
} from '../mfa/deviceApproval.js';
import { appendLedger } from '../ledger/chain.js';
import { pushToAdmins } from '../ws/server.js';
import {
  DeviceApprovalIssueSchema,
  DeviceApprovalDecisionSchema,
  PushChallengeIssueSchema,
  PushChallengeRespondSchema,
} from '@secure-auth/schemas';

const router = Router();

/** Reject malformed payloads against the shared Zod contract. */
function invalidPayload(res: Response, issues: unknown): void {
  res.status(400).json({ error: 'invalid_payload', issues });
}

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

// ── Device Authorization: issue challenge (admin) ──────────────
router.post(
  '/device-approval',
  requireAuth(['manage:users']),
  async (req: AuthenticatedRequest, res: Response) => {
    const parsed = DeviceApprovalIssueSchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      invalidPayload(res, parsed.error.issues);
      return;
    }
    const { userId, deviceId, action, methods } = parsed.data;

    const result = await issueDeviceApproval({
      userId, deviceId, action, methods,
    });

    if ('autoApproved' in result) {
      res.json({ status: 'approved', autoApproved: true, userId, deviceId });
      return;
    }

    const c = result.challenge;
    res.json({
      status: 'pending',
      challengeId: c.id,
      userId: c.userId,
      deviceId: c.deviceId,
      action: c.action,
      method: c.method,
      number: c.number,
      pushChallengeId: c.pushChallengeId,
      pushChannelSig: c.channelSig,
      expiresInSeconds: Math.max(1, Math.round((c.expiresAt - Date.now()) / 1000)),
    });
  },
);

// ── Device Authorization: pending list (admin) ────────────────
router.get(
  '/device-approval/pending',
  requireAuth(['manage:users']),
  async (_req: AuthenticatedRequest, res: Response) => {
    const pending = listPendingDeviceApprovals().map((c) => ({
      challengeId: c.id,
      userId: c.userId,
      deviceId: c.deviceId,
      action: c.action,
      status: c.status,
      method: c.method,
      number: c.number,
      expiresAt: new Date(c.expiresAt).toISOString(),
      createdAt: new Date(c.createdAt).toISOString(),
    }));
    res.json({ approvals: pending, total: pending.length });
  },
);

// ── Device Authorization: status (device / admin) ─────────────
router.get(
  '/device-approval/:id',
  requireAuth(),
  async (req: Request, res: Response) => {
    const c = getDeviceApproval(req.params['id']!);
    if (!c) { res.status(404).json({ error: 'challenge_not_found_or_expired' }); return; }
    res.json({
      challengeId: c.id,
      userId: c.userId,
      deviceId: c.deviceId,
      action: c.action,
      status: c.status,
      method: c.method,
      number: c.number,
      pushChannelSig: c.channelSig,
      expiresAt: new Date(c.expiresAt).toISOString(),
      createdAt: new Date(c.createdAt).toISOString(),
      decidedAt: c.decidedAt ? new Date(c.decidedAt).toISOString() : null,
    });
  },
);

// ── Device Authorization: admin decides (approve / deny) ──────
router.post(
  '/device-approval/:id/approve',
  requireAuth(['manage:users']),
  async (req: AuthenticatedRequest, res: Response) => {
    const parsed = DeviceApprovalDecisionSchema.safeParse(req.body ?? {});
    if (!parsed.success) {
      invalidPayload(res, parsed.error.issues);
      return;
    }
    const { method, totpCode, emailOtp } = parsed.data;
    const c = getDeviceApproval(req.params['id']!);
    if (!c) { res.status(404).json({ error: 'challenge_not_found_or_expired' }); return; }

    const result = await decideDeviceApproval(c.id, {
      userId: c.userId,
      method,
      totpCode,
      emailOtp,
    });

    if (result.approved) {
      res.json({ success: true, status: 'approved', method: c.method });
    } else {
      res.status(422).json({ success: false, error: result.reason ?? 'approval_failed' });
    }
  },
);

router.post(
  '/device-approval/:id/deny',
  requireAuth(['manage:users']),
  async (req: AuthenticatedRequest, res: Response) => {
    const c = getDeviceApproval(req.params['id']!);
    if (!c) { res.status(404).json({ error: 'challenge_not_found_or_expired' }); return; }
    const { denied } = await denyDeviceApproval(c.id);
    res.json({ success: true, denied });
  },
);

router.post('/push-challenge', requireAuth(['manage:users']), async (req: AuthenticatedRequest, res: Response) => {
  const parsed = PushChallengeIssueSchema.safeParse(req.body ?? {});
  if (!parsed.success) {
    invalidPayload(res, parsed.error.issues);
    return;
  }
  const { userId, action, deviceToken } = parsed.data;

  const challenge = issuePushChallenge({ userId, action, deviceToken });

  await appendLedger({
    eventKey: 'PushChallenge.Issued',
    payload: { challengeId: challenge.challengeId, action, number: challenge.number, targetUser: userId },
    userId: req.user?.sub,
  });

  // Instant push to every connected admin console (Electron / extension / web)
  pushToAdmins({
    type: 'push_challenge_new',
    challengeId: challenge.challengeId,
    userId,
    action,
    number: challenge.number,
    expiresAt: challenge.expiresAt,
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
  const parsed = PushChallengeRespondSchema.safeParse(req.body ?? {});
  if (!parsed.success) {
    invalidPayload(res, parsed.error.issues);
    return;
  }
  const { number, approve } = parsed.data;

  const result = respondPushChallenge(req.params['id']!, Number(number), Boolean(approve));
  if (!result.success) {
    res.status(422).json({ error: result.reason }); return;
  }

  const c = getPushChallenge(req.params['id']!);
  // Propagate admin push approval → device authorization gate
  if (c) {
    markApprovedByPush(c.challengeId);
  }
  await appendLedger({
    eventKey: approve ? 'PushChallenge.Approved' : 'PushChallenge.Denied',
    payload: { challengeId: req.params['id'], action: c?.action, numberMatched: result.success },
    userId: c?.userId,
  });

  res.json({ success: true, approved: approve });
});

export const sessionsRouter = router;
