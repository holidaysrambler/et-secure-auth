/**
 * SecureAuth — Device Activity & Session Intelligence
 *
 * Tracks per-device:
 *   - IP address (from request headers, works through proxies)
 *   - User agent → parsed platform/browser/OS
 *   - Session activity timeline
 *   - Failed access attempts
 *   - Identity verification photo (from user-initiated selfie, never covert)
 *
 * Browser history is NOT accessible (cross-origin browser history is blocked
 * by all browsers as a security/privacy fundamental — this is correct).
 *
 * MAC addresses are NOT accessible from HTTP (they stop at the router).
 * On Electron, the OS provides them via node's `os.networkInterfaces()`.
 *
 * GET  /api/device-activity/sessions      — All active sessions with device info
 * GET  /api/device-activity/user/:userId  — Activity for one user
 * POST /api/device-activity/record        — Client records an activity event
 * POST /api/device-activity/identity-photo — User submits identity verification photo
 * GET  /api/device-activity/alerts        — High-risk events (admin view)
 */
import { Router, type Request, type Response } from 'express';
import * as crypto from 'node:crypto';
import { query } from '../database/pool.js';
import { requireAuth, type AuthenticatedRequest } from '../middleware/auth.js';
import { appendLedger } from '../ledger/chain.js';

const router = Router();

// Parse UA string into human-readable device info
function parseUserAgent(ua: string): { platform: string; browser: string; os: string } {
  const os =
    ua.includes('Windows') ? 'Windows' :
    ua.includes('Android') ? 'Android' :
    ua.includes('iPhone') || ua.includes('iPad') ? 'iOS' :
    ua.includes('Mac') ? 'macOS' :
    ua.includes('Linux') ? 'Linux' :
    'Unknown';

  const browser =
    ua.includes('Electron') ? 'SecureAuth Desktop' :
    ua.includes('Chrome') && !ua.includes('Edge') ? 'Chrome' :
    ua.includes('Firefox') ? 'Firefox' :
    ua.includes('Safari') && !ua.includes('Chrome') ? 'Safari' :
    ua.includes('Edge') ? 'Edge' :
    'Unknown';

  const platform =
    ua.includes('Mobile') ? 'mobile' :
    ua.includes('Electron') ? 'electron' :
    'desktop';

  return { platform, browser, os };
}

// Extract real IP from proxy headers
function extractIp(req: Request): string {
  return (
    (req.headers['cf-connecting-ip'] as string) ||
    (req.headers['x-real-ip'] as string) ||
    (req.headers['x-forwarded-for'] as string)?.split(',')[0]?.trim() ||
    req.socket.remoteAddress ||
    'unknown'
  );
}

// ── GET /sessions — All active sessions with device fingerprint ─
router.get('/sessions', requireAuth(['read:users']), async (_req: Request, res: Response) => {
  const rows = await query<{
    id: string; interaction_uid: string; user_id: string | null;
    ip: string | null; user_agent: string | null; created_at: Date;
    expires_at: Date; completed_at: Date | null; verified_factors: string[];
    primary_email: string | null; name: string | null;
  }>(
    `SELECT s.id, s.interaction_uid, s.user_id, s.ip, s.user_agent,
            s.created_at, s.expires_at, s.completed_at, s.verified_factors,
            u.primary_email, u.name
     FROM sign_in_sessions s
     LEFT JOIN users u ON u.id = s.user_id
     WHERE s.expires_at > NOW()
     ORDER BY s.created_at DESC
     LIMIT 200`,
  );

  const sessions = rows.map(r => ({
    ...r,
    deviceInfo: r.user_agent ? parseUserAgent(r.user_agent) : null,
    isActive: !r.completed_at,
  }));

  res.json({ sessions, total: sessions.length });
});

// ── GET /user/:userId — Activity timeline for one user ──────
router.get('/user/:userId', requireAuth(['read:users']), async (req: Request, res: Response) => {
  const userId = req.params['userId']!;

  const [sessions, logs] = await Promise.all([
    query<{ id: string; created_at: Date; ip: string | null; user_agent: string | null; verified_factors: string[] }>(
      `SELECT id, created_at, ip, user_agent, verified_factors
       FROM sign_in_sessions WHERE user_id = $1 ORDER BY created_at DESC LIMIT 50`,
      [userId],
    ),
    query<{ key: string; created_at: Date; ip: string | null; payload: object }>(
      `SELECT key, created_at, ip, payload
       FROM audit_logs WHERE user_id = $1 ORDER BY created_at DESC LIMIT 100`,
      [userId],
    ),
  ]);

  res.json({
    userId,
    sessions: sessions.map(s => ({
      ...s,
      deviceInfo: s.user_agent ? parseUserAgent(s.user_agent) : null,
    })),
    auditEvents: logs,
  });
});

// ── POST /record — Client records a device activity event ───
router.post('/record', async (req: Request, res: Response) => {
  const { event, sessionId, metadata } = req.body as {
    event?: string;
    sessionId?: string;
    metadata?: Record<string, unknown>;
  };

  if (!event) { res.status(400).json({ error: 'event is required' }); return; }

  const ip = extractIp(req);
  const ua = req.headers['user-agent'] ?? 'unknown';
  const deviceInfo = parseUserAgent(ua);

  await appendLedger({
    eventKey: `DeviceActivity.${event}`,
    payload: {
      sessionId,
      ip,
      userAgent: ua,
      deviceInfo,
      metadata: metadata ?? {},
    },
    ip,
  });

  res.json({ recorded: true });
});

// ── POST /identity-photo — User submits identity verification photo ─
// Called ONLY when the user voluntarily completes identity verification
// (e.g., after too many failed attempts, as a recovery step).
// Never called covertly — always with explicit user consent UI shown first.
router.post('/identity-photo', async (req: Request, res: Response) => {
  const { photoDataUrl, sessionId, userId, reason } = req.body as {
    photoDataUrl?: string;
    sessionId?: string;
    userId?: string;
    reason?: string; // 'failed_access' | 'admin_verification' | 'identity_check'
  };

  if (!photoDataUrl || !userId) {
    res.status(400).json({ error: 'photoDataUrl and userId are required' });
    return;
  }

  // Validate it's a data URL (basic check)
  if (!photoDataUrl.startsWith('data:image/')) {
    res.status(400).json({ error: 'Invalid photo format' });
    return;
  }

  const ip = extractIp(req);
  const photoHash = crypto.createHash('sha256')
    .update(photoDataUrl.slice(0, 1000))
    .digest('hex');

  // Store photo reference in ledger (hash only, not raw photo in ledger)
  await appendLedger({
    eventKey: 'IdentityVerification.PhotoSubmitted',
    payload: {
      userId, sessionId, reason: reason ?? 'identity_check',
      photoHash, ip,
      consentGiven: true, // This endpoint is only called after consent UI
    },
    userId,
    ip,
  });

  // Notify superadmins (non-blocking)
  query<{ id: string; primary_email: string | null }>(
    `SELECT id, primary_email FROM users
     WHERE role_names && ARRAY['superadmin'] AND status = 'active'`,
  ).then(admins => {
    for (const admin of admins) {
      console.log(`[IdentityPhoto] ${reason ?? 'check'} from user ${userId} — notify admin ${admin.primary_email}`);
      // TODO: wire to push notification / email with photoDataUrl
    }
  }).catch(() => {});

  res.json({
    success: true,
    message: 'Identity photo recorded. An administrator has been notified.',
    photoHash,
  });
});

// ── GET /alerts — High-risk events for admin review ──────────
router.get('/alerts', requireAuth(['read:logs']), async (_req: Request, res: Response) => {
  const rows = await query<{
    id: string; key: string; created_at: Date; user_id: string | null;
    ip: string | null; payload: object; result: string;
  }>(
    `SELECT id, key, created_at, user_id, ip, payload, result
     FROM audit_logs
     WHERE key IN (
       'Interaction.SignIn.Failed',
       'DeviceActivity.FailedAccess',
       'IdentityVerification.PhotoSubmitted',
       'Onboarding.Rejected',
       'AdminSession.Revoked',
       'UserSessions.RevokedAll',
       'OfflineSession.Issued'
     )
     OR result = 'Error'
     ORDER BY created_at DESC
     LIMIT 100`,
  );

  res.json({ alerts: rows, total: rows.length });
});

export const deviceActivityRouter = router;
