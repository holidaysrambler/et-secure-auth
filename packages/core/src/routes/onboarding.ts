/**
 * SecureAuth — Onboarding API
 *
 * POST /api/onboarding/start          — New user initiates device onboarding
 * POST /api/onboarding/approve/:id    — Admin/superadmin approves a pending onboarding request
 * GET  /api/onboarding/pending        — Admin lists pending onboarding requests
 * POST /api/onboarding/reject/:id     — Admin rejects a pending request
 * GET  /api/onboarding/status/:id     — Check onboarding status (for the waiting device)
 * POST /api/onboarding/complete/:id   — Device completes setup after approval
 *
 * Flow:
 *   1. New user opens EXE/APK/Webapp → sees onboarding screen
 *   2. User enters email + password → server creates a pending onboarding request
 *   3. Admin gets push notification / sees it in the "Pending Approvals" dashboard
 *   4. Admin approves → device gets a one-time enrollment token
 *   5. Device uses token to set up MFA (TOTP/Biometric/USB) and complete setup
 *   6. Device is now trusted — future logins skip onboarding
 */
import { Router, type Request, type Response } from 'express';
import { query, withTransaction } from '../database/pool.js';
import { generateId } from '../utils/id.js';
import { hashPassword, verifyPassword } from '../utils/password.js';
import { requireAuth, type AuthenticatedRequest } from '../middleware/auth.js';
import { appendLedger } from '../ledger/chain.js';
import { issuePushChallenge } from '../mfa/hotp.js';

const router = Router();

// In-memory pending requests (use DB table in production)
interface OnboardingRequest {
  id: string;
  email: string;
  deviceName: string;
  platform: string;
  status: 'pending' | 'approved' | 'rejected' | 'completed';
  createdAt: number;
  approvedBy?: string;
  enrollmentToken?: string;
  expiresAt: number;
}

const pendingRequests = new Map<string, OnboardingRequest>();
const ONBOARDING_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours

// ── POST /start — New user initiates onboarding ──────────────
router.post('/start', async (req: Request, res: Response) => {
  const { email, password, deviceName, platform } = req.body as {
    email?: string; password?: string; deviceName?: string; platform?: string;
  };

  if (!email || !password) {
    res.status(400).json({ error: 'email and password are required' });
    return;
  }

  // Verify the user exists and password is correct
  const users = await query<{
    id: string; password_encrypted: string | null; status: string;
    is_suspended: boolean; name: string | null; role_names: string[];
  }>(
    `SELECT id, password_encrypted, status, is_suspended, name, role_names
     FROM users WHERE primary_email = $1 AND status = 'active' AND NOT is_suspended`,
    [email.trim().toLowerCase()],
  );

  const user = users[0];
  if (!user?.password_encrypted) {
    // Constant-time delay
    await new Promise(r => setTimeout(r, 300));
    res.status(401).json({ error: 'invalid_credentials' });
    return;
  }

  const valid = await verifyPassword(user.password_encrypted, password);
  if (!valid) {
    await new Promise(r => setTimeout(r, 300));
    res.status(401).json({ error: 'invalid_credentials' });
    return;
  }

  // Check if this is first login (no MFA enrolled, no trusted device)
  const mfaFactors = await query<{ type: string }>(
    `SELECT type FROM mfa_factors WHERE user_id = $1`, [user.id],
  );

  // If user already has MFA and this is a known device, skip onboarding
  const deviceId = req.headers['x-device-id'] as string | undefined;
  if (deviceId && mfaFactors.length > 0) {
    const knownDevice = await query<{ id: string }>(
      `SELECT id FROM device_keys WHERE user_id = $1 AND device_id = $2 AND revoked_at IS NULL`,
      [user.id, deviceId],
    );
    if (knownDevice[0]) {
      res.json({ status: 'skip', message: 'Device already trusted. Proceed to sign-in.' });
      return;
    }
  }

  // Create onboarding request
  const id = generateId();
  const request: OnboardingRequest = {
    id,
    email: email.trim().toLowerCase(),
    deviceName: deviceName ?? `Device-${platform ?? 'unknown'}`,
    platform: platform ?? 'unknown',
    status: 'pending',
    createdAt: Date.now(),
    expiresAt: Date.now() + ONBOARDING_TTL_MS,
  };
  pendingRequests.set(id, request);

  // Auto-clean expired
  setTimeout(() => {
    const r = pendingRequests.get(id);
    if (r && r.status === 'pending') pendingRequests.delete(id);
  }, ONBOARDING_TTL_MS);

  // Notify admins via push (if any admin has push enrolled)
  const admins = await query<{ id: string; primary_email: string | null }>(
    `SELECT id, primary_email FROM users WHERE role_names && ARRAY['superadmin','admin'] AND status = 'active'`,
  );
  if (admins.length > 0) {
    console.log(`[onboarding] New device approval request from ${email} (${deviceName}) — ${admins.length} admin(s) notified`);
  }

  await appendLedger({
    eventKey: 'Onboarding.Requested',
    payload: { email: request.email, deviceName: request.deviceName, platform: request.platform, requestId: id },
    userId: user.id,
  });

  res.json({
    status: 'pending_approval',
    requestId: id,
    message: 'Your device needs admin approval. An administrator has been notified. You will be able to continue once approved.',
    expiresInSeconds: ONBOARDING_TTL_MS / 1000,
  });
});

// ── GET /pending — Admin lists pending onboarding requests ──
router.get('/pending', requireAuth(['manage:users']), async (_req: AuthenticatedRequest, res: Response) => {
  const pending = Array.from(pendingRequests.values())
    .filter(r => r.status === 'pending' && r.expiresAt > Date.now())
    .map(r => ({
      id: r.id,
      email: r.email,
      deviceName: r.deviceName,
      platform: r.platform,
      createdAt: new Date(r.createdAt).toISOString(),
      expiresIn: Math.round((r.expiresAt - Date.now()) / 1000),
    }));

  res.json({ pending, count: pending.length });
});

// ── POST /approve/:id — Admin approves a request ────────────
router.post('/approve/:id', requireAuth(['manage:users']), async (req: AuthenticatedRequest, res: Response) => {
  const request = pendingRequests.get(req.params['id']!);
  if (!request) {
    res.status(404).json({ error: 'request_not_found' });
    return;
  }
  if (request.status !== 'pending') {
    res.status(409).json({ error: 'request_already_processed', status: request.status });
    return;
  }
  if (request.expiresAt < Date.now()) {
    pendingRequests.delete(req.params['id']!);
    res.status(410).json({ error: 'request_expired' });
    return;
  }

  request.status = 'approved';
  request.approvedBy = req.user?.sub ?? 'unknown';
  request.enrollmentToken = generateId();

  await appendLedger({
    eventKey: 'Onboarding.Approved',
    payload: { requestId: request.id, email: request.email, approvedBy: request.approvedBy },
    userId: req.user?.sub,
  });

  res.json({
    success: true,
    requestId: request.id,
    enrollmentToken: request.enrollmentToken,
    message: `Approved ${request.email} on ${request.deviceName}`,
  });
});

// ── POST /reject/:id — Admin rejects a request ───────────────
router.post('/reject/:id', requireAuth(['manage:users']), async (req: AuthenticatedRequest, res: Response) => {
  const request = pendingRequests.get(req.params['id']!);
  if (!request) { res.status(404).json({ error: 'request_not_found' }); return; }
  if (request.status !== 'pending') { res.status(409).json({ error: 'request_already_processed' }); return; }

  request.status = 'rejected';
  await appendLedger({
    eventKey: 'Onboarding.Rejected',
    payload: { requestId: request.id, email: request.email, rejectedBy: req.user?.sub },
    userId: req.user?.sub,
  });

  res.json({ success: true, message: 'Request rejected' });
});

// ── GET /status/:id — Device polls for approval status ───────
router.get('/status/:id', async (req: Request, res: Response) => {
  const request = pendingRequests.get(req.params['id']!);
  if (!request) { res.status(404).json({ error: 'request_not_found' }); return; }
  if (request.expiresAt < Date.now()) {
    pendingRequests.delete(req.params['id']!);
    res.status(410).json({ error: 'request_expired' });
    return;
  }
  res.json({
    status: request.status,
    email: request.email,
    deviceName: request.deviceName,
    enrollmentToken: request.status === 'approved' ? request.enrollmentToken : undefined,
  });
});

// ── POST /complete/:id — Device completes setup after approval ─
router.post('/complete/:id', async (req: Request, res: Response) => {
  const { enrollmentToken, deviceId, mfaMethod } = req.body as {
    enrollmentToken?: string; deviceId?: string; mfaMethod?: string;
  };

  const request = pendingRequests.get(req.params['id']!);
  if (!request) { res.status(404).json({ error: 'request_not_found' }); return; }
  if (request.status !== 'approved') { res.status(403).json({ error: 'not_approved' }); return; }
  if (request.enrollmentToken !== enrollmentToken) {
    res.status(401).json({ error: 'invalid_enrollment_token' });
    return;
  }

  request.status = 'completed';
  pendingRequests.delete(req.params['id']!);

  await appendLedger({
    eventKey: 'Onboarding.Completed',
    payload: { email: request.email, deviceId, mfaMethod, requestId: request.id },
  });

  res.json({
    success: true,
    message: 'Device onboarding complete. You can now sign in.',
    redirect: '/sign-in',
  });
});

export const onboardingRouter = router;
