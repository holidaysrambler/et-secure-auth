/**
 * SecureAuth — Sign-in Experience API
 *
 * This is the core interaction controller — the equivalent of Logto's
 * Experience API that drives the sign-in/sign-up UI flows.
 *
 * Flow:
 *   1. POST /api/experience/sign-in/init        — Start interaction, get session
 *   2. POST /api/experience/sign-in/password    — Submit password
 *   3. POST /api/experience/sign-in/verify-code — Submit email/phone OTP
 *   4. POST /api/experience/sign-in/mfa         — Complete MFA step (delegates to mfa routes)
 *   5. POST /api/experience/sign-in/consent     — Grant consent, complete OIDC interaction
 *   6. GET  /api/experience/sign-in/status/:uid — Poll session state
 *
 *   POST /api/experience/sign-up                — Register new user
 *   POST /api/experience/forgot-password        — Request reset code
 *   POST /api/experience/reset-password         — Set new password
 */
import { Router, type Request, type Response } from 'express';
import * as crypto from 'node:crypto';
import { z } from 'zod';
import { query, withTransaction } from '../database/pool.js';
import { generateId } from '../utils/id.js';
import { hashPassword, verifyPassword, validatePassword } from '../utils/password.js';
import { generateSalt, computeVerifier } from '../crypto/srp.js';
import { emitSecurityEvent } from './zeroKnowledge.js';
import { writeLog } from './auditLog.js';
import { issueDeviceApproval, isDeviceTrusted } from '../mfa/deviceApproval.js';
import { recordFailedAttempt, clearFailedAttempts, isLocked } from '../middleware/security.js';

const router = Router();

class InviteConsumeError extends Error {}
function inviteDigest(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

// ── Helpers ───────────────────────────────────────────────────

function clientIp(req: Request): string {
  return (
    (req.headers['x-forwarded-for'] as string | undefined)?.split(',')[0]?.trim()
    ?? req.socket.remoteAddress
    ?? 'unknown'
  );
}

async function getSignInExperience() {
  const rows = await query<{ mfa: { factors: string[]; policy: string }; sign_up: object; sign_in: object; password_policy: object }>(
    `SELECT mfa, sign_up, sign_in, password_policy FROM sign_in_experience WHERE id = 'default'`,
  );
  return rows[0];
}

async function createSession(interactionUid: string, applicationId: string | null, req: Request) {
  const id = generateId();
  await query(
    `INSERT INTO sign_in_sessions
     (id, interaction_uid, application_id, ip, user_agent, expires_at)
     VALUES ($1, $2, $3, $4::inet, $5, NOW() + INTERVAL '30 minutes')`,
    [id, interactionUid, applicationId, clientIp(req), req.headers['user-agent'] ?? null],
  );
  return id;
}

async function getSession(interactionUid: string) {
  const rows = await query<{
    id: string; user_id: string | null; state: object;
    verified_factors: string[]; expires_at: Date; completed_at: Date | null;
  }>(
    `SELECT id, user_id, state, verified_factors, expires_at, completed_at
     FROM sign_in_sessions WHERE interaction_uid = $1`,
    [interactionUid],
  );
  return rows[0];
}

// ── 1. Init Interaction ───────────────────────────────────────

router.post('/init', async (req: Request, res: Response) => {
  const { interactionUid, applicationId } = req.body as {
    interactionUid?: string; applicationId?: string;
  };

  if (!interactionUid) {
    res.status(400).json({ error: 'interactionUid is required' });
    return;
  }

  const existing = await getSession(interactionUid);
  if (existing) {
    res.json({ sessionId: existing.id, status: 'pending' });
    return;
  }

  const sessionId = await createSession(interactionUid, applicationId ?? null, req);
  const sie = await getSignInExperience();

  res.json({
    sessionId,
    status: 'pending',
    mfaPolicy: sie?.mfa?.policy ?? 'optional',
    availableMfaFactors: sie?.mfa?.factors ?? ['Totp', 'WebAuthn', 'BackupCode'],
  });
});

// ── 2. Password Sign-in ───────────────────────────────────────

const PasswordSignInSchema = z.object({
  interactionUid: z.string().min(1),
  identifier:     z.string().min(1),   // email, username, or phone
  password:       z.string().min(1),
  deviceId:       z.string().max(128).optional(), // user device identity for device-approval gate
});

router.post('/password', async (req: Request, res: Response) => {
  const result = PasswordSignInSchema.safeParse(req.body);
  if (!result.success) {
    res.status(400).json({ error: 'validation_error', issues: result.error.issues });
    return;
  }
  const { interactionUid, identifier, password } = result.data;

  // Check IP-level brute force lockout before hitting DB
  const ip = clientIp(req);
  if (isLocked(ip)) {
    res.status(429).json({ error: 'too_many_attempts', error_description: 'IP temporarily locked' });
    return;
  }

  const session = await getSession(interactionUid);
  if (!session || new Date(session.expires_at) < new Date()) {
    res.status(410).json({ error: 'session_expired_or_not_found' });
    return;
  }
  if (session.completed_at) {
    res.status(409).json({ error: 'interaction_already_completed' });
    return;
  }

  // Find user by email, username, or phone
  const users = await query<{
    id: string; password_encrypted: string | null; status: string;
    is_suspended: boolean; name: string | null; srp_verifier: string | null;
  }>(
    `SELECT id, password_encrypted, status, is_suspended, name, srp_verifier
     FROM users
     WHERE (primary_email = $1 OR username = $1 OR primary_phone = $1)
       AND status = 'active'
       AND NOT is_suspended`,
    [identifier],
  );

  const user = users[0];
  const genericError = { error: 'invalid_credentials' };

  if (!user || !user.password_encrypted) {
    // Constant-time-ish delay to prevent user enumeration
    await new Promise((r) => setTimeout(r, 300));
    recordFailedAttempt(ip);
    await writeLog({
      key: 'Interaction.SignIn.Failed',
      payload: { identifier, reason: 'user_not_found' },
      ip: clientIp(req),
      userAgent: req.headers['user-agent'],
      result: 'Error',
    });
    res.status(401).json(genericError);
    return;
  }

  const passwordValid = await verifyPassword(user.password_encrypted, password);
  if (!passwordValid) {
    recordFailedAttempt(ip);
    await writeLog({
      key: 'Interaction.SignIn.Failed',
      payload: { userId: user.id, reason: 'wrong_password' },
      userId: user.id,
      ip: clientIp(req),
      userAgent: req.headers['user-agent'],
      result: 'Error',
    });
    res.status(401).json(genericError);
    return;
  }

  // Hybrid SRP migration: the plaintext password exists here, transiently, and nowhere
  // else. Compute the verifier from it — NEVER from the stored Argon2 hash.
  if (!user.srp_verifier) {
    try {
      const salt = generateSalt();
      const verifier = computeVerifier(password, salt);
      await query(
        `UPDATE users SET srp_verifier = $1, srp_salt = $2, srp_migrated_at = NOW()
         WHERE id = $3 AND srp_verifier IS NULL`,
        [verifier, salt, user.id],
      );
      await emitSecurityEvent('srp_migration', { actor: user.id, target: user.id, ip: clientIp(req) });
    } catch (_) {
      // Migration must never break a valid password login.
    }
  }

  // ── Device Authorization Gate ───────────────────────────────
  // Installed user devices that are NOT yet trusted are BLOCKED until an
  // admin / superadmin gets a fastest prompt to approve them (push / totp / email_otp).
  let deviceAuthorization: {
    status: string; challengeId: string; userId: string; deviceId: string;
    action: string; method: string; number: number; expiresInSeconds: number;
    pushChannelSig: string;
  } | null = null;

  const deviceId = typeof req.body['deviceId'] === 'string' && req.body['deviceId'].trim().length > 0
    ? (req.body['deviceId'] as string).trim()
    : null;

  if (deviceId) {
    const trusted = await isDeviceTrusted(user.id, deviceId);
    if (!trusted) {
      const result = await issueDeviceApproval({ userId: user.id, deviceId, action: 'sign_in' });
      if (!('autoApproved' in result)) {
        const c = result.challenge;
        deviceAuthorization = {
          status: 'device_authorization_required',
          challengeId: c.id,
          userId: c.userId,
          deviceId: c.deviceId,
          action: c.action,
          method: c.method ?? 'push',
          number: c.number ?? 0,
          expiresInSeconds: Math.max(1, Math.round((c.expiresAt - Date.now()) / 1000)),
          pushChannelSig: c.channelSig,
        };
      }
    }
  }

  // Password verified — clear brute force counter and update session
  clearFailedAttempts(ip);
  await query(
    `UPDATE sign_in_sessions
     SET user_id = $1,
         verified_factors = array_append(verified_factors, 'Password'),
         state = state || $2
     WHERE interaction_uid = $3`,
    [user.id, JSON.stringify({ passwordVerifiedAt: Date.now() }), interactionUid],
  );

  // Check if MFA is required
  const sie = await getSignInExperience();
  const mfaPolicy = sie?.mfa?.policy ?? 'optional';

  const userMfaFactors = await query<{ type: string }>(
    `SELECT type FROM mfa_factors WHERE user_id = $1`,
    [user.id],
  );

  const hasMfa = userMfaFactors.length > 0;
  const mfaRequired = mfaPolicy === 'mandatory' || (hasMfa && mfaPolicy !== 'optional');

  await writeLog({
    key: 'Interaction.SignIn.PasswordVerified',
    payload: { mfaRequired, mfaPolicy, deviceAuthorization: !!deviceAuthorization },
    userId: user.id,
    ip: clientIp(req),
    userAgent: req.headers['user-agent'],
    result: 'Success',
  });

  const mfaStillRequired = !deviceAuthorization && (mfaRequired || hasMfa);

  res.json({
    status: deviceAuthorization
      ? 'device_authorization_required'
      : (mfaStillRequired ? 'mfa_required' : 'authenticated'),
    userId: user.id,
    mfaRequired: mfaStillRequired,
    enrolledFactors: userMfaFactors.map((f) => f.type),
    nextStep: deviceAuthorization ? 'device_approval' : (mfaStillRequired ? 'mfa' : 'consent'),
    ...(deviceAuthorization ? { deviceAuthorization } : {}),
  });
});

// ── 3. Consent & Complete ─────────────────────────────────────

router.post('/consent', async (req: Request, res: Response) => {
  const { interactionUid } = req.body as { interactionUid?: string };
  if (!interactionUid) { res.status(400).json({ error: 'interactionUid is required' }); return; }

  const session = await getSession(interactionUid);
  if (!session?.user_id) {
    res.status(400).json({ error: 'authentication_not_complete' });
    return;
  }
  if (new Date(session.expires_at) < new Date()) {
    res.status(410).json({ error: 'session_expired_or_not_found' });
    return;
  }
  const factorRows = await query<{ type: string }>(
    `SELECT type FROM mfa_factors WHERE user_id = $1`, [session.user_id],
  );
  const enrolled = new Set(factorRows.map((row) => row.type));
  const verified = new Set(session.verified_factors);

  // MFA satisfied if: no factors enrolled, OR at least one enrolled factor was verified,
  // OR the sign-in experience policy is 'optional' (user chose to skip)
  const sie = await getSignInExperience();
  const mfaPolicy = (sie?.mfa as { policy?: string } | undefined)?.policy ?? 'optional';
  const mfaSatisfied =
    enrolled.size === 0 ||
    mfaPolicy === 'optional' ||
    [...verified].some((factor) => enrolled.has(factor));

  if (!mfaSatisfied) {
    res.status(403).json({ error: 'mfa_required', enrolledFactors: [...enrolled] });
    return;
  }

  // Mark interaction complete
  await query(
    `UPDATE sign_in_sessions SET completed_at = NOW() WHERE interaction_uid = $1`,
    [interactionUid],
  );

  // Update last sign-in timestamp
  await query(
    `UPDATE users SET last_sign_in_at = NOW() WHERE id = $1`,
    [session.user_id],
  );

  // Return the signed-in user's roles so the UI can route to the right
  // surface (user dashboard / admin / superadmin) after MFA.
  const roleRows = await query<{ role_names: string[] | null }>(
    `SELECT role_names FROM users WHERE id = $1`, [session.user_id],
  );
  const roleNames = roleRows[0]?.role_names ?? [];

  await writeLog({
    key: 'Interaction.SignIn.Submit',
    payload: { verifiedFactors: session.verified_factors },
    userId: session.user_id,
    ip: req.socket.remoteAddress ?? undefined,
    userAgent: req.headers['user-agent'],
    result: 'Success',
  });

  res.json({ status: 'completed', userId: session.user_id, role_names: roleNames });
});

// ── 4. Session Status ─────────────────────────────────────────

router.get('/status/:uid', async (req: Request, res: Response) => {
  const session = await getSession(req.params['uid']!);
  if (!session) { res.status(404).json({ error: 'session_not_found' }); return; }
  res.json({
    status: session.completed_at ? 'completed' : 'pending',
    userId: session.user_id,
    verifiedFactors: session.verified_factors,
    expiresAt: session.expires_at,
  });
});

// ── Sign-up ───────────────────────────────────────────────────

const SignUpSchema = z.object({
  primaryEmail: z.string().email().optional(),
  username:     z.string().min(3).max(64).regex(/^\w+$/).optional(),
  primaryPhone: z.string().regex(/^\+\d{7,15}$/).optional(),
  password:     z.string().min(8),
  name:         z.string().max(256).optional(),
}).refine((d) => d.primaryEmail ?? d.username ?? d.primaryPhone, {
  message: 'At least one of primaryEmail, username, or primaryPhone is required',
});

router.post('/sign-up', async (req: Request, res: Response) => {
  const result = SignUpSchema.safeParse(req.body);
  if (!result.success) {
    res.status(400).json({ error: 'validation_error', issues: result.error.issues });
    return;
  }
  const { primaryEmail, username, primaryPhone, password, name } = result.data;

  // Blind self-signup is disabled: every new account must carry a valid invite.
  const rawInvite = (req.body as { inviteToken?: unknown }).inviteToken;
  if (typeof rawInvite !== 'string' || !rawInvite.trim()) {
    res.status(403).json({ error: 'invite_required' });
    return;
  }
  const inviteErr = { error: 'invalid_or_expired_invite' };

  // Get password policy from sign-in experience
  const sie = await getSignInExperience();
  const policy = (sie?.password_policy as {
    minLength: number; minCharacterTypes: number;
    rejectUserInfo: boolean; rejectCommonPasswords: boolean;
  } | undefined) ?? { minLength: 8, minCharacterTypes: 2, rejectUserInfo: true, rejectCommonPasswords: true };

  const { valid, reason } = validatePassword(password, policy, { username, email: primaryEmail, name });
  if (!valid) {
    res.status(422).json({ error: 'password_policy_violation', reason });
    return;
  }

  const id = generateId();
  const passwordEncrypted = await hashPassword(password);

  let assignedRole = 'user';
  try {
    await withTransaction(async (client) => {
      // Consume the invite atomically with the account insert. The UPDATE
      // fails if the token is unknown, revoked, expired or already used up.
      const consumed = await client.query<{ id: string; role: string; email_hint: string | null }>(
        `UPDATE signup_invites
         SET uses = uses + 1
         WHERE token_hash = $1
           AND revoked_at IS NULL
           AND expires_at > NOW()
           AND uses < max_uses
         RETURNING id, role, email_hint`,
        [inviteDigest(rawInvite.trim())],
      );
      const inv = consumed.rows[0];
      if (!inv) throw new InviteConsumeError();
      assignedRole = inv.role;

      await client.query(
        `INSERT INTO users (id, username, primary_email, primary_phone, password_encrypted, name, role_names)
         VALUES ($1, $2, $3, $4, $5, $6, $7)`,
        [id, username ?? null, primaryEmail ?? null, primaryPhone ?? null,
         passwordEncrypted, name ?? null, [assignedRole]],
      );
      const roleRow = await client.query<{ id: string }>(
        `SELECT id FROM roles WHERE name = $1`, [assignedRole],
      );
      if (roleRow.rows[0]) {
        await client.query(
          `INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
          [id, roleRow.rows[0].id],
        );
      }
    });

    await writeLog({
      key: 'Interaction.Register.Submit',
      payload: { identifier: primaryEmail ?? username, role: assignedRole, viaInvite: true },
      userId: id,
      ip: clientIp(req),
      userAgent: req.headers['user-agent'],
      result: 'Success',
    });

    res.status(201).json({
      id,
      primaryEmail,
      username,
      name,
      role: assignedRole,
      message: 'Account created successfully',
    });
  } catch (err: unknown) {
    if (err instanceof InviteConsumeError) {
      res.status(403).json(inviteErr);
      return;
    }
    if ((err as { code?: string }).code === '23505') {
      res.status(409).json({ error: 'identifier_already_exists' });
    } else { throw err; }
  }
});

// ── Password Reset ────────────────────────────────────────────

router.post('/forgot-password', async (req: Request, res: Response) => {
  const { email } = req.body as { email?: string };
  if (!email) { res.status(400).json({ error: 'email is required' }); return; }

  // Always return success to prevent user enumeration
  const users = await query<{ id: string }>(
    `SELECT id FROM users WHERE primary_email = $1 AND status = 'active'`,
    [email],
  );

  if (users[0]) {
    const code = Math.floor(100000 + Math.random() * 900000).toString();
    const id = generateId();
    await query(
      `INSERT INTO verification_codes (id, user_id, identifier, type, code, expires_at)
       VALUES ($1, $2, $3, 'Email', $4, NOW() + INTERVAL '10 minutes')`,
      [id, users[0].id, email, code],
    );
    // In production: send email via nodemailer/SendGrid/SES
    console.log(`[DEV] Password reset code for ${email}: ${code}`);
  }

  res.json({ message: 'If that email exists, a reset code has been sent.' });
});

router.post('/reset-password', async (req: Request, res: Response) => {
  const { email, code, newPassword } = req.body as {
    email?: string; code?: string; newPassword?: string;
  };
  if (!email || !code || !newPassword) {
    res.status(400).json({ error: 'email, code, and newPassword are required' });
    return;
  }

  const rows = await query<{ id: string; user_id: string; attempts: number }>(
    `SELECT id, user_id, attempts FROM verification_codes
     WHERE identifier = $1 AND code = $2 AND type = 'Email'
       AND verified_at IS NULL AND expires_at > NOW()
     ORDER BY created_at DESC LIMIT 1`,
    [email, code],
  );

  const vc = rows[0];
  if (!vc) {
    res.status(422).json({ error: 'invalid_or_expired_code' });
    return;
  }
  if (vc.attempts >= 5) {
    res.status(429).json({ error: 'too_many_attempts' });
    return;
  }

  // Increment attempt count
  await query(`UPDATE verification_codes SET attempts = attempts + 1 WHERE id = $1`, [vc.id]);

  const sie = await getSignInExperience();
  const policy = (sie?.password_policy as {
    minLength: number; minCharacterTypes: number;
    rejectUserInfo: boolean; rejectCommonPasswords: boolean;
  } | undefined) ?? { minLength: 8, minCharacterTypes: 2, rejectUserInfo: true, rejectCommonPasswords: true };

  const { valid, reason } = validatePassword(newPassword, policy);
  if (!valid) { res.status(422).json({ error: 'password_policy_violation', reason }); return; }

  const hashed = await hashPassword(newPassword);

  await withTransaction(async (client) => {
    await client.query(
      `UPDATE users SET password_encrypted = $1, updated_at = NOW() WHERE id = $2`,
      [hashed, vc.user_id],
    );
    await client.query(
      `UPDATE verification_codes SET verified_at = NOW() WHERE id = $1`,
      [vc.id],
    );
  });

  res.json({ success: true, message: 'Password reset successfully' });
});

export const signInRouter = router;
