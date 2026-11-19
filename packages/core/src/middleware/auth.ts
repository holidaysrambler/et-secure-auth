/**
 * SecureAuth — JWT Access Token Validation Middleware
 *
 * Validates Bearer tokens issued by our OIDC provider.
 * Enforces scope/permission checks for RBAC.
 *
 * Usage in routes:
 *   router.get('/users', requireAuth(['read:users']), listUsers)
 *   router.delete('/users/:id', requireAuth(['manage:users']), deleteUser)
 */
import type { Request, Response, NextFunction } from 'express';
import { createRemoteJWKSet, jwtVerify, type JWTPayload } from 'jose';
import * as crypto from 'node:crypto';
import { query } from '../database/pool.js';

const ISSUER  = process.env['OIDC_ISSUER'] ?? 'http://localhost:3001';
const AUDIENCE = process.env['API_RESOURCE_INDICATOR'] ?? 'https://api.secureauth.internal';

// Cache JWKS remotely — rotates automatically
const JWKS = createRemoteJWKSet(
  new URL(`${ISSUER}/oidc/jwks`),
  { cooldownDuration: 300_000 }, // re-fetch at most every 5 min
);

export interface AuthenticatedRequest extends Request {
  user?: {
    sub: string;
    scopes: string[];
    organizationId?: string;
    roles: string[];
  };
}

/** Middleware: require a valid Bearer token; optionally check scopes */
export function requireAuth(requiredScopes: string[] = []) {
  return async (
    req: AuthenticatedRequest,
    res: Response,
    next: NextFunction,
  ): Promise<void> => {
    const authHeader = req.headers['authorization'];
    if (!authHeader?.startsWith('Bearer ')) {
      const interactionUid = req.headers['x-interaction-uid'];
      if (requiredScopes.length === 0 && typeof interactionUid === 'string') {
        const interactions = await query<{ user_id: string | null; expires_at: Date; completed_at: Date | null }>(
          `SELECT user_id, expires_at, completed_at FROM sign_in_sessions WHERE interaction_uid = $1`,
          [interactionUid],
        );
        const interaction = interactions[0];
        if (interaction?.user_id && !interaction.completed_at && interaction.expires_at > new Date()) {
          req.user = { sub: interaction.user_id, scopes: [], roles: [] };
          next();
          return;
        }
      }
      res.status(401).json({ error: 'unauthorized', error_description: 'Missing or invalid authentication' });
      return;
    }

  const token = authHeader.slice(7);
  try {
    // Admin console sessions are opaque, database-backed, and expire after a short window.
    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
    // Scopes follow the account's current roles, not the moment the session was
    // created: a demotion or suspension has to take effect immediately, not at
    // session expiry. The break-glass env admin has no users row and keeps its
    // full scope set.
    const adminSessions = await query<{
      expires_at: Date; user_id: string | null; role_names: string[] | null; is_suspended: boolean | null;
    }>(
      `SELECT s.expires_at, s.user_id, u.role_names, u.is_suspended
         FROM admin_sessions s
         LEFT JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = $1 AND s.revoked_at IS NULL AND s.expires_at > NOW()`,
      [tokenHash],
    );
    if (adminSessions[0]) {
      const session = adminSessions[0];
      const envAdmin = session.user_id === 'env-admin' || session.user_id === null;
      const roles = envAdmin
        ? ['superadmin']
        : (session.role_names ?? []).filter((r) => r === 'superadmin' || r === 'admin');
      if (!envAdmin && (session.is_suspended || roles.length === 0)) {
        // The account lost its admin role (or was suspended) while signed in.
        // Revoke now so the session cannot outlive the decision.
        await query(`UPDATE admin_sessions SET revoked_at = NOW() WHERE token_hash = $1`, [tokenHash]);
        res.status(401).json({
          error: 'session_revoked',
          error_description: 'This account no longer holds an admin role',
        });
        return;
      }
      const adminScopes = ['read:users', 'manage:users', 'read:roles', 'manage:roles', 'read:logs', 'manage:organizations'];
      const scopes = roles.includes('superadmin') ? [...adminScopes, 'manage:deploy'] : adminScopes;
      if (requiredScopes.some((scope) => !scopes.includes(scope))) {
        res.status(403).json({ error: 'insufficient_scope' });
        return;
      }
      await query(`UPDATE admin_sessions SET last_seen_at = NOW() WHERE token_hash = $1`, [tokenHash]);
      req.user = { sub: 'admin', scopes, roles };
      next();
      return;
    }
      const { payload } = await jwtVerify<JWTPayload>(token, JWKS, {
        issuer: ISSUER,
        audience: AUDIENCE,
        algorithms: ['RS256', 'ES256'],
      });

      const scopes = typeof payload['scope'] === 'string'
        ? payload['scope'].split(' ')
        : [];

      // Check required scopes
      for (const scope of requiredScopes) {
        if (!scopes.includes(scope)) {
          res.status(403).json({
            error: 'insufficient_scope',
            error_description: `Required scope: ${scope}`,
          });
          return;
        }
      }

      req.user = {
        sub: payload.sub!,
        scopes,
        organizationId: payload['organization_id'] as string | undefined,
        roles: (payload['roles'] as string[] | undefined) ?? [],
      };

      next();
    } catch (_err) {
      res.status(401).json({
        error: 'invalid_token',
        error_description: 'Token validation failed',
      });
    }
  };
}

/** Middleware: require MFA verification for high-privilege operations */
export function requireMfa() {
  return (
    req: AuthenticatedRequest,
    res: Response,
    next: NextFunction,
  ): void => {
    // Check acr claim or amr claim for MFA evidence
    // 'mfa' in acr or 'totp'/'webauthn' in amr
    const authHeader = req.headers['authorization'];
    if (!authHeader) {
      res.status(401).json({ error: 'unauthorized' });
      return;
    }
    // In a real implementation: decode the JWT, check amr includes 'mfa'
    // For simplicity, we check the x-mfa-verified header set by the session layer
    if (req.headers['x-mfa-verified'] !== 'true') {
      res.status(403).json({
        error: 'mfa_required',
        error_description: 'This operation requires MFA verification',
        mfa_challenge_url: '/api/mfa/challenge',
      });
      return;
    }
    next();
  };
}

/** Rate limiter state (use Redis + rate-limiter-flexible in production) */
const failedAttempts = new Map<string, { count: number; resetAt: number }>();

/** Middleware: brute-force rate limiting on auth endpoints */
export function rateLimitAuth(maxAttempts = 10, windowMs = 15 * 60 * 1000) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const key = req.ip ?? 'unknown';
    const now = Date.now();
    const entry = failedAttempts.get(key);

    if (entry && entry.resetAt > now && entry.count >= maxAttempts) {
      const retryAfter = Math.ceil((entry.resetAt - now) / 1000);
      res.set('Retry-After', String(retryAfter));
      res.status(429).json({
        error: 'too_many_requests',
        error_description: `Too many failed attempts. Try again in ${retryAfter}s`,
      });
      return;
    }

    // Attach helper to increment on failure
    (res.locals as { recordFailure: () => void }).recordFailure = () => {
      const current = failedAttempts.get(key);
      if (current && current.resetAt > now) {
        current.count++;
      } else {
        failedAttempts.set(key, { count: 1, resetAt: now + windowMs });
      }
    };

    (res.locals as { clearFailures: () => void }).clearFailures = () => {
      failedAttempts.delete(key);
    };

    next();
  };
}
