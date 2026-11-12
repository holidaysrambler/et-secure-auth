/**
 * SecureAuth — Applications API (OAuth 2.1 clients)
 *
 * GET    /api/applications           — List applications
 * POST   /api/applications           — Create application
 * GET    /api/applications/:id       — Get application
 * PATCH  /api/applications/:id       — Update application
 * DELETE /api/applications/:id       — Delete application
 * POST   /api/applications/:id/secret — Rotate client secret
 */
import { Router, type Request, type Response } from 'express';
import { z } from 'zod';
import * as crypto from 'crypto';
import { query } from '../database/pool.js';
import { generateId } from '../utils/id.js';
import { requireAuth } from '../middleware/auth.js';

const router = Router();
const manageApps = requireAuth(['manage:users']); // reuse admin scope
const readApps   = requireAuth(['read:users']);

const AppTypeEnum = z.enum(['SPA', 'Traditional', 'Native', 'MachineToMachine']);

const CreateAppSchema = z.object({
  name:        z.string().min(1).max(256),
  description: z.string().max(1024).optional(),
  type:        AppTypeEnum,
  redirectUris:              z.array(z.string().url()).default([]),
  postLogoutRedirectUris:    z.array(z.string().url()).default([]),
  corsAllowedOrigins:        z.array(z.string()).default([]),
  idTokenTtl:                z.number().int().min(300).max(86400).default(3600),
  refreshTokenTtlInDays:     z.number().int().min(1).max(90).default(30),
  rotateRefreshToken:        z.boolean().default(true),
  alwaysIssueRefreshToken:   z.boolean().default(false),
  backchannelLogoutUri:      z.string().url().optional(),
});

/** Generate a cryptographically secure client secret */
function generateClientSecret(): string {
  return crypto.randomBytes(32).toString('base64url');
}

/** Hash a client secret before storing */
function hashClientSecret(secret: string): string {
  return crypto.createHash('sha256').update(secret).digest('hex');
}

// ── List ──────────────────────────────────────────────────────
router.get('/', readApps, async (_req: Request, res: Response) => {
  const rows = await query<{
    id: string; name: string; description: string | null;
    type: string; created_at: Date;
    oidc_client_metadata: object; custom_client_metadata: object;
  }>(
    `SELECT id, name, description, type, created_at,
            oidc_client_metadata, custom_client_metadata
     FROM applications ORDER BY created_at DESC`,
  );
  res.json({ applications: rows });
});

// ── Create ────────────────────────────────────────────────────
router.post('/', manageApps, async (req: Request, res: Response) => {
  const result = CreateAppSchema.safeParse(req.body);
  if (!result.success) {
    res.status(400).json({ error: 'validation_error', issues: result.error.issues });
    return;
  }
  const d = result.data;
  const id     = generateId();
  const secret = generateClientSecret();      // show ONCE to the user
  const secretHash = hashClientSecret(secret);

  const oidcMeta = {
    redirectUris:            d.redirectUris,
    postLogoutRedirectUris:  d.postLogoutRedirectUris,
    applicationType:         d.type === 'Native' ? 'native' : 'web',
    tokenEndpointAuthMethod: d.type === 'SPA' || d.type === 'Native'
      ? 'none'
      : 'client_secret_basic',
  };

  const customMeta = {
    corsAllowedOrigins:       d.corsAllowedOrigins,
    idTokenTtl:               d.idTokenTtl,
    refreshTokenTtlInDays:    d.refreshTokenTtlInDays,
    rotateRefreshToken:       d.rotateRefreshToken,
    alwaysIssueRefreshToken:  d.alwaysIssueRefreshToken,
    ...(d.backchannelLogoutUri && { backchannelLogoutUri: d.backchannelLogoutUri }),
  };

  await query(
    `INSERT INTO applications
     (id, secret, name, description, type, oidc_client_metadata, custom_client_metadata)
     VALUES ($1, $2, $3, $4, $5, $6, $7)`,
    [id, secretHash, d.name, d.description ?? null, d.type,
     JSON.stringify(oidcMeta), JSON.stringify(customMeta)],
  );

  res.status(201).json({
    id,
    name: d.name,
    type: d.type,
    // Show plain secret ONCE — not stored, cannot be retrieved again
    secret,
    warning: 'Store this client secret securely — it will not be shown again.',
    oidcClientMetadata: oidcMeta,
  });
});

// ── Get ───────────────────────────────────────────────────────
router.get('/:id', readApps, async (req: Request, res: Response) => {
  const rows = await query<{
    id: string; name: string; description: string | null; type: string;
    created_at: Date; oidc_client_metadata: object; custom_client_metadata: object;
  }>(
    `SELECT id, name, description, type, created_at,
            oidc_client_metadata, custom_client_metadata
     FROM applications WHERE id = $1`,
    [req.params['id']],
  );
  if (!rows[0]) { res.status(404).json({ error: 'application_not_found' }); return; }
  // Never return the secret hash
  res.json(rows[0]);
});

// ── Update ────────────────────────────────────────────────────
router.patch('/:id', manageApps, async (req: Request, res: Response) => {
  const { name, description, redirectUris, postLogoutRedirectUris,
          corsAllowedOrigins, backchannelLogoutUri } = req.body as {
    name?: string; description?: string; redirectUris?: string[];
    postLogoutRedirectUris?: string[]; corsAllowedOrigins?: string[];
    backchannelLogoutUri?: string;
  };

  // Merge into existing metadata rather than replacing
  const existing = await query<{ oidc_client_metadata: object; custom_client_metadata: object }>(
    `SELECT oidc_client_metadata, custom_client_metadata FROM applications WHERE id = $1`,
    [req.params['id']],
  );
  if (!existing[0]) { res.status(404).json({ error: 'application_not_found' }); return; }

  const oidcMeta = {
    ...(existing[0].oidc_client_metadata as object),
    ...(redirectUris            && { redirectUris }),
    ...(postLogoutRedirectUris  && { postLogoutRedirectUris }),
  };
  const customMeta = {
    ...(existing[0].custom_client_metadata as object),
    ...(corsAllowedOrigins  && { corsAllowedOrigins }),
    ...(backchannelLogoutUri && { backchannelLogoutUri }),
  };

  const updates: string[] = ['oidc_client_metadata = $1', 'custom_client_metadata = $2'];
  const params: unknown[] = [JSON.stringify(oidcMeta), JSON.stringify(customMeta)];
  if (name !== undefined)        { params.push(name);        updates.push(`name = $${params.length}`); }
  if (description !== undefined) { params.push(description); updates.push(`description = $${params.length}`); }
  params.push(req.params['id']);

  await query(`UPDATE applications SET ${updates.join(', ')} WHERE id = $${params.length}`, params);
  res.json({ success: true });
});

// ── Delete ────────────────────────────────────────────────────
router.delete('/:id', manageApps, async (req: Request, res: Response) => {
  await query(`DELETE FROM applications WHERE id = $1`, [req.params['id']]);
  res.json({ success: true });
});

// ── Rotate Secret ─────────────────────────────────────────────
router.post('/:id/secret', manageApps, async (req: Request, res: Response) => {
  const newSecret = generateClientSecret();
  const newHash   = hashClientSecret(newSecret);
  await query(`UPDATE applications SET secret = $1 WHERE id = $2`, [newHash, req.params['id']]);
  res.json({
    secret: newSecret,
    warning: 'Store this new client secret securely — it will not be shown again.',
  });
});

export const applicationsRouter = router;
