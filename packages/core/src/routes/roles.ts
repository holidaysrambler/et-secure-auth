/**
 * SecureAuth — Roles & Permissions API (Management API)
 *
 * GET    /api/roles                     — List roles
 * POST   /api/roles                     — Create role
 * GET    /api/roles/:id                 — Get role
 * PATCH  /api/roles/:id                 — Update role
 * DELETE /api/roles/:id                 — Delete role
 * GET    /api/roles/:id/scopes          — List role permissions
 * POST   /api/roles/:id/scopes          — Assign permissions to role
 * DELETE /api/roles/:id/scopes/:scopeId — Remove permission from role
 * GET    /api/roles/:id/users           — List users in role
 *
 * GET    /api/resources                 — List API resources
 * POST   /api/resources                 — Create API resource
 * GET    /api/resources/:id/scopes      — List scopes for resource
 * POST   /api/resources/:id/scopes      — Create scope
 * DELETE /api/resources/:id/scopes/:sid — Delete scope
 */
import { Router, type Request, type Response } from 'express';
import { z } from 'zod';
import { query, withTransaction } from '../database/pool.js';
import { generateId } from '../utils/id.js';
import { requireAuth } from '../middleware/auth.js';

const router = Router();
const manageRoles = requireAuth(['manage:roles']);
const readRoles   = requireAuth(['read:roles']);

// ── Validation schemas ────────────────────────────────────────
const CreateRoleSchema = z.object({
  name:        z.string().min(1).max(256).regex(/^[\w-]+$/, 'Only letters, numbers, hyphens, underscores'),
  description: z.string().max(1024).optional(),
  type:        z.enum(['User', 'MachineToMachine']).default('User'),
  isDefault:   z.boolean().default(false),
});

const CreateResourceSchema = z.object({
  name:           z.string().min(1).max(256),
  indicator:      z.string().url('indicator must be a valid URI'),
  accessTokenTtl: z.number().int().min(60).max(86400).default(3600),
  isDefault:      z.boolean().default(false),
});

const CreateScopeSchema = z.object({
  name:        z.string().min(1).max(256).regex(/^[\w:-]+$/, 'Only letters, numbers, colons, hyphens, underscores'),
  description: z.string().max(1024).optional(),
});

// ── Roles CRUD ────────────────────────────────────────────────

router.get('/', readRoles, async (_req: Request, res: Response) => {
  const rows = await query<{
    id: string; name: string; description: string | null;
    type: string; is_default: boolean; created_at: Date; user_count: string;
  }>(
    `SELECT r.id, r.name, r.description, r.type, r.is_default, r.created_at,
            COUNT(ur.user_id) AS user_count
     FROM roles r
     LEFT JOIN user_roles ur ON ur.role_id = r.id
     GROUP BY r.id ORDER BY r.created_at`,
  );
  res.json({ roles: rows });
});

router.post('/', manageRoles, async (req: Request, res: Response) => {
  const result = CreateRoleSchema.safeParse(req.body);
  if (!result.success) {
    res.status(400).json({ error: 'validation_error', issues: result.error.issues });
    return;
  }
  const { name, description, type, isDefault } = result.data;

  // If making default, clear existing default first
  if (isDefault) {
    await query(`UPDATE roles SET is_default = FALSE WHERE is_default = TRUE`);
  }

  const id = generateId();
  try {
    await query(
      `INSERT INTO roles (id, name, description, type, is_default) VALUES ($1, $2, $3, $4, $5)`,
      [id, name, description ?? null, type, isDefault],
    );
    res.status(201).json({ id, name, description, type, isDefault });
  } catch (err: unknown) {
    if ((err as { code?: string }).code === '23505') {
      res.status(409).json({ error: 'role_name_taken' });
    } else { throw err; }
  }
});

router.get('/:id', readRoles, async (req: Request, res: Response) => {
  const rows = await query<{
    id: string; name: string; description: string | null;
    type: string; is_default: boolean; created_at: Date;
  }>(
    `SELECT id, name, description, type, is_default, created_at FROM roles WHERE id = $1`,
    [req.params['id']],
  );
  if (!rows[0]) { res.status(404).json({ error: 'role_not_found' }); return; }
  res.json(rows[0]);
});

router.patch('/:id', manageRoles, async (req: Request, res: Response) => {
  const { name, description, isDefault } = req.body as {
    name?: string; description?: string; isDefault?: boolean;
  };
  const updates: string[] = [];
  const params: unknown[] = [];
  if (name !== undefined)        { params.push(name);        updates.push(`name = $${params.length}`); }
  if (description !== undefined) { params.push(description); updates.push(`description = $${params.length}`); }
  if (isDefault !== undefined)   { params.push(isDefault);   updates.push(`is_default = $${params.length}`); }
  if (!updates.length) { res.status(400).json({ error: 'Nothing to update' }); return; }
  params.push(req.params['id']);
  await query(`UPDATE roles SET ${updates.join(', ')} WHERE id = $${params.length}`, params);
  res.json({ success: true });
});

router.delete('/:id', manageRoles, async (req: Request, res: Response) => {
  const { id } = req.params;
  // Prevent deleting system roles
  const systemRoles = ['role-admin', 'role-developer', 'role-viewer'];
  if (systemRoles.includes(id!)) {
    res.status(403).json({ error: 'cannot_delete_system_role' });
    return;
  }
  await withTransaction(async (client) => {
    await client.query(`DELETE FROM role_scopes WHERE role_id = $1`, [id]);
    await client.query(`DELETE FROM user_roles WHERE role_id = $1`, [id]);
    await client.query(`DELETE FROM roles WHERE id = $1`, [id]);
  });
  res.json({ success: true });
});

// ── Role Scopes (permissions) ─────────────────────────────────

router.get('/:id/scopes', readRoles, async (req: Request, res: Response) => {
  const rows = await query<{
    id: string; name: string; description: string | null;
    resource_id: string; resource_name: string; resource_indicator: string;
  }>(
    `SELECT s.id, s.name, s.description, s.resource_id,
            r.name AS resource_name, r.indicator AS resource_indicator
     FROM scopes s
     INNER JOIN role_scopes rs ON rs.scope_id = s.id
     INNER JOIN api_resources r ON r.id = s.resource_id
     WHERE rs.role_id = $1
     ORDER BY r.name, s.name`,
    [req.params['id']],
  );
  res.json({ scopes: rows });
});

router.post('/:id/scopes', manageRoles, async (req: Request, res: Response) => {
  const { scopeIds } = req.body as { scopeIds: string[] };
  if (!Array.isArray(scopeIds) || !scopeIds.length) {
    res.status(400).json({ error: 'scopeIds must be a non-empty array' });
    return;
  }
  for (const scopeId of scopeIds) {
    await query(
      `INSERT INTO role_scopes (role_id, scope_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
      [req.params['id'], scopeId],
    );
  }
  res.json({ success: true });
});

router.delete('/:id/scopes/:scopeId', manageRoles, async (req: Request, res: Response) => {
  await query(
    `DELETE FROM role_scopes WHERE role_id = $1 AND scope_id = $2`,
    [req.params['id'], req.params['scopeId']],
  );
  res.json({ success: true });
});

// ── Role Users ────────────────────────────────────────────────

router.get('/:id/users', readRoles, async (req: Request, res: Response) => {
  const rows = await query<{
    id: string; username: string | null; primary_email: string | null; name: string | null;
  }>(
    `SELECT u.id, u.username, u.primary_email, u.name
     FROM users u
     INNER JOIN user_roles ur ON ur.user_id = u.id
     WHERE ur.role_id = $1
     ORDER BY u.created_at DESC`,
    [req.params['id']],
  );
  res.json({ users: rows });
});

export const rolesRouter = router;

// ══════════════════════════════════════════════════════════════
// API Resources sub-router (mounted at /api/resources)
// ══════════════════════════════════════════════════════════════

const resourcesRouter = Router();

resourcesRouter.get('/', readRoles, async (_req: Request, res: Response) => {
  const rows = await query<{
    id: string; name: string; indicator: string;
    access_token_ttl: number; is_default: boolean; created_at: Date; scope_count: string;
  }>(
    `SELECT r.id, r.name, r.indicator, r.access_token_ttl, r.is_default, r.created_at,
            COUNT(s.id) AS scope_count
     FROM api_resources r
     LEFT JOIN scopes s ON s.resource_id = r.id
     GROUP BY r.id ORDER BY r.created_at`,
  );
  res.json({ resources: rows });
});

resourcesRouter.post('/', manageRoles, async (req: Request, res: Response) => {
  const result = CreateResourceSchema.safeParse(req.body);
  if (!result.success) {
    res.status(400).json({ error: 'validation_error', issues: result.error.issues });
    return;
  }
  const { name, indicator, accessTokenTtl, isDefault } = result.data;
  if (isDefault) {
    await query(`UPDATE api_resources SET is_default = FALSE WHERE is_default = TRUE`);
  }
  const id = generateId();
  try {
    await query(
      `INSERT INTO api_resources (id, name, indicator, access_token_ttl, is_default)
       VALUES ($1, $2, $3, $4, $5)`,
      [id, name, indicator, accessTokenTtl, isDefault],
    );
    res.status(201).json({ id, name, indicator });
  } catch (err: unknown) {
    if ((err as { code?: string }).code === '23505') {
      res.status(409).json({ error: 'indicator_already_exists' });
    } else { throw err; }
  }
});

resourcesRouter.get('/:id/scopes', readRoles, async (req: Request, res: Response) => {
  const rows = await query<{ id: string; name: string; description: string | null; created_at: Date }>(
    `SELECT id, name, description, created_at FROM scopes WHERE resource_id = $1 ORDER BY name`,
    [req.params['id']],
  );
  res.json({ scopes: rows });
});

resourcesRouter.post('/:id/scopes', manageRoles, async (req: Request, res: Response) => {
  const result = CreateScopeSchema.safeParse(req.body);
  if (!result.success) {
    res.status(400).json({ error: 'validation_error', issues: result.error.issues });
    return;
  }
  const { name, description } = result.data;
  const id = generateId();
  try {
    await query(
      `INSERT INTO scopes (id, resource_id, name, description) VALUES ($1, $2, $3, $4)`,
      [id, req.params['id'], name, description ?? null],
    );
    res.status(201).json({ id, name });
  } catch (err: unknown) {
    if ((err as { code?: string }).code === '23505') {
      res.status(409).json({ error: 'scope_name_taken' });
    } else { throw err; }
  }
});

resourcesRouter.delete('/:id/scopes/:sid', manageRoles, async (req: Request, res: Response) => {
  await query(`DELETE FROM scopes WHERE id = $1 AND resource_id = $2`, [req.params['sid'], req.params['id']]);
  res.json({ success: true });
});

export { resourcesRouter };
