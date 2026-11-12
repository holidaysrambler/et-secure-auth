/**
 * SecureAuth — Organizations API (Multi-tenant)
 *
 * Mirrors Logto's organization model:
 *   - Organizations are tenants
 *   - Each org has its own roles, member list, and MFA policy
 *   - Organization roles are independent of global roles
 *
 * GET    /api/organizations                        — List orgs
 * POST   /api/organizations                        — Create org
 * GET    /api/organizations/:id                    — Get org
 * PATCH  /api/organizations/:id                    — Update org
 * DELETE /api/organizations/:id                    — Delete org
 * GET    /api/organizations/:id/members            — List members
 * POST   /api/organizations/:id/members            — Add member
 * DELETE /api/organizations/:id/members/:userId    — Remove member
 * GET    /api/organizations/:id/members/:userId/roles — Get member roles
 * POST   /api/organizations/:id/members/:userId/roles — Assign role
 * DELETE /api/organizations/:id/members/:userId/roles/:roleId — Remove role
 * PATCH  /api/organizations/:id/mfa               — Set MFA policy
 */
import { Router, type Request, type Response } from 'express';
import { query, withTransaction } from '../database/pool.js';
import { generateId } from '../utils/id.js';
import { requireAuth, type AuthenticatedRequest } from '../middleware/auth.js';

const router = Router();
const manageOrgs = requireAuth(['manage:organizations']);
const readUsers  = requireAuth(['read:users']);

// ── CRUD ──────────────────────────────────────────────────────

router.get('/', readUsers, async (_req: Request, res: Response) => {
  const rows = await query<{
    id: string; name: string; description: string | null;
    mfa_policy: string; require_mfa: boolean; created_at: Date;
    member_count: string;
  }>(
    `SELECT o.id, o.name, o.description, o.mfa_policy, o.require_mfa, o.created_at,
            COUNT(om.user_id) AS member_count
     FROM organizations o
     LEFT JOIN organization_members om ON om.organization_id = o.id
     GROUP BY o.id ORDER BY o.created_at DESC`,
  );
  res.json({ organizations: rows });
});

router.post('/', manageOrgs, async (req: Request, res: Response) => {
  const { name, description, mfaPolicy } = req.body as {
    name?: string; description?: string; mfaPolicy?: string;
  };
  if (!name) {
    res.status(400).json({ error: 'name is required' });
    return;
  }
  const id = generateId();
  await query(
    `INSERT INTO organizations (id, name, description, mfa_policy)
     VALUES ($1, $2, $3, $4)`,
    [id, name, description ?? null, mfaPolicy ?? 'optional'],
  );
  res.status(201).json({ id, name });
});

router.get('/:id', readUsers, async (req: Request, res: Response) => {
  const rows = await query<{
    id: string; name: string; description: string | null;
    mfa_policy: string; require_mfa: boolean; custom_data: object; created_at: Date;
  }>(
    `SELECT id, name, description, mfa_policy, require_mfa, custom_data, created_at
     FROM organizations WHERE id = $1`,
    [req.params['id']],
  );
  if (!rows[0]) {
    res.status(404).json({ error: 'organization_not_found' });
    return;
  }
  res.json(rows[0]);
});

router.patch('/:id', manageOrgs, async (req: Request, res: Response) => {
  const { name, description, customData } = req.body as {
    name?: string; description?: string; customData?: Record<string, unknown>;
  };
  const updates: string[] = [];
  const params: unknown[] = [];
  if (name)       { params.push(name);                   updates.push(`name = $${params.length}`); }
  if (description !== undefined) { params.push(description); updates.push(`description = $${params.length}`); }
  if (customData) { params.push(JSON.stringify(customData)); updates.push(`custom_data = $${params.length}`); }
  if (!updates.length) { res.status(400).json({ error: 'Nothing to update' }); return; }
  updates.push(`updated_at = NOW()`);
  params.push(req.params['id']);
  await query(`UPDATE organizations SET ${updates.join(', ')} WHERE id = $${params.length}`, params);
  res.json({ success: true });
});

router.delete('/:id', manageOrgs, async (req: Request, res: Response) => {
  await query(`DELETE FROM organizations WHERE id = $1`, [req.params['id']]);
  res.json({ success: true });
});

// ── MFA Policy ────────────────────────────────────────────────

router.patch('/:id/mfa', manageOrgs, async (req: Request, res: Response) => {
  const { mfaPolicy, requireMfa } = req.body as {
    mfaPolicy?: 'optional' | 'mandatory' | 'adaptive'; requireMfa?: boolean;
  };
  const updates: string[] = [];
  const params: unknown[] = [];
  if (mfaPolicy)              { params.push(mfaPolicy);  updates.push(`mfa_policy = $${params.length}`); }
  if (requireMfa !== undefined){ params.push(requireMfa); updates.push(`require_mfa = $${params.length}`); }
  if (!updates.length) { res.status(400).json({ error: 'Nothing to update' }); return; }
  params.push(req.params['id']);
  await query(
    `UPDATE organizations SET ${updates.join(', ')}, updated_at = NOW() WHERE id = $${params.length}`,
    params,
  );
  res.json({ success: true });
});

// ── Members ───────────────────────────────────────────────────

router.get('/:id/members', readUsers, async (req: Request, res: Response) => {
  const rows = await query<{
    user_id: string; username: string | null; primary_email: string | null;
    name: string | null; avatar: string | null; joined_at: Date;
  }>(
    `SELECT u.id AS user_id, u.username, u.primary_email, u.name, u.avatar,
            om.created_at AS joined_at
     FROM organization_members om
     INNER JOIN users u ON u.id = om.user_id
     WHERE om.organization_id = $1
     ORDER BY om.created_at`,
    [req.params['id']],
  );
  res.json({ members: rows });
});

router.post('/:id/members', manageOrgs, async (req: Request, res: Response) => {
  const orgId = req.params['id']!;
  const { userId, roleIds } = req.body as { userId?: string; roleIds?: string[] };
  if (!userId) {
    res.status(400).json({ error: 'userId is required' });
    return;
  }
  await withTransaction(async (client) => {
    await client.query(
      `INSERT INTO organization_members (organization_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
      [orgId, userId],
    );
    for (const roleId of roleIds ?? []) {
      await client.query(
        `INSERT INTO organization_member_roles (organization_id, user_id, role_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
        [orgId, userId, roleId],
      );
    }
  });
  res.status(201).json({ success: true });
});

router.delete('/:id/members/:userId', manageOrgs, async (req: Request, res: Response) => {
  const { id: orgId, userId } = req.params;
  await query(
    `DELETE FROM organization_members WHERE organization_id = $1 AND user_id = $2`,
    [orgId, userId],
  );
  res.json({ success: true });
});

// ── Member Roles ──────────────────────────────────────────────

router.get('/:id/members/:userId/roles', readUsers, async (req: Request, res: Response) => {
  const { id: orgId, userId } = req.params;
  const rows = await query<{ id: string; name: string }>(
    `SELECT r.id, r.name FROM organization_roles r
     INNER JOIN organization_member_roles mr ON mr.role_id = r.id
     WHERE mr.organization_id = $1 AND mr.user_id = $2`,
    [orgId, userId],
  );
  res.json({ roles: rows });
});

router.post('/:id/members/:userId/roles', manageOrgs, async (req: Request, res: Response) => {
  const { id: orgId, userId } = req.params;
  const { roleIds } = req.body as { roleIds: string[] };
  for (const roleId of roleIds ?? []) {
    await query(
      `INSERT INTO organization_member_roles (organization_id, user_id, role_id)
       VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
      [orgId, userId, roleId],
    );
  }
  res.json({ success: true });
});

router.delete('/:id/members/:userId/roles/:roleId', manageOrgs, async (req: Request, res: Response) => {
  const { id: orgId, userId, roleId } = req.params;
  await query(
    `DELETE FROM organization_member_roles
     WHERE organization_id = $1 AND user_id = $2 AND role_id = $3`,
    [orgId, userId, roleId],
  );
  res.json({ success: true });
});

// ── Org Roles ─────────────────────────────────────────────────

router.get('/:id/roles', readUsers, async (req: Request, res: Response) => {
  const rows = await query<{ id: string; name: string; description: string | null }>(
    `SELECT id, name, description FROM organization_roles WHERE organization_id = $1`,
    [req.params['id']],
  );
  res.json({ roles: rows });
});

router.post('/:id/roles', manageOrgs, async (req: Request, res: Response) => {
  const orgId = req.params['id']!;
  const { name, description } = req.body as { name?: string; description?: string };
  if (!name) { res.status(400).json({ error: 'name is required' }); return; }
  const id = generateId();
  await query(
    `INSERT INTO organization_roles (id, organization_id, name, description) VALUES ($1, $2, $3, $4)`,
    [id, orgId, name, description ?? null],
  );
  res.status(201).json({ id, name });
});

export const organizationsRouter = router;
