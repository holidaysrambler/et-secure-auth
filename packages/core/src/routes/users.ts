/**
 * SecureAuth — User Management API (Management API)
 *
 * GET    /api/users              — List users (paginated)
 * GET    /api/users/:id          — Get user
 * POST   /api/users              — Create user
 * PATCH  /api/users/:id          — Update user
 * DELETE /api/users/:id          — Delete user
 * GET    /api/users/:id/roles    — List user roles
 * POST   /api/users/:id/roles    — Assign roles
 * DELETE /api/users/:id/roles/:roleId — Remove role
 * PATCH  /api/users/:id/suspend  — Suspend/unsuspend user
 */
import { Router, type Request, type Response } from 'express';
import { query, withTransaction } from '../database/pool.js';
import { generateId } from '../utils/id.js';
import { hashPassword, validatePassword } from '../utils/password.js';
import { requireAuth, type AuthenticatedRequest } from '../middleware/auth.js';

const router = Router();

// All management API routes require admin-level scopes
const requireManage = requireAuth(['manage:users']);
const requireRead   = requireAuth(['read:users']);

// ── List Users ────────────────────────────────────────────────
router.get('/', requireRead, async (req: Request, res: Response) => {
  const page = Math.max(1, parseInt(String(req.query['page'] ?? '1'), 10));
  const pageSize = Math.min(100, Math.max(1, parseInt(String(req.query['pageSize'] ?? '20'), 10)));
  const search = req.query['search'] as string | undefined;
  const offset = (page - 1) * pageSize;

  let whereClause = '';
  const params: unknown[] = [pageSize, offset];

  if (search) {
    params.push(`%${search}%`);
    whereClause = `WHERE u.username ILIKE $${params.length}
                      OR u.primary_email ILIKE $${params.length}
                      OR u.name ILIKE $${params.length}`;
  }

  const users = await query<{
    id: string; username: string | null; primary_email: string | null;
    name: string | null; avatar: string | null; status: string;
    is_suspended: boolean; created_at: Date; last_sign_in_at: Date | null;
  }>(
    `SELECT id, username, primary_email, name, avatar, status,
            is_suspended, created_at, last_sign_in_at
     FROM users u
     ${whereClause}
     ORDER BY created_at DESC
     LIMIT $1 OFFSET $2`,
    params,
  );

  const countResult = await query<{ count: string }>(
    `SELECT COUNT(*) AS count FROM users u ${whereClause}`,
    search ? [`%${search}%`] : [],
  );
  const total = parseInt(countResult[0]?.count ?? '0', 10);

  res.json({ users, total, page, pageSize });
});

// ── Get User ──────────────────────────────────────────────────
router.get('/:id', requireRead, async (req: Request, res: Response) => {
  const { id } = req.params;
  const rows = await query<{
    id: string; username: string | null; primary_email: string | null;
    primary_phone: string | null; name: string | null; avatar: string | null;
    role_names: string[]; custom_data: object; identities: object;
    last_sign_in_at: Date | null; created_at: Date; status: string;
    is_suspended: boolean; mfa_verified_at: Date | null;
  }>(
    `SELECT id, username, primary_email, primary_phone, name, avatar,
            role_names, custom_data, identities, last_sign_in_at,
            created_at, status, is_suspended, mfa_verified_at
     FROM users WHERE id = $1`,
    [id],
  );
  const user = rows[0];
  if (!user) {
    res.status(404).json({ error: 'user_not_found' });
    return;
  }

  // Load assigned roles
  const roleRows = await query<{ id: string; name: string }>(
    `SELECT r.id, r.name FROM roles r
     INNER JOIN user_roles ur ON ur.role_id = r.id
     WHERE ur.user_id = $1`,
    [id],
  );

  // Load MFA factors (without secrets)
  const mfaRows = await query<{ type: string; created_at: Date }>(
    `SELECT type, created_at FROM mfa_factors WHERE user_id = $1`,
    [id],
  );

  res.json({
    ...user,
    roles: roleRows,
    mfaFactors: mfaRows,
  });
});

// ── Create User ───────────────────────────────────────────────
router.post('/', requireManage, async (req: Request, res: Response) => {
  const {
    username, primaryEmail, primaryPhone, password, name,
  } = req.body as {
    username?: string; primaryEmail?: string; primaryPhone?: string;
    password?: string; name?: string;
  };

  if (!primaryEmail && !username && !primaryPhone) {
    res.status(400).json({ error: 'At least one of primaryEmail, username, or primaryPhone is required' });
    return;
  }

  if (password) {
    const { valid, reason } = validatePassword(password, {
      minLength: 8, minCharacterTypes: 2,
      rejectUserInfo: true, rejectCommonPasswords: true,
    }, { username, email: primaryEmail, name });
    if (!valid) {
      res.status(422).json({ error: 'invalid_password', reason });
      return;
    }
  }

  const id = generateId();
  const passwordEncrypted = password ? await hashPassword(password) : null;

  try {
    await query(
      `INSERT INTO users
       (id, username, primary_email, primary_phone, password_encrypted, name)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [id, username ?? null, primaryEmail ?? null, primaryPhone ?? null,
       passwordEncrypted, name ?? null],
    );
    res.status(201).json({ id, username, primaryEmail, primaryPhone, name });
  } catch (err: unknown) {
    const pgErr = err as { code?: string; constraint?: string };
    if (pgErr.code === '23505') {
      res.status(409).json({ error: 'user_already_exists', constraint: pgErr.constraint });
    } else {
      throw err;
    }
  }
});

// ── Update User ───────────────────────────────────────────────
router.patch('/:id', requireManage, async (req: Request, res: Response) => {
  const { id } = req.params;
  const { name, avatar, customData } = req.body as {
    name?: string; avatar?: string; customData?: Record<string, unknown>;
  };

  const updates: string[] = [];
  const params: unknown[] = [];

  if (name !== undefined)       { params.push(name);            updates.push(`name = $${params.length}`); }
  if (avatar !== undefined)     { params.push(avatar);          updates.push(`avatar = $${params.length}`); }
  if (customData !== undefined) { params.push(JSON.stringify(customData)); updates.push(`custom_data = $${params.length}`); }

  if (updates.length === 0) {
    res.status(400).json({ error: 'No fields to update' });
    return;
  }

  updates.push(`updated_at = NOW()`);
  params.push(id);

  await query(
    `UPDATE users SET ${updates.join(', ')} WHERE id = $${params.length}`,
    params,
  );
  res.json({ success: true });
});

// ── Delete User ───────────────────────────────────────────────
router.delete('/:id', requireManage, async (req: Request, res: Response) => {
  const { id } = req.params;
  await withTransaction(async (client) => {
    await client.query(`DELETE FROM mfa_factors WHERE user_id = $1`, [id]);
    await client.query(`DELETE FROM user_roles WHERE user_id = $1`, [id]);
    await client.query(`DELETE FROM organization_members WHERE user_id = $1`, [id]);
    await client.query(`DELETE FROM users WHERE id = $1`, [id]);
  });
  res.json({ success: true });
});

// ── Suspend/Unsuspend ─────────────────────────────────────────
router.patch('/:id/suspend', requireManage, async (req: Request, res: Response) => {
  const { id } = req.params;
  const { isSuspended } = req.body as { isSuspended: boolean };
  await query(
    `UPDATE users SET is_suspended = $1, status = $2, updated_at = NOW() WHERE id = $3`,
    [isSuspended, isSuspended ? 'suspended' : 'active', id],
  );
  res.json({ success: true, isSuspended });
});

// ── Role Assignment ───────────────────────────────────────────
router.get('/:id/roles', requireRead, async (req: Request, res: Response) => {
  const rows = await query<{ id: string; name: string; description: string | null }>(
    `SELECT r.id, r.name, r.description
     FROM roles r INNER JOIN user_roles ur ON ur.role_id = r.id
     WHERE ur.user_id = $1`,
    [req.params['id']],
  );
  res.json({ roles: rows });
});

router.post('/:id/roles', requireManage, async (req: Request, res: Response) => {
  const userId = req.params['id']!;
  const { roleIds } = req.body as { roleIds: string[] };
  if (!Array.isArray(roleIds) || roleIds.length === 0) {
    res.status(400).json({ error: 'roleIds must be a non-empty array' });
    return;
  }
  for (const roleId of roleIds) {
    await query(
      `INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
      [userId, roleId],
    );
  }
  res.json({ success: true });
});

router.delete('/:id/roles/:roleId', requireManage, async (req: Request, res: Response) => {
  const { id, roleId } = req.params;
  await query(`DELETE FROM user_roles WHERE user_id = $1 AND role_id = $2`, [id, roleId]);
  res.json({ success: true });
});

export const usersRouter = router;
