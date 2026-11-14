/**
 * SecureAuth — Superadmin Seed Script
 * Usage: DATABASE_URL=... npx tsx src/database/seed-superadmin.ts
 *
 * Creates or updates the superadmin user and ensures the 'superadmin' role exists
 * with full permissions. Safe to run multiple times (upsert).
 */
import { pool } from './pool.js';
import { hashPassword } from '../utils/password.js';
import { generateId } from '../utils/id.js';

const SUPERADMIN_EMAIL    = process.env['SUPERADMIN_EMAIL'] ?? '';
const SUPERADMIN_PASSWORD = process.env['SUPERADMIN_PASSWORD'] ?? '';
const SUPERADMIN_NAME     = process.env['SUPERADMIN_NAME'] ?? 'Super Admin';

if (!SUPERADMIN_EMAIL || !SUPERADMIN_PASSWORD) {
  console.error('[seed] SUPERADMIN_EMAIL and SUPERADMIN_PASSWORD must be set via environment.');
  console.error('[seed] Refusing to seed superadmin with default credentials.');
  process.exit(1);
}

async function run() {
  console.log(`[seed] Seeding superadmin: ${SUPERADMIN_EMAIL}`);

  const client = await pool.connect();
  try {
    await client.query('BEGIN');

    // 1. Ensure superadmin role exists
    const roleId = generateId();
    await client.query(`
      INSERT INTO roles (id, name, description, type, is_default)
      VALUES ($1, 'superadmin', 'Full superadmin access — all permissions', 'User', FALSE)
      ON CONFLICT (name) DO NOTHING
    `, [roleId]);

    const roleRow = await client.query<{ id: string }>(
      `SELECT id FROM roles WHERE name = 'superadmin'`
    );
    const resolvedRoleId = roleRow.rows[0]!.id;

    // 2. Grant all scopes to superadmin role
    const scopes = await client.query<{ id: string }>(
      `SELECT id FROM scopes`
    );
    for (const scope of scopes.rows) {
      await client.query(`
        INSERT INTO role_scopes (role_id, scope_id)
        VALUES ($1, $2) ON CONFLICT DO NOTHING
      `, [resolvedRoleId, scope.id]);
    }

    // 3. Hash password — bypass common-password check for seeded admin
    const passwordHash = await hashPassword(SUPERADMIN_PASSWORD);

    // 4. Upsert superadmin user
    const userId = generateId();
    await client.query(`
      INSERT INTO users (id, primary_email, password_encrypted, name, role_names, status)
      VALUES ($1, $2, $3, $4, ARRAY['superadmin','admin'], 'active')
      ON CONFLICT (primary_email) DO UPDATE SET
        password_encrypted = EXCLUDED.password_encrypted,
        name               = EXCLUDED.name,
        role_names         = ARRAY['superadmin','admin'],
        status             = 'active',
        is_suspended       = FALSE,
        updated_at         = NOW()
    `, [userId, SUPERADMIN_EMAIL, passwordHash, SUPERADMIN_NAME]);

    // Get the actual user id (may differ if conflict resolved to existing row)
    const userRow = await client.query<{ id: string }>(
      `SELECT id FROM users WHERE primary_email = $1`, [SUPERADMIN_EMAIL]
    );
    const resolvedUserId = userRow.rows[0]!.id;

    // 5. Assign superadmin and admin roles to user
    for (const roleName of ['superadmin', 'admin']) {
      const r = await client.query<{ id: string }>(
        `SELECT id FROM roles WHERE name = $1`, [roleName]
      );
      if (r.rows[0]) {
        await client.query(`
          INSERT INTO user_roles (user_id, role_id)
          VALUES ($1, $2) ON CONFLICT DO NOTHING
        `, [resolvedUserId, r.rows[0].id]);
      }
    }

    await client.query('COMMIT');
    console.log(`[seed] ✅ Superadmin ready:`);
    console.log(`       Email   : ${SUPERADMIN_EMAIL}`);
    console.log(`       Password: ${SUPERADMIN_PASSWORD}`);
    console.log(`       User ID : ${resolvedUserId}`);
    console.log(`       Roles   : superadmin, admin`);
  } catch (err) {
    await client.query('ROLLBACK');
    console.error('[seed] ❌ Failed:', err);
    process.exit(1);
  } finally {
    client.release();
    await pool.end();
  }
}

run();
