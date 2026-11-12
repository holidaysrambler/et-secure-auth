/**
 * SecureAuth — PostgreSQL connection pool
 * Uses `pg` with a strict typed query helper.
 * Never interpolate user input directly — always use parameterized queries.
 */
import pg from 'pg';

const { Pool } = pg;

if (!process.env['DATABASE_URL']) {
  throw new Error('[SecureAuth] DATABASE_URL environment variable is required');
}

export const pool = new Pool({
  connectionString: process.env['DATABASE_URL'],
  max: 20,
  idleTimeoutMillis: 30_000,
  connectionTimeoutMillis: 2_000,
  ssl: process.env['NODE_ENV'] === 'production'
    ? { rejectUnauthorized: true }
    : false,
});

pool.on('error', (err) => {
  console.error('[SecureAuth] Unexpected DB pool error:', err);
});

/**
 * Type-safe parameterized query wrapper.
 * Usage: await query<MyRow>('SELECT * FROM users WHERE id = $1', [userId])
 */
export async function query<T extends Record<string, unknown>>(
  text: string,
  params?: unknown[],
): Promise<T[]> {
  const { rows } = await pool.query<T>(text, params);
  return rows;
}

/**
 * Run a function inside a transaction.
 * Automatically commits on success, rolls back on error.
 */
export async function withTransaction<T>(
  fn: (client: pg.PoolClient) => Promise<T>,
): Promise<T> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}
