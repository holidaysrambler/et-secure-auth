/**
 * Run database migrations from migrations.sql
 * Usage: npm run migrate -w packages/core
 */
import { readFileSync } from 'fs';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';
import { pool } from './pool.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const sql = readFileSync(join(__dirname, 'migrations.sql'), 'utf8');

console.log('[migrate] Running migrations…');
pool.query(sql)
  .then(() => {
    console.log('[migrate] ✅ Done.');
    process.exit(0);
  })
  .catch((err: Error) => {
    console.error('[migrate] ❌ Failed:', err.message);
    process.exit(1);
  });
