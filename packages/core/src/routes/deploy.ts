/**
 * SecureAuth — Self-Deploy Endpoint
 *
 * POST /api/admin/deploy/trigger  — VPS pulls latest code and rebuilds itself.
 *   Auth: X-Deploy-Secret header (env var DEPLOY_SECRET) — no OTP needed for CI.
 *   Body: { ghToken: string }
 *
 * GET  /api/admin/deploy/status   — Returns last deploy status and running flag.
 *   Auth: X-Deploy-Secret header.
 *
 * This endpoint lets GitHub Actions deploy to the VPS purely via HTTP,
 * bypassing SSH/Tailscale auth requirements entirely.
 */
import { Router, type Request, type Response } from 'express';
import { exec } from 'node:child_process';
import * as crypto from 'node:crypto';

const router = Router();

let deployRunning = false;
let lastDeploy: { at: string; status: string; log: string; commit?: string } | null = null;

function checkSecret(req: Request, res: Response): boolean {
  // Check DEPLOY_SECRET env var only — no fallback to other secrets
  const secret = process.env['DEPLOY_SECRET'];
  if (!secret || secret.length < 32) {
    res.status(503).json({ error: 'deploy_not_configured', message: 'Set DEPLOY_SECRET env var (min 32 chars)' });
    return false;
  }
  const provided = req.headers['x-deploy-secret'];
  if (typeof provided !== 'string' || provided.length === 0) {
    res.status(401).json({ error: 'x-deploy-secret header required' });
    return false;
  }
  try {
    // Pad both to same length before timing-safe comparison to avoid length leak
    const maxLen = Math.max(provided.length, secret.length, 64);
    const a = Buffer.alloc(maxLen);
    const b = Buffer.alloc(maxLen);
    a.write(provided);
    b.write(secret);
    if (!crypto.timingSafeEqual(a, b) || provided !== secret) {
      res.status(401).json({ error: 'invalid_deploy_secret' });
      return false;
    }
  } catch {
    res.status(401).json({ error: 'invalid_deploy_secret' });
    return false;
  }
  return true;
}

// ── POST /trigger ─────────────────────────────────────────────
router.post('/trigger', (req: Request, res: Response): void => {
  if (!checkSecret(req, res)) return;

  if (deployRunning) {
    res.status(409).json({ error: 'deploy_already_running' });
    return;
  }

  const { ghToken } = req.body as { ghToken?: string };
  if (!ghToken || !/^[A-Za-z0-9_\-\.]+$/.test(ghToken) || ghToken.length > 200) {
    res.status(400).json({ error: 'ghToken is required and must be a valid token string' });
    return;
  }

  deployRunning = true;
  const startedAt = new Date().toISOString();
  res.json({ started: true, startedAt, message: 'Deploy started in background' });

  const appRoot = process.env['SECUREAUTH_APP_ROOT'] ?? '/opt/et-secure-auth';

  // Safe: ghToken validated (alphanumeric+_-.) and passed via env var, never interpolated into script
  const script = `
    set -e
    cd "${appRoot}"
    echo "[deploy] Pulling latest..."
    git remote set-url origin "https://x-access-token:${`$_DEPLOY_GH_TOKEN`}@github.com/holidaysrambler/et-secure-auth.git"
    git fetch origin --quiet
    git reset --hard origin/main
    COMMIT=$(git log -1 --oneline)
    echo "[deploy] At: $COMMIT"

    echo "[deploy] Installing deps..."
    npm install --legacy-peer-deps 2>&1 | tail -2

    echo "[deploy] Building core..."
    cd packages/core && npx --yes tsc -p tsconfig.json
    cd "${appRoot}"

    echo "[deploy] Building UI..."
    cd packages/ui
    npm install --legacy-peer-deps 2>&1 | tail -1
    npx --yes vite build 2>&1 | tail -4
    echo "[deploy] UI dist:"
    ls "${appRoot}/packages/ui/dist/" 2>&1 | head -3
    cd "${appRoot}"

    echo "[deploy] Building console..."
    cd packages/console
    npm install --legacy-peer-deps 2>&1 | tail -1
    npx --yes vite build 2>&1 | tail -4
    echo "[deploy] Console dist:"
    ls "${appRoot}/packages/console/dist/" 2>&1 | head -3
    cd "${appRoot}"

    echo "[deploy] Running migrations..."
    cd packages/core
    DATABASE_URL="postgres://secureauth:sa_pass_2026@localhost:5432/secureauth" NODE_ENV=development npx tsx src/database/migrate.ts 2>&1 || true
    psql "postgres://secureauth:sa_pass_2026@localhost:5432/secureauth" < "${appRoot}/packages/core/src/database/migrations-ledger.sql" 2>&1 || true
    cd "${appRoot}"

    echo "[deploy] Done: $COMMIT"
    echo "DEPLOY_SUCCESS"
  `;

  exec(script, { shell: '/bin/bash', timeout: 300_000, env: { ...process.env, _DEPLOY_GH_TOKEN: ghToken } }, (err, stdout, stderr) => {
    deployRunning = false;
    const log = (stdout + stderr).slice(-5000); // Keep more log
    const commit = log.match(/At: (.+)/)?.[1] ?? 'unknown';
    lastDeploy = {
      at: new Date().toISOString(),
      status: err ? 'failed' : 'success',
      log,
      commit,
    };

    console.log(`[deploy] ${err ? 'FAILED' : 'SUCCESS'}: ${commit}`);
    if (err) console.error('[deploy] error:', err.message);

    // Write log to disk for post-restart inspection
    const fs = require('node:fs');
    const logPath = `${appRoot}/logs/deploy-${Date.now()}.log`;
    try {
      fs.mkdirSync(`${appRoot}/logs`, { recursive: true });
      fs.writeFileSync(logPath, `status=${err ? 'failed' : 'success'}\ncommit=${commit}\n\n${log}`);
    } catch { /* non-fatal */ }

    // Restart service after successful deploy (systemd will restart us)
    if (!err) {
      setTimeout(() => {
        exec('systemctl restart secureauth-core', () => {});
        setTimeout(() => process.exit(0), 2000);
      }, 1000);
    }
  });
});

// ── GET /status ───────────────────────────────────────────────
router.get('/status', (req: Request, res: Response): void => {
  if (!checkSecret(req, res)) return;
  res.json({ running: deployRunning, lastDeploy });
});

export const deployRouter = router;
