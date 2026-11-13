/**
 * SecureAuth — Self-Deploy Endpoint
 *
 * POST /api/admin/deploy — Triggers a git pull + rebuild on the VPS itself.
 * Requires a valid admin token. Runs as a background process.
 * This allows deployment when SSH is unavailable (e.g. Tailscale auth check required).
 *
 * Security: requires manage:organizations scope (superadmin only).
 */
import { Router, type Request, type Response } from 'express';
import { exec } from 'node:child_process';
import { requireAuth, type AuthenticatedRequest } from '../middleware/auth.js';
import { appendLedger } from '../ledger/chain.js';

const router = Router();

let deployRunning = false;
let lastDeploy: { at: string; status: string; log: string } | null = null;

router.post('/', requireAuth(['manage:organizations']), async (req: AuthenticatedRequest, res: Response) => {
  if (deployRunning) {
    res.status(409).json({ error: 'deploy_already_running', message: 'A deploy is already in progress.' });
    return;
  }

  const { ghToken } = req.body as { ghToken?: string };
  if (!ghToken) {
    res.status(400).json({ error: 'ghToken is required for authenticated pull' });
    return;
  }

  deployRunning = true;
  const startedAt = new Date().toISOString();

  await appendLedger({
    eventKey: 'SelfDeploy.Started',
    payload: { startedBy: req.user?.sub, at: startedAt },
    userId: req.user?.sub,
  });

  res.json({ success: true, message: 'Deploy started', startedAt });

  // Run in background — non-blocking
  const appRoot = process.env['SECUREAUTH_APP_ROOT'] ?? '/opt/et-secure-auth';
  const script = `
    set -e
    cd "${appRoot}"
    git remote set-url origin "https://tukitattu:${ghToken}@github.com/tukitattu/et-secure-auth.git"
    git fetch origin --quiet
    git reset --hard origin/main
    npm install --legacy-peer-deps 2>&1 | tail -3
    cd packages/core && npx tsc -p tsconfig.json
    cd "${appRoot}"
    cd packages/ui && ./node_modules/.bin/vite build 2>&1 | tail -3
    cd "${appRoot}"
    cd packages/console && ./node_modules/.bin/vite build 2>&1 | tail -3
    cd "${appRoot}"
    echo "DEPLOY_DONE"
  `;

  exec(script, { shell: '/bin/bash', timeout: 300_000 }, async (err, stdout, stderr) => {
    deployRunning = false;
    const status = err ? 'failed' : 'success';
    const log = (stdout + stderr).slice(-2000);
    lastDeploy = { at: new Date().toISOString(), status, log };

    await appendLedger({
      eventKey: err ? 'SelfDeploy.Failed' : 'SelfDeploy.Success',
      payload: { startedAt, status, error: err?.message },
    }).catch(() => {});

    if (!err) {
      // Graceful restart — process manager (systemd) will restart us
      setTimeout(() => process.exit(0), 1000);
    }
  });
});

router.get('/status', requireAuth(['manage:organizations']), (_req: Request, res: Response) => {
  res.json({ running: deployRunning, lastDeploy });
});

export const deployRouter = router;
