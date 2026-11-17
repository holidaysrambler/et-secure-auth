/**
 * SecureAuth — Self-Deploy Endpoint
 *
 * POST /api/admin/deploy/trigger  — VPS pulls latest code and rebuilds itself.
 *   Auth: X-Deploy-Secret header (env var DEPLOY_SECRET, min 32 chars).
 *   Body: { ghToken?: string } — a short-lived GitHub token used only for this
 *         fetch. It is never written to .git/config, argv, or the logs.
 *
 * GET  /api/admin/deploy/status   — Returns last deploy status and running flag.
 *   Auth: X-Deploy-Secret header.
 *
 * This endpoint lets GitHub Actions deploy to the VPS purely via HTTP,
 * bypassing SSH/Tailscale auth requirements entirely.
 */
import { Router, type Request, type Response } from 'express';
import { execFile } from 'node:child_process';
import * as crypto from 'node:crypto';
import { promises as fs } from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

const router = Router();

const DEFAULT_APP_ROOT = '/opt/et-secure-auth';
const REPO_URL = 'https://x-access-token@github.com/holidaysrambler/et-secure-auth.git';

let deployRunning = false;
let lastDeploy: { at: string; status: string; log: string; commit?: string } | null = null;

function checkSecret(req: Request, res: Response): boolean {
  const secret = process.env['DEPLOY_SECRET'];
  if (!secret || secret.length < 32) {
    res.status(503).json({
      error: 'deploy_not_configured',
      message: 'Set DEPLOY_SECRET env var (min 32 chars)',
    });
    return false;
  }
  const provided = req.headers['x-deploy-secret'];
  if (typeof provided !== 'string' || provided.length === 0) {
    res.status(401).json({ error: 'x-deploy-secret header required' });
    return false;
  }
  // Compare fixed-length digests so neither length nor content leaks.
  const digest = (value: string) => crypto.createHash('sha256').update(value).digest();
  if (!crypto.timingSafeEqual(digest(provided), digest(secret))) {
    res.status(401).json({ error: 'invalid_deploy_secret' });
    return false;
  }
  return true;
}

function appRoot(): string {
  const root = process.env['SECUREAUTH_APP_ROOT'] || DEFAULT_APP_ROOT;
  // The path is joined into shell-free execFile calls below, but reject
  // anything that does not look like an absolute deployment directory.
  if (!path.isAbsolute(root) || /[\0\r\n]/.test(root)) {
    throw new Error('SECUREAUTH_APP_ROOT must be an absolute path');
  }
  return root;
}

/** Run a command, resolving with combined output. Never uses a shell. */
function run(cmd: string, args: string[], options: { cwd?: string; env?: NodeJS.ProcessEnv } = {}) {
  return new Promise<string>((resolve, reject) => {
    execFile(cmd, args, {
      cwd: options.cwd,
      env: { ...process.env, ...options.env },
      timeout: 300_000,
      maxBuffer: 20 * 1024 * 1024,
    }, (error, stdout, stderr) => {
      const output = `${stdout || ''}${stderr || ''}`;
      if (error) {
        reject(Object.assign(error, { output }));
        return;
      }
      resolve(output);
    });
  });
}

/**
 * Build a throwaway credential helper for one git fetch.
 *
 * `GIT_ASKPASS` receives the prompt on stdin and prints the answer. GitHub
 * asks for the password after the username is taken from the URL, so only the
 * token ever touches the script file — and the file is removed in a finally.
 */
async function withAskPass<T>(token: string, fn: (env: NodeJS.ProcessEnv) => Promise<T>): Promise<T> {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'secureauth-deploy-'));
  const script = path.join(dir, 'askpass.sh');
  await fs.writeFile(script, '#!/bin/sh\nprintf "%s\\n" "$SECUREAUTH_DEPLOY_TOKEN"\n', { mode: 0o700 });
  try {
    return await fn({ GIT_ASKPASS: script, GIT_TERMINAL_PROMPT: '0', SECUREAUTH_DEPLOY_TOKEN: token });
  } finally {
    await fs.rm(dir, { recursive: true, force: true });
  }
}

async function deployVps(token: string | null): Promise<string> {
  const root = appRoot();
  const log: string[] = [];
  const note = (line: string) => {
    log.push(line);
    console.log(`[deploy] ${line}`);
  };

  const gitEnv = token ? await withAskPass(token, async (env) => env) : {};
  const fetchArgs = token ? ['fetch', '--quiet', REPO_URL, 'main'] : ['fetch', '--quiet', 'origin', 'main'];
  log.push((await run('git', ['-C', root, ...fetchArgs], { env: gitEnv })).trim());

  await run('git', ['-C', root, 'reset', '--hard', 'FETCH_HEAD']);
  const commit = (await run('git', ['-C', root, 'log', '-1', '--oneline'])).trim();
  note(`At: ${commit}`);

  note('Installing dependencies...');
  await run('npm', ['install', '--legacy-peer-deps'], { cwd: root });

  note('Building core...');
  await run('npx', ['--yes', 'tsc', '-p', 'tsconfig.json'], { cwd: path.join(root, 'packages/core') });

  note('Building UI...');
  await run('npx', ['--yes', 'vite', 'build'], { cwd: path.join(root, 'packages/ui') });

  note('Building console...');
  await run('npx', ['--yes', 'vite', 'build'], { cwd: path.join(root, 'packages/console') });

  const databaseUrl = process.env['DATABASE_URL'];
  if (databaseUrl) {
    note('Running migrations...');
    await run('npx', ['--yes', 'tsx', 'src/database/migrate.ts'], {
      cwd: path.join(root, 'packages/core'),
      env: { DATABASE_URL: databaseUrl },
    }).catch((err: Error & { output?: string }) => {
      note(`migration warning: ${err.message}`);
      if (err.output) log.push(err.output);
    });
  } else {
    note('DATABASE_URL not set — skipping migrations');
  }

  return `${log.join('\n')}`;
}

// ── POST /trigger ─────────────────────────────────────────────
router.post('/trigger', (req: Request, res: Response): void => {
  if (!checkSecret(req, res)) return;

  if (deployRunning) {
    res.status(409).json({ error: 'deploy_already_running' });
    return;
  }

  const body = (req.body ?? {}) as { ghToken?: unknown };
  const rawToken = typeof body.ghToken === 'string' ? body.ghToken : '';
  if (rawToken && (!/^[A-Za-z0-9_.-]+$/.test(rawToken) || rawToken.length > 255)) {
    res.status(400).json({ error: 'ghToken must be a valid GitHub token string' });
    return;
  }

  deployRunning = true;
  const startedAt = new Date().toISOString();
  res.json({ started: true, startedAt, message: 'Deploy started in background' });

  const root = process.env['SECUREAUTH_APP_ROOT'] || DEFAULT_APP_ROOT;

  deployVps(rawToken || null)
    .then(async (log) => {
      lastDeploy = { at: new Date().toISOString(), status: 'success', log: log.slice(-5000) };
      await fs.mkdir(path.join(root, 'logs'), { recursive: true }).catch(() => undefined);
      await fs
        .writeFile(path.join(root, 'logs', `deploy-${Date.now()}.log`), `status=success\n\n${log}`)
        .catch(() => undefined);
      // Restart after responding; systemd brings the API back on new code.
      execFile('systemctl', ['restart', 'secureauth-core'], () => {
        setTimeout(() => process.exit(0), 1500);
      });
    })
    .catch(async (err: Error & { output?: string }) => {
      const log = `${err.message}\n${err.output ?? ''}`.slice(-5000);
      lastDeploy = { at: new Date().toISOString(), status: 'failed', log };
      await fs.mkdir(path.join(root, 'logs'), { recursive: true }).catch(() => undefined);
      await fs
        .writeFile(path.join(root, 'logs', `deploy-${Date.now()}.log`), `status=failed\n\n${log}`)
        .catch(() => undefined);
      console.error('[deploy] FAILED:', err.message);
    })
    .finally(() => {
      deployRunning = false;
    });
});

// ── GET /status ───────────────────────────────────────────────
router.get('/status', (req: Request, res: Response): void => {
  if (!checkSecret(req, res)) return;
  res.json({ running: deployRunning, lastDeploy });
});

export const deployRouter = router;
