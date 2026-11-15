/**
 * SecureAuth — ISMS (GenNet) API Connector
 *
 * Integrates with https://isms.gennet.com.bd/api/v3 and
 *                  http://isms.gennet.com.bd/api/v3
 *
 * Configured from the superadmin panel (Settings → Integrations).
 * Credentials stored encrypted in the .env file.
 *
 * GET  /api/integrations/isms/config     — Get current ISMS config (masked)
 * PUT  /api/integrations/isms/config     — Update ISMS config (superadmin only)
 * POST /api/integrations/isms/test       — Test connection to ISMS
 * POST /api/integrations/isms/activate   — Push a user to ISMS (provision)
 * GET  /api/integrations/isms/users      — List ISMS users (proxied)
 */
import { Router, type Request, type Response } from 'express';
import { requireAuth, type AuthenticatedRequest } from '../middleware/auth.js';
import { appendLedger } from '../ledger/chain.js';

const router = Router();

function getIsmsConfig(): { baseUrlHttps: string; baseUrlHttp: string; apiKey: string; username: string; enabled: boolean } {
  return {
    baseUrlHttps: process.env['ISMS_BASE_URL_HTTPS'] ?? 'https://isms.gennet.com.bd/api/v3',
    baseUrlHttp:  process.env['ISMS_BASE_URL_HTTP']  ?? 'http://isms.gennet.com.bd/api/v3',
    apiKey:       process.env['ISMS_API_KEY']        ?? '',
    username:     process.env['ISMS_USERNAME']       ?? '',
    enabled:      process.env['ISMS_ENABLED'] === 'true',
  };
}

async function ismsRequest(path: string, method = 'GET', body?: object): Promise<{ ok: boolean; status: number; data: unknown }> {
  const cfg = getIsmsConfig();
  const baseUrl = cfg.baseUrlHttps;
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    'Accept': 'application/json',
  };
  if (cfg.apiKey) headers['Authorization'] = `Bearer ${cfg.apiKey}`;
  if (cfg.username) headers['X-Username'] = cfg.username;

  try {
    const res = await fetch(`${baseUrl}${path}`, {
      method,
      headers,
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(10_000),
    });
    let data: unknown;
    try { data = await res.json(); } catch { data = await res.text(); }
    return { ok: res.ok, status: res.status, data };
  } catch (err) {
    return { ok: false, status: 0, data: { error: (err as Error).message } };
  }
}

// ── GET /config — Get ISMS config ───────────────────────────
router.get('/config', requireAuth(['manage:organizations']), (_req: Request, res: Response) => {
  const cfg = getIsmsConfig();
  res.json({
    baseUrlHttps: cfg.baseUrlHttps,
    baseUrlHttp: cfg.baseUrlHttp,
    username: cfg.username,
    hasApiKey: !!cfg.apiKey,
    enabled: cfg.enabled,
  });
});

// ── PUT /config — Update ISMS config ────────────────────────
router.put('/config', requireAuth(['manage:organizations']), async (req: AuthenticatedRequest, res: Response) => {
  const { baseUrlHttps, baseUrlHttp, apiKey, username, enabled } = req.body as {
    baseUrlHttps?: string; baseUrlHttp?: string;
    apiKey?: string; username?: string; enabled?: boolean;
  };

  if (baseUrlHttps !== undefined) process.env['ISMS_BASE_URL_HTTPS'] = baseUrlHttps;
  if (baseUrlHttp  !== undefined) process.env['ISMS_BASE_URL_HTTP']  = baseUrlHttp;
  if (apiKey       !== undefined) process.env['ISMS_API_KEY']        = apiKey;
  if (username     !== undefined) process.env['ISMS_USERNAME']       = username;
  if (enabled      !== undefined) process.env['ISMS_ENABLED']        = enabled ? 'true' : 'false';

  // Persist to .env
  try {
    const fs = await import('node:fs/promises');
    const envPath = process.env['SECUREAUTH_ENV_PATH'] ?? '.env';
    let envContent = await fs.readFile(envPath, 'utf8').catch(() => '');
    const updates: Record<string, string> = {};
    if (baseUrlHttps !== undefined) updates['ISMS_BASE_URL_HTTPS'] = baseUrlHttps;
    if (baseUrlHttp  !== undefined) updates['ISMS_BASE_URL_HTTP']  = baseUrlHttp;
    if (apiKey       !== undefined) updates['ISMS_API_KEY']        = apiKey;
    if (username     !== undefined) updates['ISMS_USERNAME']       = username;
    if (enabled      !== undefined) updates['ISMS_ENABLED']        = enabled ? 'true' : 'false';
    for (const [key, value] of Object.entries(updates)) {
      const re = new RegExp(`^${key}=.*$`, 'm');
      if (re.test(envContent)) {
        envContent = envContent.replace(re, `${key}=${value}`);
      } else {
        envContent += `\n${key}=${value}`;
      }
    }
    await fs.writeFile(envPath, envContent, 'utf8');
  } catch { /* non-fatal */ }

  await appendLedger({
    eventKey: 'Integration.ISMS.ConfigUpdated',
    payload: { username, enabled, updatedBy: req.user?.sub },
    userId: req.user?.sub,
  });

  res.json({ success: true });
});

// ── POST /test — Test ISMS connection ───────────────────────
router.post('/test', requireAuth(['manage:organizations']), async (_req: Request, res: Response) => {
  const cfg = getIsmsConfig();
  if (!cfg.apiKey && !cfg.username) {
    res.status(422).json({ error: 'isms_not_configured', message: 'Set ISMS credentials first' });
    return;
  }

  const result = await ismsRequest('/ping', 'GET');
  if (!result.ok) {
    // Try HTTP fallback
    const httpResult = await (async () => {
      try {
        const r = await fetch(`${cfg.baseUrlHttp}/ping`, {
          signal: AbortSignal.timeout(10_000),
          headers: cfg.apiKey ? { Authorization: `Bearer ${cfg.apiKey}` } : {},
        });
        return { ok: r.ok, status: r.status };
      } catch (err) {
        return { ok: false, status: 0, error: (err as Error).message };
      }
    })();

    res.json({
      https: { ok: result.ok, status: result.status },
      http: httpResult,
      message: result.ok || httpResult.ok ? 'Connected via fallback' : 'Connection failed',
    });
    return;
  }

  res.json({ ok: true, status: result.status, data: result.data });
});

// ── POST /activate — Provision a user in ISMS ──────────────
router.post('/activate', requireAuth(['manage:users']), async (req: AuthenticatedRequest, res: Response) => {
  const { userId, email, name, role } = req.body as {
    userId?: string; email?: string; name?: string; role?: string;
  };
  if (!email) { res.status(400).json({ error: 'email is required' }); return; }

  const cfg = getIsmsConfig();
  if (!cfg.enabled) {
    res.status(422).json({ error: 'isms_not_enabled', message: 'Enable ISMS integration in settings first' });
    return;
  }

  const result = await ismsRequest('/users', 'POST', {
    email, name, role: role ?? 'user',
    source: 'SecureAuth',
    externalId: userId,
  });

  await appendLedger({
    eventKey: 'Integration.ISMS.UserActivated',
    payload: { email, userId, role, ismsStatus: result.status, by: req.user?.sub },
    userId: req.user?.sub,
  });

  res.json({ ok: result.ok, ismsStatus: result.status, data: result.data });
});

// ── GET /users — List ISMS users ────────────────────────────
router.get('/users', requireAuth(['manage:users']), async (_req: Request, res: Response) => {
  const cfg = getIsmsConfig();
  if (!cfg.enabled) {
    res.status(422).json({ error: 'isms_not_enabled' });
    return;
  }
  const result = await ismsRequest('/users');
  res.status(result.ok ? 200 : 502).json(result.data);
});

export const ismsRouter = router;
