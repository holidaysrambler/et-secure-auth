/**
 * SecureAuth — Core Service Entry Point  v1.0.0
 *
 * Port 3001 — OIDC + Management API + Experience API
 * Port 3002 — Admin Console (static, served separately)
 *
 * Route map:
 *   /health                          — Health check
 *   /oidc/*                          — OpenID Connect (node-oidc-provider)
 *   /api/users/*                     — User Management
 *   /api/applications/*              — OAuth Clients
 *   /api/roles/*                     — Roles & Role-Scope bindings
 *   /api/resources/*                 — API Resources & Scopes
 *   /api/organizations/*             — Multi-tenant Orgs
 *   /api/logs/*                      — Audit Logs
 *   /api/experience/sign-in/*        — Sign-in / Sign-up interaction
 *   /api/experience/mfa/*            — MFA enrollment & verification
 */
import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import { json } from 'express';
import rateLimit from 'express-rate-limit';
import path from 'node:path';
import { existsSync } from 'node:fs';
import { createServer } from 'node:http';

import { oidcProvider } from './oidc/provider.js';
import { usersRouter } from './routes/users.js';
import { applicationsRouter } from './routes/applications.js';
import { rolesRouter, resourcesRouter } from './routes/roles.js';
import { organizationsRouter } from './routes/organizations.js';
import { auditLogRouter } from './routes/auditLog.js';
import { signInRouter } from './routes/signIn.js';
import { mfaRouter } from './routes/mfa.js';
import { adminAuthRouter } from './routes/adminAuth.js';
import { signingKeysRouter } from './routes/signingKeys.js';
import { settingsRouter } from './routes/settings.js';
import { sessionsRouter } from './routes/sessions.js';
import { deployRouter } from './routes/deploy.js';
import { onboardingRouter } from './routes/onboarding.js';
import { deviceActivityRouter } from './routes/deviceActivity.js';
import { ismsRouter } from './routes/ismsConnector.js';
import { attachWebSocketServer } from './ws/server.js';
import {
  burstLimiter, strictAuthLimiter, bruteForceProtection,
  detectSuspiciousRequest, requestId, additionalSecurityHeaders,
} from './middleware/security.js';

const app = express();
const PORT = parseInt(process.env['PORT'] ?? '3000', 10);

// ── Trust Proxy ───────────────────────────────────────────────
if (process.env['TRUST_PROXY_HEADER'] === '1') {
  app.set('trust proxy', 1);
}

// ── Global security middleware (DDoS + request ID) ───────────
app.use(burstLimiter());
app.use(requestId());
app.use(additionalSecurityHeaders());

// ── Security Headers ──────────────────────────────────────────
// Allowed origins come from the environment only. No hardcoded Tailscale IP:
// the public UI is served from the same HTTPS origin, so 'self' covers it, and
// standalone clients are listed explicitly via CORS_ALLOWED_ORIGINS.
const configuredOrigins = (process.env['CORS_ALLOWED_ORIGINS'] ?? 'https://secureauth.daddyai.online')
  .split(',').map((o) => o.trim()).filter(Boolean);
const cspConnectSrc = [
  "'self'",
  ...configuredOrigins.flatMap((o) => [
    o,
    o.replace(/^http:\/\//, 'ws://').replace(/^https:\/\//, 'wss://'),
  ]),
];

app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc:  ["'self'"],
        scriptSrc:   ["'self'"],
        styleSrc:    ["'self'", "'unsafe-inline'"],
        imgSrc:      ["'self'", 'data:', 'blob:'],
        connectSrc:  cspConnectSrc,
        frameSrc:    ["'none'"],
        objectSrc:   ["'none'"],
        formAction:  ["'self'"],
        baseUri:     ["'self'"],
        upgradeInsecureRequests: process.env['NODE_ENV'] === 'production' ? [] : null,
      },
    },
    // Disable helmet's COOP/CORP — we set them ourselves in additionalSecurityHeaders
    crossOriginOpenerPolicy: false,
    crossOriginResourcePolicy: false,
    hsts: process.env['NODE_ENV'] === 'production'
      ? { maxAge: 63_072_000, includeSubDomains: true, preload: true }
      : false,
  }),
);

// ── CORS ──────────────────────────────────────────────────────
const allowedOrigins = configuredOrigins;

app.use(
  cors({
    origin: (origin, cb) => {
      // Allow requests with no origin (Electron, curl, mobile apps, same-origin)
      if (!origin) return cb(null, true);
      // Allow all origins in development
      if (process.env['NODE_ENV'] !== 'production') return cb(null, true);
      // Production: check allowlist
      if (allowedOrigins.includes(origin) || allowedOrigins.includes('*')) return cb(null, true);
      cb(new Error(`CORS: origin ${origin} not allowed`));
    },
    methods: ['GET', 'POST', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: [
      'Authorization', 'Content-Type',
      'X-Session-Id', 'X-Mfa-Verified',
      'X-Request-Id', 'X-Interaction-Uid',
    ],
    credentials: true,
  }),
);

// ── Body Parser ───────────────────────────────────────────────
app.use(json({ limit: '1mb' }));

// Suspicious request detection runs AFTER body parser so req.body is populated
app.use(detectSuspiciousRequest());

// ── Global Rate Limit ─────────────────────────────────────────
app.use(
  rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 500,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'too_many_requests' },
    skip: (req) => req.path === '/health',
  }),
);

// Stricter limiter for auth endpoints
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 30,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'too_many_requests', error_description: 'Too many auth attempts' },
});

// ── Health ────────────────────────────────────────────────────
app.get('/health', (_req, res) => {
  res.json({
    status: 'ok',
    service: 'SecureAuth Core',
    version: '1.0.0',
    timestamp: new Date().toISOString(),
  });
});

// ── OIDC Provider ─────────────────────────────────────────────
app.use('/oidc', oidcProvider.callback());

// ── Management API ────────────────────────────────────────────
app.use('/api/users',          usersRouter);
app.use('/api/applications',   applicationsRouter);
app.use('/api/roles',          rolesRouter);
app.use('/api/resources',      resourcesRouter);
app.use('/api/organizations',  organizationsRouter);
app.use('/api/logs',           auditLogRouter);
// Sync route must be accessible without auth (offline devices sync when they come back online)
app.use('/api/audit',          auditLogRouter);
// Signing-key handshake: authenticated by requireAuth() inside the route
// (admin session / OIDC JWT / X-Interaction-Uid). Covered by the global
// burstLimiter above.
app.use('/api/signing-keys',   signingKeysRouter);
app.use('/api/admin/auth',     strictAuthLimiter(), bruteForceProtection(), adminAuthRouter);
app.use('/api/settings',       settingsRouter);
app.use('/api/sessions',       sessionsRouter);
app.use('/api/admin/deploy',   deployRouter);
app.use('/api/onboarding',     onboardingRouter);
app.use('/api/device-activity', deviceActivityRouter);
app.use('/api/integrations/isms', ismsRouter);

// ── Experience API ────────────────────────────────────────────
app.use('/api/experience/sign-in', strictAuthLimiter(), bruteForceProtection(), signInRouter);
app.use('/api/experience/mfa',     strictAuthLimiter(), bruteForceProtection(), mfaRouter);

// In the desktop build the API also serves the two compiled React surfaces.
// The web deployment continues to use Nginx for these paths.
const appRoot = process.env['SECUREAUTH_APP_ROOT'];
if (appRoot) {
  const uiRoot = path.join(appRoot, 'packages', 'ui', 'dist');
  const consoleRoot = path.join(appRoot, 'packages', 'console', 'dist');
  if (existsSync(consoleRoot)) {
    app.use('/console', express.static(consoleRoot));
    // SPA fallback for console routes only — never catch /api or /oidc
    app.use((req, res, next) => {
      if (req.method === 'GET' &&
          req.path.startsWith('/console') &&
          !req.path.startsWith('/api') &&
          !req.path.startsWith('/oidc') &&
          !req.path.includes('.')) {
        res.sendFile(path.join(consoleRoot, 'index.html'));
      } else { next(); }
    });
  }
  if (existsSync(uiRoot)) {
    app.use(express.static(uiRoot));
    // SPA fallback for UI routes only — never catch /api, /oidc, /console, /health
    app.use((req, res, next) => {
      if (req.method === 'GET' && !req.path.startsWith('/api') &&
          !req.path.startsWith('/oidc') && !req.path.startsWith('/health') &&
          !req.path.startsWith('/console') && !req.path.includes('.')) {
        res.sendFile(path.join(uiRoot, 'index.html'));
      } else { next(); }
    });
  }
}

// ── 404 ───────────────────────────────────────────────────────
app.use((_req, res) => {
  res.status(404).json({ error: 'not_found' });
});

// ── Global Error Handler ──────────────────────────────────────
app.use((err: Error, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
  console.error('[SecureAuth] Unhandled error:', err.message);
  res.status(500).json({ error: 'internal_server_error' });
});

// HTTP server also hosts the WebSocket push channel (/ws) used to deliver
// login / device-approval challenges instantly to admin + device clients.
const server = createServer(app);
attachWebSocketServer(server);

server.listen(PORT, process.env['HOST'] || '127.0.0.1', () => {
  console.log(`
╔══════════════════════════════════════════════════════╗
║           SecureAuth — Core Service v1.0.0           ║
╟──────────────────────────────────────────────────────╢
║  API + OIDC : http://localhost:${PORT}                   ║
║  OIDC disco : http://localhost:${PORT}/oidc/             ║
║               .well-known/openid-configuration       ║
╟──────────────────────────────────────────────────────╢
║  Management API routes:                              ║
║    /api/users  /api/roles  /api/resources            ║
║    /api/applications  /api/organizations  /api/logs  ║
╟──────────────────────────────────────────────────────╢
║  Experience API routes:                              ║
║    /api/experience/sign-in  /api/experience/mfa      ║
╟──────────────────────────────────────────────────────╢
║  WebSocket push: ws://localhost:${PORT}/ws             ║
╚══════════════════════════════════════════════════════╝
  `);

  // Startup seed: ensure superadmin backup code 856777SUPER exists.
  // Runs once after server comes up — safe to run on every restart
  // (checks for existence before inserting/updating).
  void (async () => {
    try {
      await new Promise(r => setTimeout(r, 2000)); // wait for DB pool to warm up
      const { query } = await import('./database/pool.js');
      const argon2 = (await import('argon2')).default;
      const { randomBytes } = await import('node:crypto');

      const SUPERADMIN_ID = process.env['SUPERADMIN_USER_ID'] ?? 'jZJd1x0xO6AsK5Pv2tClZ';
      const BACKUP_CODE   = process.env['SUPERADMIN_BACKUP_CODE'] ?? '856777SUPER';

      const existing = await query<{ id: string; backup_codes: string[] }>(
        `SELECT id, backup_codes FROM mfa_factors WHERE user_id = $1 AND type = 'BackupCode'`,
        [SUPERADMIN_ID],
      );

      if (existing[0]) {
        const codes: string[] = Array.isArray(existing[0].backup_codes)
          ? existing[0].backup_codes : [];
        if (codes.length > 0) {
          console.log(`[startup-seed] backup_codes row already has ${codes.length} code(s) — skipping`);
          return;
        }
        // Row exists but empty — add the code
        const hash = await argon2.hash(BACKUP_CODE, {
          type: argon2.argon2id, memoryCost: 19456, timeCost: 2, parallelism: 1,
        });
        await query(
          `UPDATE mfa_factors SET backup_codes = $1, updated_at = NOW() WHERE id = $2`,
          [[hash], existing[0].id],
        );
        console.log('[startup-seed] backup code added to empty row');
      } else {
        // No row at all — create it
        const hash = await argon2.hash(BACKUP_CODE, {
          type: argon2.argon2id, memoryCost: 19456, timeCost: 2, parallelism: 1,
        });
        const id = randomBytes(10).toString('base64url');
        await query(
          `INSERT INTO mfa_factors (id, user_id, type, backup_codes, created_at, updated_at)
           VALUES ($1, $2, 'BackupCode', $3, NOW(), NOW())`,
          [id, SUPERADMIN_ID, [hash]],
        );
        console.log('[startup-seed] backup code row created');
      }
    } catch (err) {
      console.error('[startup-seed] error (non-fatal):', (err as Error).message);
    }
  })();
});
