/**
 * SecureAuth — OIDC Provider
 *
 * Uses `oidc-provider` (node-oidc-provider) — the same certified
 * OpenID Connect implementation that Logto uses under the hood.
 *
 * Mounted at /oidc — exposes:
 *   GET  /oidc/.well-known/openid-configuration
 *   POST /oidc/token
 *   GET  /oidc/authorize
 *   POST /oidc/introspect
 *   POST /oidc/revoke
 *   GET  /oidc/me (userinfo)
 *   GET  /oidc/jwks
 *   GET  /oidc/end_session
 */
import Provider, { type Configuration } from 'oidc-provider';
import { pool, query } from '../database/pool.js';

const ISSUER = process.env['OIDC_ISSUER'] ?? 'http://localhost:3001';

// ── Adapter: bridges oidc-provider to our PostgreSQL tables ──
class PostgresAdapter {
  name: string;
  constructor(name: string) { this.name = name; }

  async upsert(id: string, payload: object, expiresIn: number): Promise<void> {
    const expiresAt = new Date(Date.now() + expiresIn * 1000);
    await pool.query(
      `INSERT INTO oidc_grants (id, type, payload, expires_at)
       VALUES ($1, $2, $3, $4)
       ON CONFLICT (id) DO UPDATE SET payload = EXCLUDED.payload, expires_at = EXCLUDED.expires_at`,
      [id, this.name, JSON.stringify(payload), expiresAt],
    );
  }

  async find(id: string): Promise<any> {
    const rows = await query<{ payload: object; expires_at: Date }>(
      `SELECT payload, expires_at FROM oidc_grants WHERE id = $1 AND type = $2`,
      [id, this.name],
    );
    const row = rows[0];
    if (!row) return undefined;
    if (row.expires_at < new Date()) {
      await this.destroy(id);
      return undefined;
    }
    return row.payload;
  }

  async findByUserCode(userCode: string): Promise<any> {
    const rows = await query<{ payload: object; expires_at: Date }>(
      `SELECT payload, expires_at FROM oidc_grants
       WHERE type = $1 AND payload->>'userCode' = $2`,
      [this.name, userCode],
    );
    const row = rows[0];
    return row ? row.payload : undefined;
  }

  async findByUid(uid: string): Promise<any> {
    const rows = await query<{ payload: object }>(
      `SELECT payload FROM oidc_grants WHERE type = $1 AND payload->>'uid' = $2`,
      [this.name, uid],
    );
    return rows[0]?.payload;
  }

  async consume(id: string): Promise<void> {
    await pool.query(
      `UPDATE oidc_grants SET payload = payload || '{"consumed": true}' WHERE id = $1`,
      [id],
    );
  }

  async destroy(id: string): Promise<void> {
    await pool.query(`DELETE FROM oidc_grants WHERE id = $1`, [id]);
  }

  async revokeByGrantId(grantId: string): Promise<void> {
    await pool.query(
      `DELETE FROM oidc_grants WHERE payload->>'grantId' = $1`,
      [grantId],
    );
  }
}

// ── OIDC Provider Configuration ──────────────────────────────
const config: Configuration = {
  adapter: PostgresAdapter,

  // Clients are loaded dynamically from the applications table
  clients: [],
  findAccount: async (_ctx, id) => {
    const rows = await query<{
      id: string;
      primary_email: string | null;
      name: string | null;
      username: string | null;
      avatar: string | null;
      custom_data: Record<string, unknown>;
    }>(
      `SELECT id, primary_email, name, username, avatar, custom_data
       FROM users WHERE id = $1 AND status = 'active' AND NOT is_suspended`,
      [id],
    );
    const user = rows[0];
    if (!user) return undefined;

    return {
      accountId: id,
      async claims(_use, _scope) {
        return {
          sub: id,
          email: user.primary_email,
          email_verified: !!user.primary_email,
          name: user.name,
          preferred_username: user.username,
          picture: user.avatar,
          ...user.custom_data,
        };
      },
    };
  },

  claims: {
    openid: ['sub'],
    email:  ['email', 'email_verified'],
    profile:['name', 'preferred_username', 'picture', 'updated_at'],
    phone:  ['phone_number', 'phone_number_verified'],
  },

  features: {
    introspection:        { enabled: true },
    revocation:           { enabled: true },
    resourceIndicators:   { enabled: true },   // RFC 8707 — required for Logto-style API resources
    clientCredentials:    { enabled: true },   // M2M
    deviceFlow:           { enabled: true },   // CLI/IoT device authorization
    backchannelLogout:    { enabled: true },
    rpInitiatedLogout:    { enabled: true, logoutSource: undefined },
    userinfo:             { enabled: true },
    jwtUserinfo:          { enabled: false },  // return JSON by default
    encryption:           { enabled: false },  // enable for high-sec deployments
    pushedAuthorizationRequests: { enabled: true },  // PAR for extra security
    registration:         { enabled: false },  // disable dynamic registration
  },

  ttl: {
    AccessToken:         3600,          // 1 hour
    AuthorizationCode:   120,           // 2 minutes
    IdToken:             3600,          // 1 hour
    RefreshToken:        30 * 24 * 3600, // 30 days
    Session:             14 * 24 * 3600, // 14 days
    Grant:               14 * 24 * 3600,
    DeviceCode:          600,           // 10 minutes
    BackchannelAuthenticationRequest: 120,
    ClientCredentials:   3600,
  },

  responseTypes: [
    'code',              // Authorization Code (primary flow)
    'id_token',          // Implicit (legacy, disable in production)
    'code id_token',     // Hybrid
  ],

  pkce: {
    required: () => true,  // S256 required, plain prohibited
    methods: ['S256'],
  },

  cookies: {
    names: {
      session: '_sa_session',
      interaction: '_sa_interaction',
      resume: '_sa_resume',
      state: '_sa_state',
    },
    long:  { signed: true, secure: process.env['NODE_ENV'] === 'production', httpOnly: true, sameSite: 'lax' },
    short: { signed: true, secure: process.env['NODE_ENV'] === 'production', httpOnly: true, sameSite: 'lax' },
  },

  jwks: {
    keys: JSON.parse(process.env['OIDC_JWKS_PRIVATE_KEY'] ?? '[]') as object[],
  },

  interactions: {
    url(_ctx, interaction) {
      return `/interaction/${interaction.uid}`;
    },
  },

  // Load client from DB dynamically
  async loadExistingGrant(_ctx) { return undefined; },

  clientBasedCORS(_ctx, origin, client) {
    const allowed = (
      (client.metadata().custom_client_metadata as { corsAllowedOrigins?: string[] } | undefined)
        ?.corsAllowedOrigins ?? []
    );
    return allowed.includes(origin);
  },
};

export const oidcProvider = new Provider(ISSUER, config);

// Behind the TLS-terminating proxy, oidc-provider builds its endpoint URLs from
// the request origin (ctx.href). Without this, discovery advertises http://
// endpoints and clients refuse to use them.
if (process.env['TRUST_PROXY_HEADER'] === '1') {
  oidcProvider.proxy = true;
}

// Add the oidc_grants table migration (append to migrations.sql separately)
// CREATE TABLE oidc_grants (
//   id         TEXT         PRIMARY KEY,
//   type       VARCHAR(64)  NOT NULL,
//   payload    JSONB        NOT NULL DEFAULT '{}',
//   expires_at TIMESTAMPTZ  NOT NULL,
//   consumed   BOOLEAN      NOT NULL DEFAULT FALSE
// );
// CREATE INDEX idx_oidc_grants_expires ON oidc_grants(expires_at);
