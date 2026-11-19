-- ============================================================
-- SecureAuth — PostgreSQL Migration
-- Inspired by Logto's schema design
-- Run once to initialize the database
-- ============================================================

-- Enable UUID generation
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ── Users ────────────────────────────────────────────────────
CREATE TABLE users (
  id                        VARCHAR(21)   PRIMARY KEY,
  username                  VARCHAR(128)  UNIQUE,
  primary_email             VARCHAR(256)  UNIQUE,
  primary_phone             VARCHAR(32)   UNIQUE,
  password_encrypted        TEXT,
  password_encryption_method VARCHAR(32) DEFAULT 'Argon2id',
  name                      VARCHAR(256),
  avatar                    TEXT,
  role_names                TEXT[]        NOT NULL DEFAULT '{}',
  custom_data               JSONB         NOT NULL DEFAULT '{}',
  identities                JSONB         NOT NULL DEFAULT '{}',
  last_sign_in_at           TIMESTAMPTZ,
  created_at                TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
  updated_at                TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
  status                    VARCHAR(16)   NOT NULL DEFAULT 'active'
                            CHECK (status IN ('active','suspended','pending')),
  is_suspended              BOOLEAN       NOT NULL DEFAULT FALSE,
  mfa_verified_at           TIMESTAMPTZ
);

CREATE INDEX idx_users_email   ON users(primary_email) WHERE primary_email IS NOT NULL;
CREATE INDEX idx_users_phone   ON users(primary_phone) WHERE primary_phone IS NOT NULL;
CREATE INDEX idx_users_status  ON users(status);

-- ── Applications (OAuth2 clients) ───────────────────────────
CREATE TABLE applications (
  id                     VARCHAR(21)   PRIMARY KEY,   -- client_id
  secret                 VARCHAR(64)   NOT NULL,       -- client_secret hash
  name                   VARCHAR(256)  NOT NULL,
  description            TEXT,
  type                   VARCHAR(32)   NOT NULL
                         CHECK (type IN ('SPA','Traditional','Native','MachineToMachine')),
  oidc_client_metadata   JSONB         NOT NULL DEFAULT '{}',
  custom_client_metadata JSONB         NOT NULL DEFAULT '{}',
  created_at             TIMESTAMPTZ   NOT NULL DEFAULT NOW()
);

-- ── API Resources ────────────────────────────────────────────
CREATE TABLE api_resources (
  id                VARCHAR(21)   PRIMARY KEY,
  name              VARCHAR(256)  NOT NULL,
  indicator         TEXT          NOT NULL UNIQUE,
  access_token_ttl  INT           NOT NULL DEFAULT 3600,
  is_default        BOOLEAN       NOT NULL DEFAULT FALSE,
  created_at        TIMESTAMPTZ   NOT NULL DEFAULT NOW()
);

-- Only one default allowed
CREATE UNIQUE INDEX idx_api_resources_default ON api_resources(is_default) WHERE is_default = TRUE;

-- ── Scopes (Permissions) ─────────────────────────────────────
CREATE TABLE scopes (
  id          VARCHAR(21)  PRIMARY KEY,
  resource_id VARCHAR(21)  NOT NULL REFERENCES api_resources(id) ON DELETE CASCADE,
  name        VARCHAR(256) NOT NULL,
  description TEXT,
  created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  UNIQUE(resource_id, name)
);

-- ── Roles ────────────────────────────────────────────────────
CREATE TABLE roles (
  id          VARCHAR(21)  PRIMARY KEY,
  name        VARCHAR(256) NOT NULL UNIQUE,
  description TEXT,
  type        VARCHAR(32)  NOT NULL DEFAULT 'User'
              CHECK (type IN ('User','MachineToMachine')),
  is_default  BOOLEAN      NOT NULL DEFAULT FALSE,
  created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE TABLE role_scopes (
  role_id    VARCHAR(21)  NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  scope_id   VARCHAR(21)  NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  PRIMARY KEY (role_id, scope_id)
);

CREATE TABLE user_roles (
  user_id    VARCHAR(21)  NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role_id    VARCHAR(21)  NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  PRIMARY KEY (user_id, role_id)
);

-- ── Organizations ─────────────────────────────────────────────
CREATE TABLE organizations (
  id          VARCHAR(21)  PRIMARY KEY,
  name        VARCHAR(256) NOT NULL,
  description TEXT,
  custom_data JSONB        NOT NULL DEFAULT '{}',
  mfa_policy  VARCHAR(16)  NOT NULL DEFAULT 'optional'
              CHECK (mfa_policy IN ('optional','mandatory','adaptive')),
  require_mfa BOOLEAN      NOT NULL DEFAULT FALSE,
  created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  updated_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE TABLE organization_roles (
  id              VARCHAR(21)  PRIMARY KEY,
  organization_id VARCHAR(21)  NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  name            VARCHAR(256) NOT NULL,
  description     TEXT,
  type            VARCHAR(32)  NOT NULL DEFAULT 'User'
                  CHECK (type IN ('User','MachineToMachine')),
  created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  UNIQUE(organization_id, name)
);

CREATE TABLE organization_members (
  organization_id VARCHAR(21)  NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id         VARCHAR(21)  NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  PRIMARY KEY (organization_id, user_id)
);

CREATE TABLE organization_member_roles (
  organization_id VARCHAR(21)  NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id         VARCHAR(21)  NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role_id         VARCHAR(21)  NOT NULL REFERENCES organization_roles(id) ON DELETE CASCADE,
  created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  PRIMARY KEY (organization_id, user_id, role_id)
);

CREATE TABLE organization_scopes (
  id          VARCHAR(21)  PRIMARY KEY,
  name        VARCHAR(256) NOT NULL UNIQUE,
  description TEXT,
  created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE TABLE organization_role_scopes (
  organization_role_id VARCHAR(21)  NOT NULL REFERENCES organization_roles(id) ON DELETE CASCADE,
  scope_id             VARCHAR(21)  NOT NULL REFERENCES organization_scopes(id) ON DELETE CASCADE,
  created_at           TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  PRIMARY KEY (organization_role_id, scope_id)
);

-- ── MFA Factors ───────────────────────────────────────────────
CREATE TABLE mfa_factors (
  id                      VARCHAR(21)  PRIMARY KEY,
  user_id                 VARCHAR(21)  NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  type                    VARCHAR(16)  NOT NULL
                          CHECK (type IN ('Totp','WebAuthn','BackupCode')),
  created_at              TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  updated_at              TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  -- TOTP
  totp_secret             TEXT,              -- AES-256-GCM encrypted base32 secret
  -- WebAuthn
  webauthn_credential_id  TEXT,              -- base64url
  webauthn_public_key     TEXT,              -- COSE key, base64
  webauthn_counter        BIGINT,
  webauthn_transports     TEXT[],
  webauthn_aaguid         VARCHAR(36),
  -- BackupCode (array of Argon2id hashed codes)
  backup_codes            TEXT[]
);

CREATE INDEX idx_mfa_factors_user ON mfa_factors(user_id);
-- Enforce one TOTP per user
CREATE UNIQUE INDEX idx_mfa_factors_totp ON mfa_factors(user_id) WHERE type = 'Totp';

-- ── Verification Records ─────────────────────────────────────
CREATE TABLE verification_records (
  id           VARCHAR(21)  PRIMARY KEY,
  user_id      VARCHAR(21)  REFERENCES users(id) ON DELETE SET NULL,
  type         VARCHAR(32)  NOT NULL,
  status       VARCHAR(16)  NOT NULL DEFAULT 'pending'
               CHECK (status IN ('pending','verified','expired')),
  identifier   VARCHAR(256),
  created_at   TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  expires_at   TIMESTAMPTZ  NOT NULL,
  verified_at  TIMESTAMPTZ
);

CREATE INDEX idx_verification_records_user   ON verification_records(user_id);
CREATE INDEX idx_verification_records_expires ON verification_records(expires_at);

-- ── Sign-in Experience ────────────────────────────────────────
CREATE TABLE sign_in_experience (
  id           VARCHAR(16)  PRIMARY KEY DEFAULT 'default',
  color        JSONB        NOT NULL DEFAULT '{"primaryColor":"#6139F5","isDarkModeEnabled":false,"darkPrimaryColor":"#7958FF"}',
  branding     JSONB        NOT NULL DEFAULT '{}',
  language_info JSONB       NOT NULL DEFAULT '{"autoDetect":true,"fallbackLanguage":"en"}',
  terms_of_use_url TEXT,
  privacy_policy_url TEXT,
  sign_in      JSONB        NOT NULL DEFAULT '{"methods":[]}',
  sign_up      JSONB        NOT NULL DEFAULT '{"identifiers":["email"],"password":true,"verify":true}',
  social_sign_in_connector_targets TEXT[] NOT NULL DEFAULT '{}',
  mfa          JSONB        NOT NULL DEFAULT '{"factors":["Totp","WebAuthn","BackupCode"],"policy":"optional"}',
  password_policy JSONB     NOT NULL DEFAULT '{"minLength":8,"minCharacterTypes":2,"rejectUserInfo":true,"rejectCommonPasswords":true}'
);

INSERT INTO sign_in_experience (id) VALUES ('default') ON CONFLICT DO NOTHING;

-- ── Connectors ───────────────────────────────────────────────
CREATE TABLE connectors (
  id           VARCHAR(21)  PRIMARY KEY,
  connector_id VARCHAR(128) NOT NULL,
  name         VARCHAR(256) NOT NULL,
  description  TEXT,
  type         VARCHAR(16)  NOT NULL CHECK (type IN ('Social','Email','Sms')),
  config       JSONB        NOT NULL DEFAULT '{}',  -- encrypted config
  metadata     JSONB        NOT NULL DEFAULT '{}',
  sync_profile BOOLEAN      NOT NULL DEFAULT FALSE,
  created_at   TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

-- ── Audit Logs ───────────────────────────────────────────────
CREATE TABLE audit_logs (
  id             VARCHAR(21)  PRIMARY KEY,
  interaction_id VARCHAR(21),
  key            VARCHAR(256) NOT NULL,
  payload        JSONB        NOT NULL DEFAULT '{}',
  created_at     TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  user_id        VARCHAR(21)  REFERENCES users(id) ON DELETE SET NULL,
  application_id VARCHAR(21)  REFERENCES applications(id) ON DELETE SET NULL,
  session_id     VARCHAR(64),
  ip             INET,
  user_agent     TEXT,
  result         VARCHAR(16)  NOT NULL DEFAULT 'Success'
                 CHECK (result IN ('Success','Error'))
);

CREATE INDEX idx_audit_logs_user    ON audit_logs(user_id);
CREATE INDEX idx_audit_logs_key     ON audit_logs(key);
CREATE INDEX idx_audit_logs_created ON audit_logs(created_at DESC);
-- Auto-partition or purge after 90 days via scheduled job

-- ── Seed: system roles & scopes ──────────────────────────────
-- Management API resource
INSERT INTO api_resources (id, name, indicator, is_default)
VALUES ('management-api', 'SecureAuth Management API', 'https://api.secureauth.internal', FALSE);

-- System scopes
INSERT INTO scopes (id, resource_id, name, description) VALUES
  ('sc-read-users',   'management-api', 'read:users',         'Read user data'),
  ('sc-manage-users', 'management-api', 'manage:users',       'Create/update/delete users'),
  ('sc-read-roles',   'management-api', 'read:roles',         'Read roles and permissions'),
  ('sc-manage-roles', 'management-api', 'manage:roles',       'Manage roles and permissions'),
  ('sc-read-logs',    'management-api', 'read:logs',          'Read audit logs'),
  ('sc-manage-orgs',  'management-api', 'manage:organizations','Manage organizations');

-- System roles
INSERT INTO roles (id, name, description, type, is_default) VALUES
  ('role-admin',     'admin',     'Full access to all resources',       'User', FALSE),
  ('role-developer', 'developer', 'Developer access — APIs and logs',   'User', FALSE),
  ('role-viewer',    'viewer',    'Read-only access',                   'User', TRUE);

-- Role-scope bindings
INSERT INTO role_scopes (role_id, scope_id) VALUES
  ('role-admin',     'sc-read-users'),
  ('role-admin',     'sc-manage-users'),
  ('role-admin',     'sc-read-roles'),
  ('role-admin',     'sc-manage-roles'),
  ('role-admin',     'sc-read-logs'),
  ('role-admin',     'sc-manage-orgs'),
  ('role-developer', 'sc-read-users'),
  ('role-developer', 'sc-read-roles'),
  ('role-developer', 'sc-read-logs'),
  ('role-viewer',    'sc-read-users'),
  ('role-viewer',    'sc-read-roles');

-- ── OIDC Grants (node-oidc-provider adapter) ─────────────────
CREATE TABLE IF NOT EXISTS oidc_grants (
  id         TEXT         PRIMARY KEY,
  type       VARCHAR(64)  NOT NULL,
  payload    JSONB        NOT NULL DEFAULT '{}',
  expires_at TIMESTAMPTZ  NOT NULL,
  consumed   BOOLEAN      NOT NULL DEFAULT FALSE
);

CREATE INDEX IF NOT EXISTS idx_oidc_grants_expires ON oidc_grants(expires_at);
CREATE INDEX IF NOT EXISTS idx_oidc_grants_type    ON oidc_grants(type);
-- Cleanup job: DELETE FROM oidc_grants WHERE expires_at < NOW();

-- ── Verification Codes (email/SMS OTP) ───────────────────────
CREATE TABLE IF NOT EXISTS verification_codes (
  id          VARCHAR(21)  PRIMARY KEY,
  user_id     VARCHAR(21)  REFERENCES users(id) ON DELETE CASCADE,
  identifier  VARCHAR(256) NOT NULL,  -- email or phone
  type        VARCHAR(16)  NOT NULL CHECK (type IN ('Email','Sms')),
  code        VARCHAR(10)  NOT NULL,  -- 6-digit OTP (hashed)
  attempts    INT          NOT NULL DEFAULT 0,
  max_attempts INT         NOT NULL DEFAULT 5,
  created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  expires_at  TIMESTAMPTZ  NOT NULL,
  verified_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_verification_codes_identifier ON verification_codes(identifier);
CREATE INDEX IF NOT EXISTS idx_verification_codes_expires    ON verification_codes(expires_at);

-- ── Sign-in Sessions (interaction state) ────────────────────
CREATE TABLE IF NOT EXISTS sign_in_sessions (
  id              VARCHAR(21)   PRIMARY KEY,
  interaction_uid VARCHAR(64)   NOT NULL UNIQUE,
  user_id         VARCHAR(21)   REFERENCES users(id) ON DELETE SET NULL,
  application_id  VARCHAR(21)   REFERENCES applications(id) ON DELETE SET NULL,
  state           JSONB         NOT NULL DEFAULT '{}',
  verified_factors TEXT[]       NOT NULL DEFAULT '{}',
  ip              INET,
  user_agent      TEXT,
  created_at      TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
  expires_at      TIMESTAMPTZ   NOT NULL,
  completed_at    TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_sign_in_sessions_uid     ON sign_in_sessions(interaction_uid);
CREATE INDEX IF NOT EXISTS idx_sign_in_sessions_expires ON sign_in_sessions(expires_at);


-- ── SecureAuth admin device authentication ───────────────────
CREATE TABLE IF NOT EXISTS admin_devices (
  id           VARCHAR(21) PRIMARY KEY,
  device_hash  VARCHAR(64) NOT NULL UNIQUE,
  label        VARCHAR(256),
  created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  revoked_at   TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS admin_otp_challenges (
  id           VARCHAR(21) PRIMARY KEY,
  device_hash  VARCHAR(64) NOT NULL,
  code_hash    VARCHAR(64) NOT NULL,
  attempts     INT NOT NULL DEFAULT 0,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at   TIMESTAMPTZ NOT NULL,
  consumed_at  TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_admin_otp_device ON admin_otp_challenges(device_hash, created_at DESC);

CREATE TABLE IF NOT EXISTS admin_sessions (
  id           VARCHAR(21) PRIMARY KEY,
  token_hash   VARCHAR(64) NOT NULL UNIQUE,
  device_hash  VARCHAR(64) NOT NULL,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at   TIMESTAMPTZ NOT NULL,
  revoked_at   TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_token ON admin_sessions(token_hash);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_expiry ON admin_sessions(expires_at);


-- ── USB Hardware Tokens ───────────────────────────────────────
-- Stores both FIDO2/U2F keys (via WebAuthn) and symmetric USB encryption keys.
CREATE TABLE IF NOT EXISTS usb_tokens (
  id              VARCHAR(21)  PRIMARY KEY,
  user_id         VARCHAR(21)  NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_type      VARCHAR(16)  NOT NULL CHECK (token_type IN ('fido2','symmetric')),
  label           VARCHAR(256),
  -- fido2: references mfa_factors.webauthn_credential_id
  webauthn_factor_id VARCHAR(21) REFERENCES mfa_factors(id) ON DELETE SET NULL,
  -- symmetric: SHA-256(raw_aes_key) — raw key stored only on USB drive
  key_hash        VARCHAR(64)  UNIQUE,
  usb_vendor_id   VARCHAR(8),  -- e.g. '1050' (Yubico)
  usb_product_id  VARCHAR(8),  -- e.g. '0407' (YubiKey 5 NFC)
  aaguid          VARCHAR(36),
  transports      TEXT[]       NOT NULL DEFAULT '{"usb"}',
  created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  last_used_at    TIMESTAMPTZ,
  revoked_at      TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_usb_tokens_user   ON usb_tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_usb_tokens_hash   ON usb_tokens(key_hash) WHERE key_hash IS NOT NULL;

-- ── Device Biometric Keys ─────────────────────────────────────
-- Stores the ECDSA P-256 public key for each enrolled biometric device.
-- The private key never leaves the device's TEE / Secure Enclave.
CREATE TABLE IF NOT EXISTS device_keys (
  id                   VARCHAR(21)  PRIMARY KEY,
  user_id              VARCHAR(21)  NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id            VARCHAR(128) NOT NULL,
  device_name          VARCHAR(256),
  platform             VARCHAR(16)  NOT NULL
                       CHECK (platform IN ('android','ios','windows','linux','macos')),
  algorithm            VARCHAR(8)   NOT NULL DEFAULT 'ES256'
                       CHECK (algorithm IN ('ES256','RS256')),
  public_key_spki_b64  TEXT         NOT NULL,  -- SPKI base64 of ECDSA P-256 public key
  attestation          JSONB,                   -- optional platform attestation statement
  enrolled_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  last_used_at         TIMESTAMPTZ,
  revoked_at           TIMESTAMPTZ,
  UNIQUE(user_id, device_id)
);

CREATE INDEX IF NOT EXISTS idx_device_keys_user   ON device_keys(user_id);
CREATE INDEX IF NOT EXISTS idx_device_keys_device ON device_keys(device_id);

-- ── Offline Admin Sessions ────────────────────────────────────
-- Records offline admin authentications for later sync to server audit log.
CREATE TABLE IF NOT EXISTS offline_sessions (
  id            VARCHAR(36)  PRIMARY KEY DEFAULT gen_random_uuid()::text,
  admin_user_id VARCHAR(21)  NOT NULL,
  device_id     VARCHAR(128) NOT NULL,
  auth_method   VARCHAR(16)  NOT NULL
                CHECK (auth_method IN ('biometric','usb_key','totp')),
  token_hash    VARCHAR(64)  NOT NULL,  -- SHA-256 of the issued offline JWT
  issued_at     TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  expires_at    TIMESTAMPTZ  NOT NULL,
  revoked_at    TIMESTAMPTZ,
  synced_at     TIMESTAMPTZ,            -- NULL until synced to server
  actions       JSONB        NOT NULL DEFAULT '[]'  -- array of offline audit entries
);

CREATE INDEX IF NOT EXISTS idx_offline_sessions_admin  ON offline_sessions(admin_user_id);
CREATE INDEX IF NOT EXISTS idx_offline_sessions_device ON offline_sessions(device_id);
CREATE INDEX IF NOT EXISTS idx_offline_sessions_sync   ON offline_sessions(synced_at) WHERE synced_at IS NULL;

-- ── Trusted User Devices (admin / superadmin device approval gate) ──
-- A user device may only complete sign-in after an admin/superadmin has
-- approved it via one of the available methods (push / totp / email_otp / webauthn).
CREATE TABLE IF NOT EXISTS trusted_devices (
  id             VARCHAR(21)  PRIMARY KEY,
  user_id       VARCHAR(21)  NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id     VARCHAR(128) NOT NULL,
  device_label  VARCHAR(256),
  approval_method VARCHAR(16) NOT NULL DEFAULT 'none'
                 CHECK (approval_method IN ('push','totp','email_otp','webauthn','none')),
  approved_by   VARCHAR(21)  REFERENCES users(id) ON DELETE SET NULL,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_seen_at  TIMESTAMPTZ,
  revoked_at    TIMESTAMPTZ,
  UNIQUE(user_id, device_id)
);

CREATE INDEX IF NOT EXISTS idx_trusted_devices_user ON trusted_devices(user_id, device_id);

-- ── Idempotent offline sync (Idempotency-Key header + per-entry dedupe) ──
-- offline_sync_receipts: one row per Idempotency-Key so a retried offline queue
--   batch is acknowledged once and never re-processed.
-- offline_sync_entries: one row per logical offline entry so the append-only,
--   hash-chained ledger can never receive the same entry twice.
CREATE TABLE IF NOT EXISTS offline_sync_receipts (
  idempotency_key VARCHAR(255) PRIMARY KEY,
  entry_count     INTEGER      NOT NULL DEFAULT 0,
  created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS offline_sync_entries (
  entry_id   VARCHAR(128) PRIMARY KEY,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ── MFA factors extended: add USB and Biometric types ─────────
-- ALTER only needed on existing installs where type CHECK doesn't include new values
DO $$ BEGIN
  IF EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_name='mfa_factors' AND column_name='type'
  ) THEN
    ALTER TABLE mfa_factors DROP CONSTRAINT IF EXISTS mfa_factors_type_check;
    ALTER TABLE mfa_factors ADD CONSTRAINT mfa_factors_type_check
      CHECK (type IN ('Totp','WebAuthn','BackupCode','UsbToken','Biometric'));
  END IF;
END $$;

-- ── Update sign_in_experience MFA factors list ────────────────
UPDATE sign_in_experience
SET mfa = mfa || '{"factors":["Totp","WebAuthn","BackupCode","UsbToken","Biometric"]}'::jsonb
WHERE id = 'default'
  AND NOT mfa->'factors' @> '"UsbToken"';

-- ── Zero-trust offline signing keys ───────────────────────────
-- One row per device-held ECDSA P-256 public key registered at the
-- login handshake (POST /api/signing-keys). /api/audit/sync verifies
-- every queued entry's ECDSA signature against the key whose id is
-- entry.publicKeyId BEFORE any ledger append — an unregistered key,
-- a mismatched public key, or a bad signature rejects the whole
-- batch with 403. The private half never leaves the device
-- (non-extractable in IndexedDB), so a stolen database row grants
-- nothing: it holds public keys only.
--   public_key_id   = lowercase hex of SHA-256(SPKI DER) — primary key
--   public_key_spki = base64 DER SubjectPublicKeyInfo (SPKI), the
--                     canonical key encoding verified against
--   owner_id        = admin/user id that registered the key
--   owner_kind      = which principal authenticated the handshake
--   registered_ip   = IP of the handshake (forensics)
CREATE TABLE IF NOT EXISTS admin_signing_keys (
  public_key_id   VARCHAR(128) PRIMARY KEY,
  public_key_spki TEXT         NOT NULL,
  owner_id        VARCHAR(64),
  owner_kind      VARCHAR(32),
  registered_ip   VARCHAR(64),
  created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  last_seen_at    TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  revoked_at      TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_admin_signing_keys_owner ON admin_signing_keys(owner_id);

-- ── Sign-up invite tokens (admin-generated account links) ─────
-- Only the SHA-256 hash of a raw token is stored. The raw token appears once
-- in the generated URL and is never persisted server-side.
CREATE TABLE IF NOT EXISTS signup_invites (
  id           VARCHAR(21)  PRIMARY KEY,
  token_hash   VARCHAR(64)  NOT NULL UNIQUE,
  role         VARCHAR(64)  NOT NULL DEFAULT 'user',
  email_hint   VARCHAR(256),
  created_by   VARCHAR(64),
  max_uses     INTEGER      NOT NULL DEFAULT 1,
  uses         INTEGER      NOT NULL DEFAULT 0,
  expires_at   TIMESTAMPTZ  NOT NULL,
  revoked_at   TIMESTAMPTZ,
  created_at   TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_signup_invites_hash ON signup_invites(token_hash);
CREATE INDEX IF NOT EXISTS idx_signup_invites_expiry ON signup_invites(expires_at);

-- ── Device setup / claim tokens (native first-run activation) ─
-- Random token generated by the installed app; the hosted core binds it to an
-- authenticated sign-in session when the user completes /app/auth?setup=...
CREATE TABLE IF NOT EXISTS device_setups (
  id           VARCHAR(21)  PRIMARY KEY,
  token_hash   VARCHAR(64)  NOT NULL UNIQUE,
  user_id      VARCHAR(64),
  device_label VARCHAR(256),
  claimed_at   TIMESTAMPTZ,
  expires_at   TIMESTAMPTZ  NOT NULL,
  created_at   TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_device_setups_hash ON device_setups(token_hash);
CREATE INDEX IF NOT EXISTS idx_device_setups_expiry ON device_setups(expires_at);

-- The UI role model is superadmin / admin / user. Ensure 'user' exists so the
-- invite-assigned role can be linked in user_roles (FK -> roles.id).
INSERT INTO roles (id, name, description, type, is_default)
VALUES ('role-user', 'user', 'Standard user access', 'User', FALSE)
ON CONFLICT (name) DO NOTHING;

-- Admin sessions must remember who created them so invite endpoints can
-- enforce role restrictions (a plain admin may not create a superadmin).
ALTER TABLE admin_sessions ADD COLUMN IF NOT EXISTS user_id VARCHAR(64);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_user ON admin_sessions(user_id);

-- ── Remote superadmin-approval unlock requests ───────────────
-- Every lock / sleep / suspend / restart requires a fresh, one-time code
-- issued by a superadmin from a DIFFERENT device and network. Only hashes of
-- the code are stored. No trusted-device bypass survives a restart.
CREATE TABLE IF NOT EXISTS unlock_requests (
  id              VARCHAR(21)  PRIMARY KEY,
  user_id         VARCHAR(64)  NOT NULL,
  device_id       VARCHAR(128),
  device_fp       VARCHAR(64),
  device_label    VARCHAR(256),
  source_ip       VARCHAR(64),
  status          VARCHAR(16)  NOT NULL DEFAULT 'pending'
                  CHECK (status IN ('pending','approved','rejected','redeemed','expired')),
  code_hash       VARCHAR(64),
  code_expires_at TIMESTAMPTZ,
  attempts        INTEGER      NOT NULL DEFAULT 0,
  approved_by     VARCHAR(64),
  approved_at     TIMESTAMPTZ,
  expires_at      TIMESTAMPTZ  NOT NULL,
  created_at      TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_unlock_requests_status ON unlock_requests(status, created_at);
CREATE INDEX IF NOT EXISTS idx_unlock_requests_user ON unlock_requests(user_id, created_at);

-- ── Zero-knowledge / Watchtower hardening ───────────────────────────────────
-- Idempotent: safe to re-run through `npm run db:migrate` on an existing DB.

-- 1. Persistent lockout. The in-memory counters in middleware/security.ts reset
--    on restart; these columns make a brute-force lock survive one.
ALTER TABLE users ADD COLUMN IF NOT EXISTS locked_until TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS failed_auth_count INTEGER NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_users_locked_until ON users(locked_until) WHERE locked_until IS NOT NULL;

-- 2. Watchtower must be append-only. A trigger is used rather than GRANT because
--    the application connects as the table owner, for whom REVOKE is a no-op.
CREATE OR REPLACE FUNCTION security_events_append_only() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'security_events is append-only (attempted %)', TG_OP;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS security_events_no_rewrite ON security_events;
CREATE TRIGGER security_events_no_rewrite
  BEFORE UPDATE OR DELETE ON security_events
  FOR EACH ROW EXECUTE FUNCTION security_events_append_only();

DROP TRIGGER IF EXISTS security_events_no_truncate ON security_events;
CREATE TRIGGER security_events_no_truncate
  BEFORE TRUNCATE ON security_events
  FOR EACH STATEMENT EXECUTE FUNCTION security_events_append_only();

-- 3. Device trust. A row is only an enrolled public key plus a fingerprint;
--    the private half never leaves the platform keystore.
CREATE TABLE IF NOT EXISTS device_registrations (
  id                  VARCHAR(21)  PRIMARY KEY,
  user_id             VARCHAR(21)  NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id           VARCHAR(128) NOT NULL,
  device_label        VARCHAR(256),
  platform            VARCHAR(16)  NOT NULL
                      CHECK (platform IN ('android','ios','windows','linux','macos','web')),
  public_key_spki_b64 TEXT         NOT NULL,
  device_hash         VARCHAR(64)  NOT NULL,
  status              VARCHAR(16)  NOT NULL DEFAULT 'pending'
                      CHECK (status IN ('pending','approved','rejected','revoked')),
  mfa_method          VARCHAR(32),
  approved_by         VARCHAR(64),
  approved_at         TIMESTAMPTZ,
  created_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
  revoked_at          TIMESTAMPTZ,
  UNIQUE(user_id, device_id)
);
CREATE INDEX IF NOT EXISTS idx_device_registrations_status
  ON device_registrations(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_device_registrations_user
  ON device_registrations(user_id, status);

-- 4. Lookups used on every auth and recovery request.
CREATE INDEX IF NOT EXISTS idx_security_events_at    ON security_events(at DESC);
CREATE INDEX IF NOT EXISTS idx_security_events_actor ON security_events(actor, at DESC);
CREATE INDEX IF NOT EXISTS idx_emergency_kits_user   ON emergency_kits(user_id, is_active);
CREATE INDEX IF NOT EXISTS idx_emergency_codes_kit   ON emergency_kit_codes(kit_id) WHERE used_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_agent_tokens_expiry   ON agent_tokens(expires_at);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_user   ON admin_sessions(user_id, expires_at) WHERE revoked_at IS NULL;
