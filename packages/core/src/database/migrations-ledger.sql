-- SecureAuth — Hash-Chained Ledger + Session Extensions
-- Run after base migrations.sql

-- ── Hash-Chained Ledger ──────────────────────────────────────
CREATE TABLE IF NOT EXISTS ledger_entries (
  id            VARCHAR(21)   PRIMARY KEY,
  seq           BIGSERIAL     NOT NULL UNIQUE,
  event_key     VARCHAR(256)  NOT NULL,
  payload_json  JSONB         NOT NULL DEFAULT '{}',
  user_id       VARCHAR(21),
  ip            INET,
  entry_hash    VARCHAR(64)   NOT NULL,    -- SHA-256
  prev_hash     VARCHAR(64)   NOT NULL,    -- SHA-256 of previous entry
  created_at    TIMESTAMPTZ   NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_ledger_seq    ON ledger_entries(seq);
CREATE INDEX IF NOT EXISTS idx_ledger_user   ON ledger_entries(user_id) WHERE user_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_ledger_event  ON ledger_entries(event_key);
CREATE INDEX IF NOT EXISTS idx_ledger_hash   ON ledger_entries(entry_hash);

-- Prevent tampering: only INSERT allowed, no UPDATE or DELETE
CREATE OR REPLACE RULE ledger_no_update AS ON UPDATE TO ledger_entries DO INSTEAD NOTHING;
CREATE OR REPLACE RULE ledger_no_delete AS ON DELETE TO ledger_entries DO INSTEAD NOTHING;

-- ── Extend mfa_factors type to include Hotp ───────────────────
ALTER TABLE mfa_factors DROP CONSTRAINT IF EXISTS mfa_factors_type_check;
ALTER TABLE mfa_factors ADD CONSTRAINT mfa_factors_type_check
  CHECK (type IN ('Totp','WebAuthn','BackupCode','UsbToken','Biometric','EmailOtp','SmsOtp','Hotp'));

-- ── Add hotp_counter column to mfa_factors ───────────────────
ALTER TABLE mfa_factors ADD COLUMN IF NOT EXISTS hotp_counter BIGINT DEFAULT 0;

-- ── Sign-in sessions: add last_seen_at ────────────────────────
ALTER TABLE sign_in_sessions ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMPTZ DEFAULT NOW();
ALTER TABLE sign_in_sessions ADD COLUMN IF NOT EXISTS is_online BOOLEAN DEFAULT FALSE;

-- ── Update sign_in_experience MFA factors ─────────────────────
UPDATE sign_in_experience
SET mfa = mfa || '{"factors":["Totp","WebAuthn","BackupCode","UsbToken","Biometric","EmailOtp","SmsOtp","Hotp"]}'::jsonb
WHERE id = 'default';
