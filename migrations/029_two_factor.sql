-- FEAT-013: two-factor sign-in for client accounts. Also run on startup by server.js. Safe to rerun.
-- Codes are stored only as keyed hashes and authenticator secrets only encrypted.
ALTER TABLE users ADD COLUMN IF NOT EXISTS twofa_method TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS twofa_secret_enc TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS twofa_pending_enc TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS twofa_recovery JSONB;
ALTER TABLE users ADD COLUMN IF NOT EXISTS twofa_trust_epoch INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN IF NOT EXISTS twofa_set_at TIMESTAMP;
ALTER TABLE users ADD COLUMN IF NOT EXISTS twofa_last_step BIGINT;
ALTER TABLE clients ADD COLUMN IF NOT EXISTS require_2fa_users BOOLEAN NOT NULL DEFAULT false;
CREATE TABLE IF NOT EXISTS twofa_challenges (
  id SERIAL PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  purpose TEXT NOT NULL,
  method TEXT NOT NULL,
  code_hash TEXT,
  code_expires_at TIMESTAMP,
  attempts INTEGER NOT NULL DEFAULT 0,
  sends INTEGER NOT NULL DEFAULT 0,
  expires_at TIMESTAMP NOT NULL,
  used_at TIMESTAMP,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS twofa_challenges_user_idx ON twofa_challenges (user_id);
