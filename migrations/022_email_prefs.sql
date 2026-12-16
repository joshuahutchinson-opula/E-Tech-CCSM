-- FEAT-010: each client user's email choices (JSON of on/off per kind of
-- email). NULL means the defaults for their role. The server runs this same
-- statement automatically on startup; safe to run more than once.
ALTER TABLE users ADD COLUMN IF NOT EXISTS email_prefs JSONB;
