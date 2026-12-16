-- FEAT-008: names for client users. first_name / last_name on users, and the
-- name an invite was sent with (shown pre-filled on the accept-invite page).
-- The server runs these same statements automatically on startup once the
-- database connects; safe to run more than once.
ALTER TABLE users ADD COLUMN IF NOT EXISTS first_name TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS last_name TEXT;
ALTER TABLE invites ADD COLUMN IF NOT EXISTS first_name TEXT;
ALTER TABLE invites ADD COLUMN IF NOT EXISTS last_name TEXT;
