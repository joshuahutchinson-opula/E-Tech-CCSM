-- Camera login (username and password), stored as plain text. Only admins
-- can see or change it: the server removes both fields from camera responses
-- for every other role, and leaves them out of CSV exports and reports.
-- one_time_steps records startup steps that must only ever run once (the
-- server uses it for the one-time move of logins out of camera comments).
-- The server runs these same statements automatically on startup once the
-- database connects, so applying this file by hand (e.g.
-- `psql "$DATABASE_URL" -f migrations/010_camera_login.sql`)
-- is optional. Safe to re-run: every statement is idempotent.

ALTER TABLE cameras ADD COLUMN IF NOT EXISTS login_username TEXT DEFAULT '';
ALTER TABLE cameras ADD COLUMN IF NOT EXISTS login_password TEXT DEFAULT '';

CREATE TABLE IF NOT EXISTS one_time_steps (
  name TEXT PRIMARY KEY,
  ran_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
