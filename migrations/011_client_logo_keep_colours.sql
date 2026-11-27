-- Per-client option to keep the logo's own colours on the dark and jet-black
-- themes. When false (the default, and every existing client) the top-bar and
-- walkthrough logos are shown white on dark themes as before. The server runs
-- this same statement automatically on startup once the database connects, so
-- applying this file by hand (e.g.
-- `psql "$DATABASE_URL" -f migrations/011_client_logo_keep_colours.sql`)
-- is optional. Safe to re-run.

ALTER TABLE clients ADD COLUMN IF NOT EXISTS logo_keep_colours BOOLEAN DEFAULT false;
