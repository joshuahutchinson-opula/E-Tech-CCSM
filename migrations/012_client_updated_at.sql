-- PUT /api/clients/:name sets clients.updated_at, but no earlier migration
-- created it, so editing a client failed with: column "updated_at" of
-- relation "clients" does not exist. The server runs this same statement
-- automatically on startup once the database connects, so applying this file
-- by hand (e.g. `psql "$DATABASE_URL" -f migrations/012_client_updated_at.sql`)
-- is optional. Safe to re-run.

ALTER TABLE clients ADD COLUMN IF NOT EXISTS updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP;
