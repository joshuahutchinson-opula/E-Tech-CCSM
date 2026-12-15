-- EEST-015: a client's maintenance SLA, set in EEST and synced here with the
-- client (read-only in CAMS). While the SLA runs (no end date, or not yet
-- past it), sla_interval_months sets the client's maintenance interval:
-- Next Service Due for new devices, "Serviced today" and EEST maintenance
-- visits. Otherwise the interval is 3 months. The server runs these same
-- statements automatically on startup once the database connects, so
-- applying this file by hand (e.g.
-- `psql "$DATABASE_URL" -f migrations/016_client_sla.sql`) is optional.
-- Safe to re-run.

ALTER TABLE clients ADD COLUMN IF NOT EXISTS maintenance_sla BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE clients ADD COLUMN IF NOT EXISTS sla_start DATE;
ALTER TABLE clients ADD COLUMN IF NOT EXISTS sla_end DATE;
ALTER TABLE clients ADD COLUMN IF NOT EXISTS sla_interval_months INTEGER NOT NULL DEFAULT 3;
