-- INT-0 / INT-1: the EEST link. Each CAMS client stores the EEST client it
-- is (eest_client_id) and each zone the EEST site it is (eest_site_id).
-- eest_outbox queues CAMS's calls to EEST (new clients and zones, service
-- request changes) so they are retried when EEST can't be reached. The
-- server runs these same statements automatically on startup once the
-- database connects, so applying this file by hand (e.g.
-- `psql "$DATABASE_URL" -f migrations/014_eest_link.sql`) is optional.
-- Safe to re-run.

ALTER TABLE clients ADD COLUMN IF NOT EXISTS eest_client_id TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS clients_eest_client_id_key ON clients (eest_client_id) WHERE eest_client_id IS NOT NULL;
ALTER TABLE zones ADD COLUMN IF NOT EXISTS eest_site_id TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS zones_eest_site_id_key ON zones (eest_site_id) WHERE eest_site_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS eest_outbox (
  id SERIAL PRIMARY KEY,
  kind TEXT NOT NULL,
  ref TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'failed')),
  attempts INTEGER NOT NULL DEFAULT 0,
  last_error TEXT,
  last_error_at TIMESTAMP,
  next_try_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  sent_at TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS eest_outbox_pending_key ON eest_outbox (kind, ref) WHERE status = 'pending';
