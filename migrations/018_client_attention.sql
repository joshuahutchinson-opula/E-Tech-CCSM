-- FEAT-006: the client's answers to "Needs your attention" on the CAMS
-- client dashboard. One row per answer: kind visit (item_key
-- "<EEST task id>|<visit date>"), access ("<EEST project id>|<start date>"),
-- quote (the expiry group; detail.items lists the items) or maintenance (the
-- zone; detail.sr is the service request it created). Visit, access and
-- quote answers are also sent to EEST. The server runs these same statements
-- automatically on startup once the database connects, so applying this file
-- by hand (e.g. `psql "$DATABASE_URL" -f migrations/018_client_attention.sql`)
-- is optional. Safe to re-run.

CREATE TABLE IF NOT EXISTS client_attention_actions (
  id SERIAL PRIMARY KEY,
  client_id INTEGER NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('visit', 'access', 'quote', 'maintenance')),
  item_key TEXT NOT NULL,
  detail JSONB NOT NULL DEFAULT '{}',
  user_email TEXT,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_client_attention_actions ON client_attention_actions (client_id, kind, item_key);
