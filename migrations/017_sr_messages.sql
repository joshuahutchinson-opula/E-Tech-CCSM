-- FEAT-005: a small chat on every service request. Messages are plain
-- text, never edited or deleted. author_side is 'etech' (admins and
-- technicians) or 'client' (the client's own users). sr_message_reads holds
-- how far each reader has read, for unread badges; user_id is 'u<id>' for
-- client accounts and 'staff:<username>' for E-Tech staff. The server runs
-- these same statements automatically on startup once the database
-- connects, so applying this file by hand (e.g.
-- `psql "$DATABASE_URL" -f migrations/017_sr_messages.sql`) is optional.
-- Safe to re-run.

CREATE TABLE IF NOT EXISTS sr_messages (
  id SERIAL PRIMARY KEY,
  sr_id INTEGER NOT NULL REFERENCES service_requests(id) ON DELETE CASCADE,
  author_user_id TEXT,
  author_name TEXT NOT NULL,
  author_side TEXT NOT NULL CHECK (author_side IN ('etech', 'client')),
  body TEXT NOT NULL,
  asks_client BOOLEAN NOT NULL DEFAULT false,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_sr_messages_sr ON sr_messages (sr_id, id);

CREATE TABLE IF NOT EXISTS sr_message_reads (
  sr_id INTEGER NOT NULL REFERENCES service_requests(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL,
  last_read_id INTEGER NOT NULL DEFAULT 0,
  last_read_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (sr_id, user_id)
);
