-- FEAT-014: the client admin's Activity page. Also run on startup by server.js. Safe to rerun.
-- Only the masked IP (e.g. 190.80.x.x) and a browser/device summary are kept, never the full IP.
CREATE TABLE IF NOT EXISTS activity_log (
  id SERIAL PRIMARY KEY,
  client_id INTEGER REFERENCES clients(id) ON DELETE CASCADE,
  username VARCHAR(100),
  action VARCHAR(50),
  detail TEXT,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
ALTER TABLE activity_log ADD COLUMN IF NOT EXISTS user_id INTEGER;
ALTER TABLE activity_log ADD COLUMN IF NOT EXISTS actor_kind TEXT;
ALTER TABLE activity_log ADD COLUMN IF NOT EXISTS category TEXT;
ALTER TABLE activity_log ADD COLUMN IF NOT EXISTS client_visible BOOLEAN;
ALTER TABLE activity_log ADD COLUMN IF NOT EXISTS ip_masked TEXT;
ALTER TABLE activity_log ADD COLUMN IF NOT EXISTS device TEXT;
CREATE INDEX IF NOT EXISTS activity_log_client_created_idx ON activity_log (client_id, created_at DESC);
-- Older entries are classified by server.js at startup (who logged them; no device or IP).
