-- FEAT-020: items a client user hid with × on Needs your attention / Needs from you, with the
-- item's version when they did (anything new changes it and the item shows again).
-- Also run on startup by server.js. Safe to rerun.
CREATE TABLE IF NOT EXISTS portal_dismissals (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  item_key TEXT NOT NULL,
  version TEXT NOT NULL DEFAULT '',
  dismissed_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (user_id, item_key)
);
