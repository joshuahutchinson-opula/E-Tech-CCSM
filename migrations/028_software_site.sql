-- FEAT-012: software has a site (zone), like every other asset. Nullable; existing
-- software keeps no site. Also run on startup by server.js. Safe to rerun.
ALTER TABLE software ADD COLUMN IF NOT EXISTS zone TEXT;
