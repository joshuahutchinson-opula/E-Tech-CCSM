-- Item A: every installed device from EEST reaches CAMS. In EEST a door isn't
-- a device: its reader, lock, controller and other door hardware are, and
-- each fills in its door's record here. doors.eest_door_id is EEST's door;
-- eest_door_parts says which EEST devices fill which doors (a controller can
-- serve several), so removing one in EEST flags those doors for review.
-- doors.mac_address is the door controller's MAC. The server runs these same
-- statements automatically on startup once the database connects, so
-- applying this file by hand (e.g.
-- `psql "$DATABASE_URL" -f migrations/020_eest_door_parts.sql`) is optional.
-- Safe to re-run.

ALTER TABLE doors ADD COLUMN IF NOT EXISTS eest_door_id TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS doors_eest_door_id_key ON doors (eest_door_id) WHERE eest_door_id IS NOT NULL;
ALTER TABLE doors ADD COLUMN IF NOT EXISTS mac_address TEXT;
CREATE TABLE IF NOT EXISTS eest_door_parts (
  eest_device_id TEXT NOT NULL,
  door_id INTEGER NOT NULL REFERENCES doors(id) ON DELETE CASCADE,
  part TEXT NOT NULL,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (eest_device_id, door_id)
);
CREATE INDEX IF NOT EXISTS idx_eest_door_parts_door ON eest_door_parts (door_id);
