-- INT-2: commissioned devices from EEST. Every asset table gets
-- eest_device_id, the EEST install device it came from, so sending a device
-- again updates it instead of adding it twice. eest_asset_sources keeps where
-- each came from (installed by, date, project; shown to staff only), the
-- values EEST sent last (camera passwords only as a hash), and when the
-- device was removed in EEST (flagged for review, never deleted). The server
-- runs these same statements automatically on startup once the database
-- connects, so applying this file by hand (e.g.
-- `psql "$DATABASE_URL" -f migrations/015_eest_devices.sql`) is optional.
-- Safe to re-run.

ALTER TABLE cameras ADD COLUMN IF NOT EXISTS eest_device_id TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS cameras_eest_device_id_key ON cameras (eest_device_id) WHERE eest_device_id IS NOT NULL;
ALTER TABLE doors ADD COLUMN IF NOT EXISTS eest_device_id TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS doors_eest_device_id_key ON doors (eest_device_id) WHERE eest_device_id IS NOT NULL;
ALTER TABLE servers ADD COLUMN IF NOT EXISTS eest_device_id TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS servers_eest_device_id_key ON servers (eest_device_id) WHERE eest_device_id IS NOT NULL;
ALTER TABLE switches ADD COLUMN IF NOT EXISTS eest_device_id TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS switches_eest_device_id_key ON switches (eest_device_id) WHERE eest_device_id IS NOT NULL;
ALTER TABLE software ADD COLUMN IF NOT EXISTS eest_device_id TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS software_eest_device_id_key ON software (eest_device_id) WHERE eest_device_id IS NOT NULL;
ALTER TABLE storage ADD COLUMN IF NOT EXISTS eest_device_id TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS storage_eest_device_id_key ON storage (eest_device_id) WHERE eest_device_id IS NOT NULL;
ALTER TABLE intrusion ADD COLUMN IF NOT EXISTS eest_device_id TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS intrusion_eest_device_id_key ON intrusion (eest_device_id) WHERE eest_device_id IS NOT NULL;
ALTER TABLE stations ADD COLUMN IF NOT EXISTS eest_device_id TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS stations_eest_device_id_key ON stations (eest_device_id) WHERE eest_device_id IS NOT NULL;
ALTER TABLE monitors ADD COLUMN IF NOT EXISTS eest_device_id TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS monitors_eest_device_id_key ON monitors (eest_device_id) WHERE eest_device_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS eest_asset_sources (
  asset_table TEXT NOT NULL,
  asset_id TEXT NOT NULL,
  eest_device_id TEXT,
  installed_by TEXT,
  installed_on DATE,
  project_id TEXT,
  project_name TEXT,
  project_url TEXT,
  serial TEXT,
  firmware TEXT,
  last_sent JSONB,
  removed_in_eest_at TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (asset_table, asset_id)
);
