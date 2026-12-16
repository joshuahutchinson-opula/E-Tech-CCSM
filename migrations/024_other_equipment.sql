-- R1: the "Other equipment" asset tab. EEST devices with no CAMS asset type of
-- their own (UPS, intercoms, patch panels, racks, other) land here, grouped by
-- zone like every other tab. No status or service due. The server runs these
-- same statements on startup; safe to run more than once.
CREATE TABLE IF NOT EXISTS other_equipment (
  id SERIAL PRIMARY KEY,
  client_id INTEGER,
  name TEXT,
  zone TEXT,
  type TEXT,
  make TEXT,
  model TEXT,
  serial TEXT,
  ip_address TEXT,
  mac_address TEXT,
  warranty_expiry DATE,
  comments TEXT,
  eest_device_id TEXT,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX IF NOT EXISTS other_equipment_eest_device_id_key ON other_equipment (eest_device_id) WHERE eest_device_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS other_equipment_client_idx ON other_equipment (client_id);
