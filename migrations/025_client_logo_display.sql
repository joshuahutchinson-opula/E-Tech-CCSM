-- INT-7: client logos added once, shown right in both apps. Dark-theme
-- versions of the full logo and icon, how each logo shows per theme
-- (logo_display: { full: { light, dark }, icon: { light, dark } }, each
-- { mode: original | dark | invert | recolour | backing, color? }), and when
-- the logos last changed (the sync with EEST: latest change wins). The
-- one-time move runs only when logo_display is first added, so existing
-- clients look as before. The server runs these same statements on startup;
-- safe to run more than once.
ALTER TABLE clients ADD COLUMN IF NOT EXISTS logo_dark_url TEXT;
ALTER TABLE clients ADD COLUMN IF NOT EXISTS logo_full_dark_url TEXT;
ALTER TABLE clients ADD COLUMN IF NOT EXISTS logos_updated_at TIMESTAMPTZ;
ALTER TABLE clients ADD COLUMN IF NOT EXISTS logos_sent_eest BOOLEAN NOT NULL DEFAULT false;
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'clients' AND column_name = 'logo_display') THEN
    ALTER TABLE clients ADD COLUMN logo_display JSONB;
    UPDATE clients SET logo_display = jsonb_build_object(
      'full', jsonb_build_object('light', jsonb_build_object('mode', 'original'),
        'dark', CASE WHEN COALESCE(logo_keep_colours, false) THEN jsonb_build_object('mode', 'original') ELSE jsonb_build_object('mode', 'recolour', 'color', '#ffffff') END),
      'icon', jsonb_build_object('light', jsonb_build_object('mode', 'original'), 'dark', jsonb_build_object('mode', 'original')));
  END IF;
END $$;
