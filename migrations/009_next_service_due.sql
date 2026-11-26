-- Gives every physical asset table (cameras, doors, servers, storage, switches,
-- intrusion, stations, monitors; not software) a next_service_due date for
-- preventive maintenance, defaulting to today + 3 months. Clients can see it;
-- only staff can change it. In the run that creates the column, any existing
-- row left NULL is backfilled to today + 3 months. Because the backfill is tied
-- to creating the column and only fills NULLs, re-running never resets a date
-- already set (or one staff cleared since). The server runs these same
-- statements automatically on startup once the database connects, so applying
-- this file by hand (e.g.
-- `psql "$DATABASE_URL" -f migrations/009_next_service_due.sql`)
-- is optional. Safe to re-run: every statement is idempotent.

DO $$
DECLARE t TEXT;
BEGIN
  FOREACH t IN ARRAY ARRAY['cameras', 'doors', 'servers', 'storage', 'switches', 'intrusion', 'stations', 'monitors'] LOOP
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = t AND column_name = 'next_service_due') THEN
      EXECUTE format('ALTER TABLE %I ADD COLUMN IF NOT EXISTS next_service_due DATE DEFAULT (CURRENT_DATE + INTERVAL ''3 months'')::date', t);
      EXECUTE format('UPDATE %I SET next_service_due = (CURRENT_DATE + INTERVAL ''3 months'')::date WHERE next_service_due IS NULL', t);
    END IF;
  END LOOP;
END $$;
