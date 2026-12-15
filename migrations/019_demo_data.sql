-- FEAT-007: demo data for a client. Demo service requests (is_demo, SR
-- numbers DEMO-) never send emails, notifications or EEST syncs and never
-- count in staff figures, reports or exports. clients.portal_demo shows them,
-- and the client's EEST demo projects, in that client's portal. The server
-- runs these same statements automatically on startup once the database
-- connects, so applying this file by hand (e.g.
-- `psql "$DATABASE_URL" -f migrations/019_demo_data.sql`) is optional.
-- Safe to re-run.

ALTER TABLE service_requests ADD COLUMN IF NOT EXISTS is_demo BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE clients ADD COLUMN IF NOT EXISTS portal_demo BOOLEAN NOT NULL DEFAULT false;
