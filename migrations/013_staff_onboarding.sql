-- Adds staff_onboarding: when an E-Tech staff member finished the walkthrough
-- in the dashboard ('dashboard') or the field app ('field'). Staff aren't in
-- the users table, so they're keyed by who signed in: 'ms:<email>' for
-- Microsoft sign-ins, 'admin:<username>' for the password admin, and
-- 'technician' for the shared technician login. No row means not done yet, so
-- every existing staff member sees the walkthrough once. The server runs this
-- same statement automatically on startup once the database connects, so
-- applying this file by hand (e.g.
-- `psql "$DATABASE_URL" -f migrations/013_staff_onboarding.sql`) is optional.
-- Safe to re-run.

CREATE TABLE IF NOT EXISTS staff_onboarding (
  staff_key TEXT NOT NULL,
  app TEXT NOT NULL CHECK (app IN ('dashboard', 'field')),
  completed_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (staff_key, app)
);
