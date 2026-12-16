-- INT-9: CAMS shows each client by its code (Operations Center's clients.code);
-- the client's full name, sent by Operations Center, is kept here for staff
-- only. The server runs this same statement on startup; safe to run more than
-- once.
ALTER TABLE clients ADD COLUMN IF NOT EXISTS full_name TEXT;
