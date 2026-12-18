-- FEAT-011: one "Time to schedule your next service" email per client per due date.
-- Also run on startup by server.js (CLIENT_SLA_SCHEMA). Safe to rerun.
CREATE TABLE IF NOT EXISTS service_nudges_sent (client_id INTEGER NOT NULL, due_date DATE NOT NULL, recipients TEXT, sent_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY (client_id, due_date));
