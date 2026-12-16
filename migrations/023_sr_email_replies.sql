-- FEAT-009: replies to CAMS service request emails land in the SR's chat.
-- sr_email_threads: each SR email CAMS sent (its Graph conversationId and
-- internetMessageId) so replies can be matched. sr_email_inbound: each
-- incoming email handled once, with what happened to it. sr_messages.via_email
-- marks chat messages that came in by email. The server runs these same
-- statements on startup; safe to run more than once.
CREATE TABLE IF NOT EXISTS sr_email_threads (
  id SERIAL PRIMARY KEY,
  sr_id INTEGER NOT NULL,
  conversation_id TEXT,
  internet_message_id TEXT,
  sent_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS sr_email_threads_conv_idx ON sr_email_threads (conversation_id);
CREATE INDEX IF NOT EXISTS sr_email_threads_msg_idx ON sr_email_threads (internet_message_id);
CREATE TABLE IF NOT EXISTS sr_email_inbound (
  internet_message_id TEXT PRIMARY KEY,
  graph_id TEXT,
  sr_id INTEGER,
  outcome TEXT NOT NULL,
  detail TEXT,
  processed_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
ALTER TABLE sr_messages ADD COLUMN IF NOT EXISTS via_email BOOLEAN NOT NULL DEFAULT FALSE;
