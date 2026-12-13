-- seal_sessions: an index on expires_at for the gauge's count, the active
-- list and the purge of expired sessions, which compare it as text in
-- byte order (COLLATE "C"; the value is chrono's RFC 3339 in UTC, see
-- `session_expiry_text`). The column stays TEXT: changing its type while
-- members roll one at a time would fail the writes of gateways still on
-- the previous image, which bind text.
CREATE INDEX IF NOT EXISTS seal_sessions_expires_at_idx
  ON seal_sessions (expires_at COLLATE "C");
