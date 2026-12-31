-- The volumes a session's execution holds, the only ones its CLI tool calls
-- may mount (zaru ITEM-1795), as a JSON list. NULL until the orchestrator
-- names them, as for every session registered before this column: such a
-- session mounts none yet.
--
-- Forward only: a new column that may be empty; no row changes.
ALTER TABLE seal_sessions ADD COLUMN IF NOT EXISTS volumes TEXT;
