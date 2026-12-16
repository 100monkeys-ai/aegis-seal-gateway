-- A CLI tool declares the hosts its container reaches, and a security
-- context whether its calls' CLI tools may reach the network at all (AEGIS
-- ADR-167 D11.3). `egress_hosts` is a JSON array of host names;
-- `cli_egress` is a JSON object `{"mode": "none" | "open"}`, an object so
-- that a later allow-list mode joins it without reshaping the column.
--
-- Forward only: two new columns whose defaults keep every existing tool and
-- context as it was, with no network.
ALTER TABLE cli_tools ADD COLUMN IF NOT EXISTS egress_hosts TEXT NOT NULL DEFAULT '[]';
ALTER TABLE security_contexts ADD COLUMN IF NOT EXISTS cli_egress TEXT NOT NULL DEFAULT '{"mode":"none"}';
