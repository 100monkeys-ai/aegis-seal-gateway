-- A CLI tool's registration may name the secret its container runs with
-- (AEGIS ADR-167 D11.2): `{"TenantSecret": {"path", "field", "env"}}`, where
-- the secret is in the calling tenant's vault. The column holds where it
-- is, never a value.
--
-- Forward only: a new nullable column; no row changes.
ALTER TABLE cli_tools ADD COLUMN IF NOT EXISTS credential TEXT;
