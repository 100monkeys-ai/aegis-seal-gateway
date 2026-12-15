-- Every tenant names its registrations in its own namespace.
--
-- A spec, workflow, CLI tool or security context name was unique across all
-- tenants (api_specs.name and workflows.name UNIQUE; cli_tools and
-- security_contexts keyed by name). So a create under a name another tenant
-- held answered 409, leaking that the name exists, and one tenant could
-- squat a name another needed.
--
-- Now a name is unique within one tenant's rows (tenant_id, name), and among
-- the global rows (tenant_id IS NULL) by name. The same name may stand in
-- several tenants and in the global namespace at once; the gateway resolves
-- a name to the caller's tenant's own row, else the global one.
--
-- Forward only and lossless: no row is changed or removed. cli_tools and
-- security_contexts gain a surrogate primary key, since the name alone no
-- longer identifies a row.

-- The old single-column UNIQUE or PRIMARY KEY on name, whatever it is called.
DO $$
DECLARE
  target RECORD;
BEGIN
  FOR target IN
    SELECT c.conrelid::regclass AS tbl, c.conname
    FROM pg_constraint c
    JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = c.conkey[1]
    WHERE c.conrelid IN ('api_specs'::regclass, 'workflows'::regclass,
                         'cli_tools'::regclass, 'security_contexts'::regclass)
      AND c.contype IN ('u', 'p')
      AND array_length(c.conkey, 1) = 1
      AND a.attname = 'name'
  LOOP
    EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I', target.tbl, target.conname);
  END LOOP;
END
$$;

ALTER TABLE cli_tools ADD COLUMN IF NOT EXISTS id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY;
ALTER TABLE security_contexts ADD COLUMN IF NOT EXISTS id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY;

CREATE UNIQUE INDEX IF NOT EXISTS api_specs_tenant_name_key ON api_specs (tenant_id, name) WHERE tenant_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS api_specs_global_name_key ON api_specs (name) WHERE tenant_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS workflows_tenant_name_key ON workflows (tenant_id, name) WHERE tenant_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS workflows_global_name_key ON workflows (name) WHERE tenant_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS cli_tools_tenant_name_key ON cli_tools (tenant_id, name) WHERE tenant_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS cli_tools_global_name_key ON cli_tools (name) WHERE tenant_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS security_contexts_tenant_name_key ON security_contexts (tenant_id, name) WHERE tenant_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS security_contexts_global_name_key ON security_contexts (name) WHERE tenant_id IS NULL;
