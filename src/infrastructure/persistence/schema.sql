CREATE TABLE IF NOT EXISTS api_specs (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  base_url TEXT NOT NULL,
  source_url TEXT,
  raw_spec TEXT NOT NULL,
  operations TEXT NOT NULL,
  credential_path TEXT NOT NULL,
  created_at TEXT NOT NULL,
  tenant_id TEXT
);

CREATE TABLE IF NOT EXISTS workflows (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL,
  input_schema TEXT NOT NULL,
  api_spec_id TEXT NOT NULL,
  steps TEXT NOT NULL,
  created_at TEXT NOT NULL,
  tenant_id TEXT
);

CREATE TABLE IF NOT EXISTS cli_tools (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  description TEXT NOT NULL,
  docker_image TEXT NOT NULL,
  allowed_subcommands TEXT NOT NULL,
  require_semantic_judge INTEGER NOT NULL,
  default_timeout_seconds INTEGER NOT NULL,
  registry_credential_path TEXT,
  credential TEXT,
  egress_hosts TEXT NOT NULL DEFAULT '[]',
  tenant_id TEXT
);

CREATE TABLE IF NOT EXISTS seal_sessions (
  execution_id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL,
  security_context TEXT NOT NULL,
  public_key_b64 TEXT NOT NULL,
  security_token TEXT NOT NULL,
  session_status TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  allowed_tool_patterns TEXT NOT NULL,
  tenant_id TEXT,
  volumes TEXT
);

CREATE INDEX IF NOT EXISTS seal_sessions_expires_at_idx ON seal_sessions (expires_at);

CREATE TABLE IF NOT EXISTS security_contexts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  capabilities TEXT NOT NULL,
  deny_list TEXT NOT NULL DEFAULT '[]',
  description TEXT NOT NULL DEFAULT '',
  tenant_id TEXT,
  cli_egress TEXT NOT NULL DEFAULT '{"mode":"none"}',
  source TEXT NOT NULL DEFAULT 'api'
);

-- A name is unique within one tenant's rows, and among the global rows
-- (tenant_id IS NULL); never across tenants. As Postgres migration 0005.
CREATE UNIQUE INDEX IF NOT EXISTS api_specs_tenant_name_key ON api_specs (tenant_id, name) WHERE tenant_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS api_specs_global_name_key ON api_specs (name) WHERE tenant_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS workflows_tenant_name_key ON workflows (tenant_id, name) WHERE tenant_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS workflows_global_name_key ON workflows (name) WHERE tenant_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS cli_tools_tenant_name_key ON cli_tools (tenant_id, name) WHERE tenant_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS cli_tools_global_name_key ON cli_tools (name) WHERE tenant_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS security_contexts_tenant_name_key ON security_contexts (tenant_id, name) WHERE tenant_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS security_contexts_global_name_key ON security_contexts (name) WHERE tenant_id IS NULL;

CREATE TABLE IF NOT EXISTS seen_jtis (
  jti TEXT PRIMARY KEY,
  expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS gateway_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_type TEXT NOT NULL,
  payload TEXT NOT NULL,
  created_at TEXT NOT NULL
);
