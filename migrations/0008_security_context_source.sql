-- Whether a security context is the management API's (`api`) or declared in
-- the gateway's configuration (`config`, spec.security_contexts). The API
-- cannot create or change a context the configuration owns, and the gateway
-- removes a `config` context at startup once it is no longer declared.
--
-- Forward only: a new column whose default keeps every existing context the
-- API's, as it is today.
ALTER TABLE security_contexts ADD COLUMN IF NOT EXISTS source TEXT NOT NULL DEFAULT 'api';
