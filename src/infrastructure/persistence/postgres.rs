use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use sqlx::postgres::PgPoolOptions;
use sqlx::Row;
use uuid::Uuid;

use crate::domain::session_expiry_text;
use crate::domain::{
    ApiSpec, ApiSpecId, ApiSpecRepository, ApiSpecSummary, EphemeralCliTool,
    EphemeralCliToolRepository, EphemeralCliToolSummary, JtiRepository, SealSessionRecord,
    SealSessionRepository, SecurityContext, SecurityContextRepository, SpecForCalls, ToolWorkflow,
    ToolWorkflowRepository, ToolWorkflowSummary, WorkflowId,
};
use crate::infrastructure::errors::GatewayError;
use crate::infrastructure::persistence::{name_conflict_target, EventStore};

#[derive(Clone)]
pub struct PostgresStore {
    pool: sqlx::PgPool,
}

impl PostgresStore {
    pub async fn new(database_url: &str) -> Result<Self, GatewayError> {
        let pool = build_pool(database_url).await?;
        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .map_err(|e| GatewayError::Database(e.to_string()))?;
        Ok(Self { pool })
    }

    /// Construct a `PostgresStore` from an externally-supplied pool. Used by
    /// integration tests that need to control pool sizing (e.g. forcing a
    /// small pool to verify the cleanup batching releases connections between
    /// iterations).
    #[cfg(test)]
    pub fn from_pool(pool: sqlx::PgPool) -> Self {
        Self { pool }
    }
}

/// Build a Postgres connection pool with explicit limits and a short
/// `acquire_timeout` so that pool starvation surfaces as a fast error rather
/// than a silent 30 s hang on the request path.
///
/// All Postgres pools constructed by the gateway MUST go through this helper
/// to ensure consistent sizing across the main store and the credential pool
/// exposed to `CredentialResolver` (`main.rs`).
pub async fn build_pool(database_url: &str) -> Result<sqlx::PgPool, GatewayError> {
    Ok(PgPoolOptions::new()
        .max_connections(50)
        .min_connections(5)
        .acquire_timeout(Duration::from_secs(5))
        .idle_timeout(Some(Duration::from_secs(600)))
        .connect(database_url)
        .await?)
}

#[async_trait]
impl EventStore for PostgresStore {
    async fn append_event(
        &self,
        event_type: &str,
        payload: &serde_json::Value,
    ) -> Result<(), GatewayError> {
        sqlx::query(
            "INSERT INTO gateway_events(event_type, payload, created_at) VALUES ($1, $2, $3)",
        )
        .bind(event_type)
        .bind(payload.to_string())
        .bind(Utc::now().to_rfc3339())
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}

#[async_trait]
impl ApiSpecRepository for PostgresStore {
    async fn save(&self, spec: ApiSpec) -> Result<(), GatewayError> {
        sqlx::query(
            r#"INSERT INTO api_specs
            (id, name, base_url, source_url, raw_spec, operations, credential_path, created_at, tenant_id)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            ON CONFLICT (id) DO UPDATE SET
              name = EXCLUDED.name,
              base_url = EXCLUDED.base_url,
              source_url = EXCLUDED.source_url,
              raw_spec = EXCLUDED.raw_spec,
              operations = EXCLUDED.operations,
              credential_path = EXCLUDED.credential_path,
              created_at = EXCLUDED.created_at,
              tenant_id = EXCLUDED.tenant_id"#,
        )
        .bind(spec.id.0.to_string())
        .bind(spec.name)
        .bind(spec.base_url)
        .bind(spec.source_url)
        .bind(spec.raw_spec.to_string())
        .bind(serde_json::to_string(&spec.operations)?)
        .bind(serde_json::to_string(&spec.credential_path)?)
        .bind(spec.created_at.to_rfc3339())
        .bind(spec.tenant_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn insert(&self, spec: ApiSpec) -> Result<bool, GatewayError> {
        let stored = sqlx::query(
            r#"INSERT INTO api_specs
            (id, name, base_url, source_url, raw_spec, operations, credential_path, created_at, tenant_id)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            ON CONFLICT (id) DO NOTHING"#,
        )
        .bind(spec.id.0.to_string())
        .bind(spec.name)
        .bind(spec.base_url)
        .bind(spec.source_url)
        .bind(spec.raw_spec.to_string())
        .bind(serde_json::to_string(&spec.operations)?)
        .bind(serde_json::to_string(&spec.credential_path)?)
        .bind(spec.created_at.to_rfc3339())
        .bind(spec.tenant_id)
        .execute(&self.pool)
        .await?;
        Ok(stored.rows_affected() == 1)
    }

    async fn find_by_id(&self, id: ApiSpecId) -> Result<Option<ApiSpec>, GatewayError> {
        let row = sqlx::query(
            "SELECT id,name,base_url,source_url,raw_spec,operations,credential_path,created_at,tenant_id FROM api_specs WHERE id=$1",
        )
        .bind(id.0.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(api_spec_from_row).transpose()
    }

    async fn find_for_calls(&self, id: ApiSpecId) -> Result<Option<SpecForCalls>, GatewayError> {
        let row = sqlx::query(
            "SELECT id,name,base_url,operations,credential_path,tenant_id FROM api_specs WHERE id=$1",
        )
        .bind(id.0.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(spec_for_calls_from_row).transpose()
    }

    async fn find_by_source_url(&self, url: &str) -> Result<Option<SpecForCalls>, GatewayError> {
        let row = sqlx::query(
            "SELECT id,name,base_url,operations,credential_path,tenant_id FROM api_specs WHERE source_url=$1",
        )
        .bind(url)
        .fetch_optional(&self.pool)
        .await?;
        row.map(spec_for_calls_from_row).transpose()
    }

    async fn list_for_tenant(
        &self,
        tenant_id: Option<&str>,
    ) -> Result<Vec<ApiSpecSummary>, GatewayError> {
        let rows = sqlx::query(
            "SELECT id,name,source_url FROM api_specs WHERE tenant_id=$1 OR (tenant_id IS NULL AND NOT EXISTS (SELECT 1 FROM api_specs own WHERE own.tenant_id=$1 AND own.name=api_specs.name)) ORDER BY name",
        )
        .bind(tenant_id)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|row| {
                Ok(ApiSpecSummary {
                    id: ApiSpecId(
                        Uuid::parse_str(&row.try_get::<String, _>("id")?)
                            .map_err(|e| GatewayError::Serialization(e.to_string()))?,
                    ),
                    name: row.try_get("name")?,
                    source_url: row.try_get("source_url")?,
                })
            })
            .collect()
    }

    async fn delete(&self, id: ApiSpecId) -> Result<(), GatewayError> {
        sqlx::query("DELETE FROM api_specs WHERE id=$1")
            .bind(id.0.to_string())
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

fn spec_for_calls_from_row(row: sqlx::postgres::PgRow) -> Result<SpecForCalls, GatewayError> {
    let id: String = row.try_get("id")?;
    let operations: String = row.try_get("operations")?;
    let credential_path: String = row.try_get("credential_path")?;

    Ok(SpecForCalls {
        id: ApiSpecId(
            Uuid::parse_str(&id).map_err(|e| GatewayError::Serialization(e.to_string()))?,
        ),
        name: row.try_get("name")?,
        base_url: row.try_get("base_url")?,
        operations: serde_json::from_str(&operations)?,
        credential_path: serde_json::from_str(&credential_path)?,
        tenant_id: row.try_get("tenant_id")?,
    })
}

fn api_spec_from_row(row: sqlx::postgres::PgRow) -> Result<ApiSpec, GatewayError> {
    let id_raw: String = row.try_get("id")?;
    let raw_spec_str: String = row.try_get("raw_spec")?;
    let operations_str: String = row.try_get("operations")?;
    let credential_path_str: String = row.try_get("credential_path")?;
    let created_at_str: String = row.try_get("created_at")?;

    Ok(ApiSpec {
        id: ApiSpecId(
            Uuid::parse_str(&id_raw).map_err(|e| GatewayError::Serialization(e.to_string()))?,
        ),
        name: row.try_get("name")?,
        base_url: row.try_get("base_url")?,
        source_url: row.try_get("source_url")?,
        raw_spec: serde_json::from_str(&raw_spec_str)?,
        operations: serde_json::from_str(&operations_str)?,
        credential_path: serde_json::from_str(&credential_path_str)?,
        created_at: chrono::DateTime::parse_from_rfc3339(&created_at_str)
            .map_err(|e| GatewayError::Serialization(e.to_string()))?
            .with_timezone(&Utc),
        tenant_id: row.try_get("tenant_id")?,
    })
}

#[async_trait]
impl ToolWorkflowRepository for PostgresStore {
    async fn save(&self, workflow: ToolWorkflow) -> Result<(), GatewayError> {
        sqlx::query(
            r#"INSERT INTO workflows
            (id, name, description, input_schema, api_spec_id, steps, created_at, tenant_id)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            ON CONFLICT (id) DO UPDATE SET
              name = EXCLUDED.name,
              description = EXCLUDED.description,
              input_schema = EXCLUDED.input_schema,
              api_spec_id = EXCLUDED.api_spec_id,
              steps = EXCLUDED.steps,
              created_at = EXCLUDED.created_at,
              tenant_id = EXCLUDED.tenant_id"#,
        )
        .bind(workflow.id.0.to_string())
        .bind(workflow.name)
        .bind(workflow.description)
        .bind(workflow.input_schema.to_string())
        .bind(workflow.api_spec_id.0.to_string())
        .bind(serde_json::to_string(&workflow.steps)?)
        .bind(workflow.created_at.to_rfc3339())
        .bind(workflow.tenant_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn find_by_id(&self, id: WorkflowId) -> Result<Option<ToolWorkflow>, GatewayError> {
        let row = sqlx::query(
            "SELECT id,name,description,input_schema,api_spec_id,steps,created_at,tenant_id FROM workflows WHERE id=$1",
        )
        .bind(id.0.to_string())
        .fetch_optional(&self.pool)
        .await?;
        row.map(workflow_from_row).transpose()
    }

    async fn find_by_name(
        &self,
        tenant: Option<&str>,
        name: &str,
    ) -> Result<Option<ToolWorkflow>, GatewayError> {
        let row = sqlx::query(
            "SELECT id,name,description,input_schema,api_spec_id,steps,created_at,tenant_id FROM workflows WHERE name=$1 AND (tenant_id=$2 OR tenant_id IS NULL) ORDER BY tenant_id IS NULL LIMIT 1",
        )
        .bind(name)
        .bind(tenant)
        .fetch_optional(&self.pool)
        .await?;
        row.map(workflow_from_row).transpose()
    }

    async fn list_for_tenant(
        &self,
        tenant_id: Option<&str>,
    ) -> Result<Vec<ToolWorkflowSummary>, GatewayError> {
        let rows = sqlx::query(
            "SELECT id,name,description,input_schema FROM workflows WHERE tenant_id=$1 OR (tenant_id IS NULL AND NOT EXISTS (SELECT 1 FROM workflows own WHERE own.tenant_id=$1 AND own.name=workflows.name)) ORDER BY name",
        )
        .bind(tenant_id)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|row| {
                Ok(ToolWorkflowSummary {
                    id: WorkflowId(
                        Uuid::parse_str(&row.try_get::<String, _>("id")?)
                            .map_err(|e| GatewayError::Serialization(e.to_string()))?,
                    ),
                    name: row.try_get("name")?,
                    description: row.try_get("description")?,
                    input_schema: serde_json::from_str(&row.try_get::<String, _>("input_schema")?)?,
                })
            })
            .collect()
    }

    async fn delete(&self, id: WorkflowId) -> Result<(), GatewayError> {
        sqlx::query("DELETE FROM workflows WHERE id=$1")
            .bind(id.0.to_string())
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

fn workflow_from_row(row: sqlx::postgres::PgRow) -> Result<ToolWorkflow, GatewayError> {
    let id_raw: String = row.try_get("id")?;
    let api_spec_id_raw: String = row.try_get("api_spec_id")?;
    let input_schema_str: String = row.try_get("input_schema")?;
    let steps_str: String = row.try_get("steps")?;
    let created_at_str: String = row.try_get("created_at")?;

    Ok(ToolWorkflow {
        id: WorkflowId(
            Uuid::parse_str(&id_raw).map_err(|e| GatewayError::Serialization(e.to_string()))?,
        ),
        name: row.try_get("name")?,
        description: row.try_get("description")?,
        input_schema: serde_json::from_str(&input_schema_str)?,
        api_spec_id: ApiSpecId(
            Uuid::parse_str(&api_spec_id_raw)
                .map_err(|e| GatewayError::Serialization(e.to_string()))?,
        ),
        steps: serde_json::from_str(&steps_str)?,
        created_at: chrono::DateTime::parse_from_rfc3339(&created_at_str)
            .map_err(|e| GatewayError::Serialization(e.to_string()))?
            .with_timezone(&Utc),
        tenant_id: row.try_get("tenant_id")?,
    })
}

#[async_trait]
impl EphemeralCliToolRepository for PostgresStore {
    async fn save(&self, tool: EphemeralCliTool) -> Result<(), GatewayError> {
        tool.validate()?;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            r#"INSERT INTO cli_tools
            (name, description, docker_image, allowed_subcommands, require_semantic_judge, default_timeout_seconds, registry_credential_path, credential, egress_hosts, tenant_id)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
            ON CONFLICT {} DO UPDATE SET
              description = EXCLUDED.description,
              docker_image = EXCLUDED.docker_image,
              allowed_subcommands = EXCLUDED.allowed_subcommands,
              require_semantic_judge = EXCLUDED.require_semantic_judge,
              default_timeout_seconds = EXCLUDED.default_timeout_seconds,
              registry_credential_path = EXCLUDED.registry_credential_path,
              credential = EXCLUDED.credential,
              egress_hosts = EXCLUDED.egress_hosts"#,
            name_conflict_target(tool.tenant_id.as_deref())
        )))
        .bind(tool.name)
        .bind(tool.description)
        .bind(tool.docker_image)
        .bind(serde_json::to_string(&tool.allowed_subcommands)?)
        .bind(tool.require_semantic_judge)
        .bind(i64::from(tool.default_timeout_seconds))
        .bind(
            tool.registry_credential_path
                .map(|value| serde_json::to_string(&value))
                .transpose()?,
        )
        .bind(tool.credential.map(|v| serde_json::to_string(&v)).transpose()?)
        .bind(serde_json::to_string(&tool.egress_hosts)?)
        .bind(tool.tenant_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn find_by_name(
        &self,
        tenant: Option<&str>,
        name: &str,
    ) -> Result<Option<EphemeralCliTool>, GatewayError> {
        let row = sqlx::query(
            "SELECT name,description,docker_image,allowed_subcommands,require_semantic_judge,default_timeout_seconds,registry_credential_path,credential,egress_hosts,tenant_id FROM cli_tools WHERE name=$1 AND (tenant_id=$2 OR tenant_id IS NULL) ORDER BY tenant_id IS NULL LIMIT 1",
        )
        .bind(name)
        .bind(tenant)
        .fetch_optional(&self.pool)
        .await?;
        row.map(cli_tool_from_row).transpose()
    }

    async fn list_for_tenant(
        &self,
        tenant_id: Option<&str>,
    ) -> Result<Vec<EphemeralCliToolSummary>, GatewayError> {
        let rows = sqlx::query(
            "SELECT name,description,docker_image,allowed_subcommands,require_semantic_judge,egress_hosts,credential FROM cli_tools WHERE tenant_id=$1 OR (tenant_id IS NULL AND NOT EXISTS (SELECT 1 FROM cli_tools own WHERE own.tenant_id=$1 AND own.name=cli_tools.name)) ORDER BY name",
        )
        .bind(tenant_id)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|row| {
                Ok(EphemeralCliToolSummary {
                    egress_hosts: serde_json::from_str(&row.try_get::<String, _>("egress_hosts")?)?,
                    name: row.try_get("name")?,
                    description: row.try_get("description")?,
                    docker_image: row.try_get("docker_image")?,
                    allowed_subcommands: serde_json::from_str(
                        &row.try_get::<String, _>("allowed_subcommands")?,
                    )?,
                    require_semantic_judge: row.try_get("require_semantic_judge")?,
                    credential: row
                        .try_get::<Option<String>, _>("credential")?
                        .map(|value| serde_json::from_str(&value))
                        .transpose()?,
                })
            })
            .collect()
    }

    async fn delete(&self, tenant: Option<&str>, name: &str) -> Result<(), GatewayError> {
        sqlx::query("DELETE FROM cli_tools WHERE name=$1 AND tenant_id IS NOT DISTINCT FROM $2")
            .bind(name)
            .bind(tenant)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

fn cli_tool_from_row(row: sqlx::postgres::PgRow) -> Result<EphemeralCliTool, GatewayError> {
    let registry_path: Option<String> = row.try_get("registry_credential_path")?;
    let credential: Option<String> = row.try_get("credential")?;
    Ok(EphemeralCliTool {
        egress_hosts: serde_json::from_str(&row.try_get::<String, _>("egress_hosts")?)?,
        name: row.try_get("name")?,
        description: row.try_get("description")?,
        docker_image: row.try_get("docker_image")?,
        allowed_subcommands: serde_json::from_str(
            &row.try_get::<String, _>("allowed_subcommands")?,
        )?,
        require_semantic_judge: row.try_get("require_semantic_judge")?,
        default_timeout_seconds: row.try_get::<i64, _>("default_timeout_seconds")? as u32,
        registry_credential_path: registry_path
            .map(|value| serde_json::from_str(&value))
            .transpose()?,
        credential: credential
            .map(|value| serde_json::from_str(&value))
            .transpose()?,
        tenant_id: row.try_get("tenant_id")?,
    })
}

#[async_trait]
impl SealSessionRepository for PostgresStore {
    async fn save(&self, session: SealSessionRecord) -> Result<(), GatewayError> {
        sqlx::query(
            r#"INSERT INTO seal_sessions(execution_id, agent_id, security_context, public_key_b64, security_token, session_status, expires_at, allowed_tool_patterns, tenant_id, volumes)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
               ON CONFLICT (execution_id) DO UPDATE SET
                 agent_id = EXCLUDED.agent_id,
                 security_context = EXCLUDED.security_context,
                 public_key_b64 = EXCLUDED.public_key_b64,
                 security_token = EXCLUDED.security_token,
                 session_status = EXCLUDED.session_status,
                 expires_at = EXCLUDED.expires_at,
                 allowed_tool_patterns = EXCLUDED.allowed_tool_patterns,
                 tenant_id = EXCLUDED.tenant_id,
                 volumes = COALESCE(EXCLUDED.volumes, seal_sessions.volumes)"#,
        )
        .bind(session.execution_id)
        .bind(session.agent_id)
        .bind(session.security_context)
        .bind(session.public_key_b64)
        .bind(session.security_token)
        .bind(serde_json::to_string(&session.session_status)?)
        .bind(session_expiry_text(session.expires_at))
        .bind(serde_json::to_string(&session.allowed_tool_patterns)?)
        .bind(session.tenant_id)
        .bind(
            session
                .volumes
                .as_ref()
                .map(serde_json::to_string)
                .transpose()?,
        )
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn find_by_execution_id(
        &self,
        execution_id: &str,
    ) -> Result<Option<SealSessionRecord>, GatewayError> {
        let row = sqlx::query(
            "SELECT execution_id,agent_id,security_context,public_key_b64,security_token,session_status,expires_at,allowed_tool_patterns,tenant_id,volumes FROM seal_sessions WHERE execution_id=$1",
        )
        .bind(execution_id)
        .fetch_optional(&self.pool)
        .await?;

        row.map(seal_session_from_pg_row).transpose()
    }

    async fn list_active_for_tenant(
        &self,
        tenant_id: Option<&str>,
    ) -> Result<Vec<SealSessionRecord>, GatewayError> {
        let now = session_expiry_text(Utc::now());
        let rows = if let Some(tid) = tenant_id {
            sqlx::query(
                "SELECT execution_id,agent_id,security_context,public_key_b64,security_token,session_status,expires_at,allowed_tool_patterns,tenant_id,volumes FROM seal_sessions WHERE session_status='\"Active\"' AND expires_at COLLATE \"C\" > $2 AND (tenant_id=$1 OR tenant_id IS NULL)",
            )
            .bind(tid)
            .bind(now)
            .fetch_all(&self.pool)
            .await?
        } else {
            sqlx::query(
                "SELECT execution_id,agent_id,security_context,public_key_b64,security_token,session_status,expires_at,allowed_tool_patterns,tenant_id,volumes FROM seal_sessions WHERE session_status='\"Active\"' AND expires_at COLLATE \"C\" > $1",
            )
            .bind(now)
            .fetch_all(&self.pool)
            .await?
        };
        rows.into_iter().map(seal_session_from_pg_row).collect()
    }

    async fn delete_by_execution_id(&self, execution_id: &str) -> Result<bool, GatewayError> {
        let result = sqlx::query(
            "UPDATE seal_sessions SET session_status='\"Revoked\"' WHERE execution_id=$1 AND session_status='\"Active\"'",
        )
        .bind(execution_id)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn count_active(&self, now: chrono::DateTime<Utc>) -> Result<u64, GatewayError> {
        let count: i64 = sqlx::query(
            "SELECT COUNT(*) FROM seal_sessions WHERE session_status='\"Active\"' AND expires_at COLLATE \"C\" > $1",
        )
        .bind(session_expiry_text(now))
        .fetch_one(&self.pool)
        .await?
        .try_get(0)?;
        Ok(u64::try_from(count).unwrap_or(0))
    }

    async fn purge_expired_batch(
        &self,
        before: chrono::DateTime<Utc>,
        limit: u32,
    ) -> Result<u64, GatewayError> {
        let result = sqlx::query(
            "DELETE FROM seal_sessions WHERE execution_id IN (\
                 SELECT execution_id FROM seal_sessions WHERE expires_at COLLATE \"C\" < $1 LIMIT $2\
             )",
        )
        .bind(session_expiry_text(before))
        .bind(i64::from(limit))
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected())
    }
}

fn seal_session_from_pg_row(
    record: sqlx::postgres::PgRow,
) -> Result<SealSessionRecord, GatewayError> {
    Ok(SealSessionRecord {
        execution_id: record.try_get("execution_id")?,
        agent_id: record.try_get("agent_id")?,
        security_context: record.try_get("security_context")?,
        public_key_b64: record.try_get("public_key_b64")?,
        security_token: record.try_get("security_token")?,
        session_status: serde_json::from_str(&record.try_get::<String, _>("session_status")?)?,
        expires_at: chrono::DateTime::parse_from_rfc3339(
            &record.try_get::<String, _>("expires_at")?,
        )
        .map_err(|e| GatewayError::Serialization(e.to_string()))?
        .with_timezone(&Utc),
        allowed_tool_patterns: serde_json::from_str(
            &record.try_get::<String, _>("allowed_tool_patterns")?,
        )?,
        tenant_id: record.try_get("tenant_id")?,
        volumes: record
            .try_get::<Option<String>, _>("volumes")?
            .map(|volumes| serde_json::from_str(&volumes))
            .transpose()?,
    })
}

#[async_trait]
impl SecurityContextRepository for PostgresStore {
    async fn save(&self, context: SecurityContext) -> Result<(), GatewayError> {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            r#"INSERT INTO security_contexts(name, capabilities, deny_list, description, tenant_id, cli_egress, source)
               VALUES ($1, $2, $3, $4, $5, $6, $7)
               ON CONFLICT {} DO UPDATE SET
                 capabilities = EXCLUDED.capabilities,
                 deny_list = EXCLUDED.deny_list,
                 description = EXCLUDED.description,
                 cli_egress = EXCLUDED.cli_egress,
                 source = EXCLUDED.source"#,
            name_conflict_target(context.tenant_id.as_deref())
        )))
        .bind(context.name)
        .bind(serde_json::to_string(&context.capabilities)?)
        .bind(serde_json::to_string(&context.deny_list)?)
        .bind(context.description)
        .bind(context.tenant_id)
        .bind(serde_json::to_string(&context.cli_egress)?)
        .bind(context.source.as_str())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn delete(&self, tenant: Option<&str>, name: &str) -> Result<(), GatewayError> {
        sqlx::query(
            "DELETE FROM security_contexts WHERE name=$1 AND tenant_id IS NOT DISTINCT FROM $2",
        )
        .bind(name)
        .bind(tenant)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn find_by_name(
        &self,
        tenant: Option<&str>,
        name: &str,
    ) -> Result<Option<SecurityContext>, GatewayError> {
        let row = sqlx::query(
            "SELECT name, capabilities, deny_list, description, tenant_id, cli_egress, source FROM security_contexts WHERE name = $1 AND (tenant_id=$2 OR tenant_id IS NULL) ORDER BY tenant_id IS NULL LIMIT 1",
        )
        .bind(name)
        .bind(tenant)
        .fetch_optional(&self.pool)
        .await?;
        row.map(|r| {
            Ok(SecurityContext {
                source: crate::domain::SecurityContextSource::from_stored(
                    &r.try_get::<String, _>("source")?,
                ),
                cli_egress: serde_json::from_str(&r.try_get::<String, _>("cli_egress")?)?,
                name: r.try_get("name")?,
                capabilities: serde_json::from_str(&r.try_get::<String, _>("capabilities")?)?,
                deny_list: serde_json::from_str(&r.try_get::<String, _>("deny_list")?)?,
                description: r.try_get("description")?,
                tenant_id: r.try_get("tenant_id")?,
            })
        })
        .transpose()
    }

    async fn list_for_tenant(
        &self,
        tenant_id: Option<&str>,
    ) -> Result<Vec<SecurityContext>, GatewayError> {
        let rows = sqlx::query(
            "SELECT name, capabilities, deny_list, description, tenant_id, cli_egress, source FROM security_contexts WHERE tenant_id=$1 OR (tenant_id IS NULL AND NOT EXISTS (SELECT 1 FROM security_contexts own WHERE own.tenant_id=$1 AND own.name=security_contexts.name)) ORDER BY name",
        )
        .bind(tenant_id)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|row| {
                Ok(SecurityContext {
                    source: crate::domain::SecurityContextSource::from_stored(
                        &row.try_get::<String, _>("source")?,
                    ),
                    cli_egress: serde_json::from_str(&row.try_get::<String, _>("cli_egress")?)?,
                    name: row.try_get("name")?,
                    capabilities: serde_json::from_str(&row.try_get::<String, _>("capabilities")?)?,
                    deny_list: serde_json::from_str(&row.try_get::<String, _>("deny_list")?)?,
                    description: row.try_get("description")?,
                    tenant_id: row.try_get("tenant_id")?,
                })
            })
            .collect()
    }

    async fn list_tenant_contexts(&self) -> Result<Vec<SecurityContext>, GatewayError> {
        let rows = sqlx::query(
            "SELECT name, capabilities, deny_list, description, tenant_id, cli_egress, source FROM security_contexts WHERE tenant_id IS NOT NULL AND source = 'api' ORDER BY tenant_id, name",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|row| {
                Ok(SecurityContext {
                    source: crate::domain::SecurityContextSource::from_stored(
                        &row.try_get::<String, _>("source")?,
                    ),
                    cli_egress: serde_json::from_str(&row.try_get::<String, _>("cli_egress")?)?,
                    name: row.try_get("name")?,
                    capabilities: serde_json::from_str(&row.try_get::<String, _>("capabilities")?)?,
                    deny_list: serde_json::from_str(&row.try_get::<String, _>("deny_list")?)?,
                    description: row.try_get("description")?,
                    tenant_id: row.try_get("tenant_id")?,
                })
            })
            .collect()
    }
}

#[async_trait]
impl JtiRepository for PostgresStore {
    async fn record_message(
        &self,
        jti: &str,
        message_sha256: &str,
        expires_at: chrono::DateTime<Utc>,
    ) -> Result<bool, GatewayError> {
        let result = sqlx::query(
            "INSERT INTO seen_jtis (jti, expires_at) VALUES ($1, $2) ON CONFLICT (jti) DO NOTHING",
        )
        .bind(format!("{jti}:{message_sha256}"))
        .bind(expires_at)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn cleanup_expired(&self) -> Result<u64, GatewayError> {
        let mut total = 0u64;
        loop {
            let result = sqlx::query(
                "DELETE FROM seen_jtis WHERE jti IN (\
                     SELECT jti FROM seen_jtis WHERE expires_at < $1 LIMIT 1000\
                 )",
            )
            .bind(Utc::now())
            .execute(&self.pool)
            .await?;
            let n = result.rows_affected();
            total += n;
            if n < 1000 {
                break;
            }
        }
        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    //! Regression test for the JTI-cleanup pool-starvation incident.
    //!
    //! Before the fix (`fix/seal-gateway-pool-starvation`), `cleanup_expired`
    //! issued a single unbounded `DELETE FROM seen_jtis WHERE expires_at < $1`
    //! against a shared connection pool. With 100k+ expired rows on an
    //! unindexed `TEXT` column the delete held its connection for seconds at a
    //! time; on the production sqlx-default 10-connection pool every
    //! concurrent request competing for the pool would starve.
    //!
    //! This test reproduces that scenario by:
    //!
    //!   1. constraining the pool to a single connection (the same starvation
    //!      shape as production at peak),
    //!   2. seeding 100 000 expired `seen_jtis` rows,
    //!   3. spawning the new batched `cleanup_expired()` and a concurrent
    //!      `pool.acquire()` representing a request handler,
    //!   4. asserting the concurrent acquire completes within 2 s.
    //!
    //! Without batching the test would hang until cleanup finishes (≫ 2 s
    //! with 100 000 rows on a single connection). With the batched loop
    //! cleanup releases the connection between every 1 000-row batch, so the
    //! concurrent acquire interleaves and returns promptly.

    use super::*;
    use sqlx::postgres::PgPoolOptions;
    use sqlx::Row;
    use std::time::{Duration as StdDuration, Instant};

    /// Build a single-connection pool against the same database as
    /// `seed_pool`. We can't reuse `seed_pool` directly because we need to
    /// cap connections at 1 to reproduce the starvation shape — the
    /// production pool is 50 after the fix, but the *batching* property of
    /// the cleanup loop is what matters and is most clearly observable when
    /// the pool is fully saturated by cleanup.
    async fn one_connection_pool(seed_pool: &sqlx::PgPool) -> sqlx::PgPool {
        let connect_options = seed_pool.connect_options().as_ref().clone();
        PgPoolOptions::new()
            .max_connections(1)
            .min_connections(1)
            .acquire_timeout(StdDuration::from_secs(10))
            .connect_with(connect_options)
            .await
            .expect("failed to build single-connection pool")
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn cleanup_does_not_starve_request_path(seed_pool: sqlx::PgPool) {
        // Insert 100 000 already-expired rows in one bulk statement. Doing
        // this via `record_message` would issue 100k round-trips; we want the
        // test to be about cleanup behaviour, not seeding throughput.
        let expired = Utc::now() - chrono::Duration::hours(1);
        sqlx::query(
            "INSERT INTO seen_jtis (jti, expires_at) \
             SELECT 'jti-' || g::text, $1 FROM generate_series(1, 100000) AS g",
        )
        .bind(expired)
        .execute(&seed_pool)
        .await
        .expect("seeding expired JTIs failed");

        let row_count: i64 = sqlx::query("SELECT COUNT(*) FROM seen_jtis")
            .fetch_one(&seed_pool)
            .await
            .expect("count query failed")
            .try_get(0)
            .expect("count column missing");
        assert_eq!(row_count, 100_000, "seeding produced wrong row count");

        // Constrain the pool to one connection to reproduce the starvation
        // shape from production.
        let pool = one_connection_pool(&seed_pool).await;
        let store = PostgresStore::from_pool(pool.clone());

        // Spawn cleanup; concurrently attempt to acquire a connection. With
        // the unbatched DELETE the cleanup would hold the only connection
        // for the full table delete and the observer would block ≥
        // acquire_timeout.
        let cleanup_handle = tokio::spawn(async move {
            let started = Instant::now();
            let removed = store
                .cleanup_expired()
                .await
                .expect("cleanup_expired failed");
            (removed, started.elapsed())
        });

        // Give cleanup a moment to start and grab the connection at least
        // once, so the acquire below is genuinely contending.
        tokio::time::sleep(StdDuration::from_millis(50)).await;

        let acquire_start = Instant::now();
        let acquire_result =
            tokio::time::timeout(StdDuration::from_secs(2), async { pool.acquire().await }).await;
        let acquire_elapsed = acquire_start.elapsed();

        let conn = acquire_result.expect(
            "pool.acquire() exceeded 2s — cleanup is starving the request path (regression)",
        );
        let conn = conn.expect("pool.acquire() returned an error");
        drop(conn);

        let (removed, cleanup_elapsed) = cleanup_handle.await.expect("cleanup task panicked");

        assert!(
            acquire_elapsed < StdDuration::from_secs(2),
            "concurrent acquire took {acquire_elapsed:?} — batching did not release the \
             connection between iterations (regression)"
        );

        assert_eq!(
            removed, 100_000,
            "cleanup_expired drained {removed} rows; expected 100000"
        );

        let remaining: i64 = sqlx::query("SELECT COUNT(*) FROM seen_jtis")
            .fetch_one(&seed_pool)
            .await
            .expect("post-cleanup count failed")
            .try_get(0)
            .expect("count column missing");
        assert_eq!(remaining, 0, "expired rows not fully drained");

        eprintln!(
            "cleanup drained 100k rows in {cleanup_elapsed:?}; concurrent acquire returned in {acquire_elapsed:?}"
        );
    }

    // -------------------------------------------------------------------
    // seal_sessions: what counts as active, and the purge of expired rows.
    // -------------------------------------------------------------------

    use crate::domain::{purge_expired_sessions, SealSessionRecord, SealSessionStatus};

    fn session(
        id: &str,
        status: SealSessionStatus,
        expires_at: chrono::DateTime<Utc>,
    ) -> SealSessionRecord {
        SealSessionRecord {
            execution_id: id.to_string(),
            agent_id: "agent".to_string(),
            security_context: "aegis-system-default".to_string(),
            public_key_b64: "AAAA".to_string(),
            security_token: "token".to_string(),
            session_status: status,
            expires_at,
            allowed_tool_patterns: vec!["*".to_string()],
            tenant_id: None,
            volumes: None,
        }
    }

    /// A session saved with no volumes named keeps those it has; an empty
    /// list, which says that the execution holds none, replaces them.
    #[sqlx::test(migrations = "./migrations")]
    async fn a_session_keeps_its_volumes_until_others_are_named(pool: sqlx::PgPool) {
        use crate::domain::SessionVolume;
        let store = PostgresStore::from_pool(pool);
        let expires_at = Utc::now() + chrono::Duration::hours(1);
        let workspace = vec![SessionVolume {
            volume_id: "vol-1".to_string(),
            mount_path: "/workspace".to_string(),
            read_only: true,
        }];
        for (named, kept) in [
            (None, None),
            (Some(workspace.clone()), Some(workspace.clone())),
            (None, Some(workspace)),
            (Some(Vec::new()), Some(Vec::new())),
        ] {
            let mut saved = session("run", SealSessionStatus::Active, expires_at);
            saved.volumes = named.clone();
            SealSessionRepository::save(&store, saved).await.unwrap();
            let read = store.find_by_execution_id("run").await.unwrap().unwrap();
            assert_eq!(read.volumes, kept, "after {named:?} was named");
        }
    }

    /// `n` Active sessions expired at `expires_at`, ids `<prefix>-1..n`, in one
    /// statement and in the text form `save` writes.
    async fn seed_sessions(
        pool: &sqlx::PgPool,
        prefix: &str,
        n: i32,
        expires_at: chrono::DateTime<Utc>,
    ) {
        sqlx::query(
            "INSERT INTO seal_sessions (execution_id, agent_id, security_context, public_key_b64, security_token, session_status, expires_at, allowed_tool_patterns) \
             SELECT $1 || '-' || g::text, 'agent', 'ctx', 'AAAA', 'token', '\"Active\"', $2, '[\"*\"]' FROM generate_series(1, $3) AS g",
        )
        .bind(prefix)
        .bind(session_expiry_text(expires_at))
        .bind(n)
        .execute(pool)
        .await
        .expect("seeding sessions failed");
    }

    async fn session_ids(pool: &sqlx::PgPool) -> Vec<String> {
        sqlx::query("SELECT execution_id FROM seal_sessions ORDER BY execution_id")
            .fetch_all(pool)
            .await
            .expect("listing sessions failed")
            .into_iter()
            .map(|row| row.get::<String, _>(0))
            .collect()
    }

    /// **Active means status Active and not yet expired**, for the gauge's
    /// count and for the operator's list alike. Until 2026-12-13 both took
    /// every row with status Active, so a session expired days ago still
    /// counted.
    ///
    /// **The mutant:** either query without its expiry condition.
    #[sqlx::test(migrations = "./migrations")]
    async fn only_unexpired_active_sessions_are_active(pool: sqlx::PgPool) {
        let store = PostgresStore::from_pool(pool);
        let now = Utc::now();
        let hour = chrono::Duration::hours(1);
        SealSessionRepository::save(
            &store,
            session("live", SealSessionStatus::Active, now + hour),
        )
        .await
        .unwrap();
        SealSessionRepository::save(
            &store,
            session("expired", SealSessionStatus::Active, now - hour),
        )
        .await
        .unwrap();
        SealSessionRepository::save(
            &store,
            session("revoked", SealSessionStatus::Revoked, now + hour),
        )
        .await
        .unwrap();

        assert_eq!(
            store.count_active(now).await.unwrap(),
            1,
            "the gauge's count"
        );
        let listed: Vec<String> = store
            .list_active_for_tenant(None)
            .await
            .unwrap()
            .into_iter()
            .map(|s| s.execution_id)
            .collect();
        assert_eq!(listed, vec!["live".to_string()], "the operator's list");
    }

    /// **The purge deletes exactly the sessions expired before the cutoff,
    /// whatever their status, and leaves the rest.** More than one batch is
    /// expired, and two values straddle the cutoff by less than a second with
    /// fractions of different lengths: a text comparison in the database's
    /// own collation rather than byte order would misplace them.
    ///
    /// **The mutant:** a purge that stops after one batch, or compares in a
    /// collation that ignores punctuation.
    #[sqlx::test(migrations = "./migrations")]
    async fn the_purge_deletes_only_what_expired_before_the_cutoff(pool: sqlx::PgPool) {
        let store = PostgresStore::from_pool(pool.clone());
        let cutoff = chrono::DateTime::parse_from_rfc3339("2026-12-13T09:00:00.500+00:00")
            .unwrap()
            .with_timezone(&Utc);
        seed_sessions(&pool, "old", 2_500, cutoff - chrono::Duration::days(3)).await;
        SealSessionRepository::save(
            &store,
            session(
                "just-before",
                SealSessionStatus::Revoked,
                cutoff - chrono::Duration::milliseconds(500),
            ),
        )
        .await
        .unwrap();
        SealSessionRepository::save(
            &store,
            session(
                "just-after",
                SealSessionStatus::Active,
                cutoff + chrono::Duration::microseconds(1),
            ),
        )
        .await
        .unwrap();
        SealSessionRepository::save(
            &store,
            session(
                "live",
                SealSessionStatus::Active,
                Utc::now() + chrono::Duration::hours(1),
            ),
        )
        .await
        .unwrap();

        let removed = purge_expired_sessions(&store, cutoff, StdDuration::ZERO)
            .await
            .unwrap();

        assert_eq!(removed, 2_501, "rows the purge reports");
        assert_eq!(
            session_ids(&pool).await,
            vec!["just-after".to_string(), "live".to_string()]
        );
    }

    /// **Every member runs the purge against the one database at once; each
    /// expired row is deleted exactly once, and no purge fails.**
    ///
    /// **The mutant:** a purge that errors or double-counts when another
    /// removed its batch first.
    #[sqlx::test(migrations = "./migrations")]
    async fn three_concurrent_purges_delete_each_row_once(pool: sqlx::PgPool) {
        let expired = Utc::now() - chrono::Duration::days(1);
        seed_sessions(&pool, "old", 6_000, expired).await;
        let live = Utc::now() + chrono::Duration::hours(1);
        SealSessionRepository::save(
            &PostgresStore::from_pool(pool.clone()),
            session("live", SealSessionStatus::Active, live),
        )
        .await
        .unwrap();

        let cutoff = Utc::now() - chrono::Duration::hours(1);
        let purges: Vec<_> = (0..3)
            .map(|_| {
                let store = PostgresStore::from_pool(pool.clone());
                tokio::spawn(async move {
                    purge_expired_sessions(&store, cutoff, StdDuration::from_millis(5)).await
                })
            })
            .collect();
        let mut total = 0u64;
        for purge in purges {
            total += purge
                .await
                .expect("a purge panicked")
                .expect("a purge failed");
        }

        assert_eq!(total, 6_000, "rows the three purges report together");
        assert_eq!(session_ids(&pool).await, vec!["live".to_string()]);
    }
}

#[cfg(test)]
mod name_namespace_migration_tests {
    //! The production schema names every registration within its tenant:
    //! `(tenant_id, name)` is unique for a tenant's rows, `name` among the
    //! global rows (no tenant), and the same name in two tenants, or in a
    //! tenant and the global namespace, is allowed. The migration is forward
    //! only: rows written under the old schema are all still there after it.

    use sqlx::Row;

    const TABLES: [&str; 4] = ["api_specs", "workflows", "cli_tools", "security_contexts"];

    /// Insert one row of `table` named `name` for `tenant`, with every other
    /// required column filled.
    async fn insert(
        pool: &sqlx::PgPool,
        table: &str,
        name: &str,
        tenant: Option<&str>,
    ) -> Result<(), sqlx::Error> {
        let id = uuid::Uuid::new_v4().to_string();
        let query = match table {
            "api_specs" => sqlx::query(
                "INSERT INTO api_specs (id, name, base_url, raw_spec, operations, credential_path, created_at, tenant_id) \
                 VALUES ($1, $2, 'https://x.test', '{}', '{}', '\"None\"', '2026-12-15T00:00:00+00:00', $3)",
            )
            .bind(id),
            "workflows" => sqlx::query(
                "INSERT INTO workflows (id, name, description, input_schema, api_spec_id, steps, created_at, tenant_id) \
                 VALUES ($1, $2, '', '{}', 'spec', '[]', '2026-12-15T00:00:00+00:00', $3)",
            )
            .bind(id),
            "cli_tools" => sqlx::query(
                "INSERT INTO cli_tools (name, description, docker_image, allowed_subcommands, require_semantic_judge, default_timeout_seconds, tenant_id) \
                 VALUES ($1, '', 'alpine', '[]', false, 30, $2)",
            ),
            "security_contexts" => sqlx::query(
                "INSERT INTO security_contexts (name, capabilities, tenant_id) VALUES ($1, '[]', $2)",
            ),
            other => panic!("no table {other}"),
        };
        query
            .bind(name)
            .bind(tenant)
            .execute(pool)
            .await
            .map(|_| ())
    }

    fn is_unique_violation(error: &sqlx::Error) -> bool {
        matches!(error, sqlx::Error::Database(db) if db.is_unique_violation())
    }

    #[sqlx::test(migrations = "./migrations")]
    async fn a_name_is_unique_per_tenant_and_among_globals_only(pool: sqlx::PgPool) {
        for table in TABLES {
            insert(&pool, table, "shared", Some("tenant-a"))
                .await
                .unwrap_or_else(|e| panic!("{table}: tenant-a's 'shared': {e}"));
            insert(&pool, table, "shared", Some("tenant-b"))
                .await
                .unwrap_or_else(|e| panic!("{table}: tenant-b's 'shared' beside tenant-a's: {e}"));
            insert(&pool, table, "shared", None)
                .await
                .unwrap_or_else(|e| panic!("{table}: a global 'shared' beside the tenants': {e}"));

            let again = insert(&pool, table, "shared", Some("tenant-a")).await;
            assert!(
                again.as_ref().is_err_and(is_unique_violation),
                "{table}: a second 'shared' in tenant-a was accepted: {again:?}"
            );
            let again = insert(&pool, table, "shared", None).await;
            assert!(
                again.as_ref().is_err_and(is_unique_violation),
                "{table}: a second global 'shared' was accepted: {again:?}"
            );
        }
    }

    /// The schema before this change (migrations 0001 to 0004, all
    /// idempotent) with rows in it, then every migration: nothing is lost.
    #[sqlx::test(migrations = false)]
    async fn the_migration_keeps_every_existing_row(pool: sqlx::PgPool) {
        for sql in [
            include_str!("../../../migrations/0001_initial_schema.sql"),
            include_str!("../../../migrations/0002_tenant_id_columns.sql"),
            include_str!("../../../migrations/0003_seen_jtis_expires_at_index.sql"),
            include_str!("../../../migrations/0004_seal_sessions_expires_at_index.sql"),
        ] {
            sqlx::raw_sql(sql).execute(&pool).await.expect("old schema");
        }
        for table in TABLES {
            insert(&pool, table, "global-one", None)
                .await
                .unwrap_or_else(|e| panic!("{table}: seed: {e}"));
            insert(&pool, table, "tenant-one", Some("tenant-a"))
                .await
                .unwrap_or_else(|e| panic!("{table}: seed: {e}"));
        }

        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .expect("migrations run over the old schema");

        for table in TABLES {
            let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
                "SELECT name, tenant_id FROM {table} ORDER BY name"
            )))
            .fetch_all(&pool)
            .await
            .expect("read back");
            let kept: Vec<(String, Option<String>)> = rows
                .iter()
                .map(|row| (row.get("name"), row.get("tenant_id")))
                .collect();
            assert_eq!(
                kept,
                vec![
                    ("global-one".to_string(), None),
                    ("tenant-one".to_string(), Some("tenant-a".to_string())),
                ],
                "{table}: rows changed across the migration"
            );
        }
    }
}
