use async_trait::async_trait;
use chrono::Utc;
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::Row;
use std::str::FromStr;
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
pub struct SqliteStore {
    pool: sqlx::SqlitePool,
}

impl SqliteStore {
    pub async fn new(database_url: &str) -> Result<Self, GatewayError> {
        // Ensure the parent directory exists before connecting.
        // SQLite cannot create intermediate directories itself; a missing parent
        // causes SQLITE_CANTOPEN (error code 14) even with create_if_missing.
        let db_path_str = database_url
            .strip_prefix("sqlite://")
            .unwrap_or(database_url);
        if let Some(parent) = std::path::Path::new(db_path_str).parent() {
            if parent.components().count() > 0 {
                tokio::fs::create_dir_all(parent).await.map_err(|e| {
                    GatewayError::Internal(format!(
                        "failed to create database directory '{}': {e}",
                        parent.display()
                    ))
                })?;
            }
        }

        let connect_options = SqliteConnectOptions::from_str(database_url)
            .map_err(|e| GatewayError::Database(e.to_string()))?
            .create_if_missing(true);
        let pool = sqlx::SqlitePool::connect_with(connect_options).await?;
        sqlx::query(include_str!("schema.sql"))
            .execute(&pool)
            .await?;
        add_missing_columns(&pool).await?;
        Ok(Self { pool })
    }
}

/// Columns added after a table's first release, for a database an earlier
/// gateway created: `schema.sql` creates a table only when it is missing, so
/// it never adds a column to one that exists.
const ADDED_COLUMNS: [(&str, &str); 5] = [
    ("cli_tools", "credential TEXT"),
    ("cli_tools", "egress_hosts TEXT NOT NULL DEFAULT '[]'"),
    (
        "security_contexts",
        "cli_egress TEXT NOT NULL DEFAULT '{\"mode\":\"none\"}'",
    ),
    ("security_contexts", "source TEXT NOT NULL DEFAULT 'api'"),
    ("seal_sessions", "volumes TEXT"),
];

async fn add_missing_columns(pool: &sqlx::SqlitePool) -> Result<(), GatewayError> {
    for (table, column) in ADDED_COLUMNS {
        let name = column.split_whitespace().next().unwrap_or(column);
        let present: Option<i64> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT 1 FROM pragma_table_info('{table}') WHERE name = '{name}'"
        )))
        .fetch_optional(pool)
        .await?;
        if present.is_none() {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "ALTER TABLE {table} ADD COLUMN {column}"
            )))
            .execute(pool)
            .await?;
        }
    }
    Ok(())
}

#[async_trait]
impl EventStore for SqliteStore {
    async fn append_event(
        &self,
        event_type: &str,
        payload: &serde_json::Value,
    ) -> Result<(), GatewayError> {
        sqlx::query("INSERT INTO gateway_events(event_type, payload, created_at) VALUES (?, ?, ?)")
            .bind(event_type)
            .bind(payload.to_string())
            .bind(Utc::now().to_rfc3339())
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

#[async_trait]
impl ApiSpecRepository for SqliteStore {
    async fn save(&self, spec: ApiSpec) -> Result<(), GatewayError> {
        sqlx::query(
            r#"INSERT INTO api_specs
            (id, name, base_url, source_url, raw_spec, operations, credential_path, created_at, tenant_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (id) DO UPDATE SET
              name = excluded.name,
              base_url = excluded.base_url,
              source_url = excluded.source_url,
              raw_spec = excluded.raw_spec,
              operations = excluded.operations,
              credential_path = excluded.credential_path,
              created_at = excluded.created_at,
              tenant_id = excluded.tenant_id"#,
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
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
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
            "SELECT id,name,base_url,source_url,raw_spec,operations,credential_path,created_at,tenant_id FROM api_specs WHERE id=?",
        )
        .bind(id.0.to_string())
        .fetch_optional(&self.pool)
        .await?;

        row.map(api_spec_from_row).transpose()
    }

    async fn find_for_calls(&self, id: ApiSpecId) -> Result<Option<SpecForCalls>, GatewayError> {
        let row = sqlx::query(
            "SELECT id,name,base_url,operations,credential_path,tenant_id FROM api_specs WHERE id=?",
        )
        .bind(id.0.to_string())
        .fetch_optional(&self.pool)
        .await?;

        row.map(spec_for_calls_from_row).transpose()
    }

    async fn find_by_source_url(&self, url: &str) -> Result<Option<SpecForCalls>, GatewayError> {
        let row = sqlx::query(
            "SELECT id,name,base_url,operations,credential_path,tenant_id FROM api_specs WHERE source_url=?",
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
            "SELECT id,name,source_url FROM api_specs WHERE tenant_id=?1 OR (tenant_id IS NULL AND NOT EXISTS (SELECT 1 FROM api_specs own WHERE own.tenant_id=?1 AND own.name=api_specs.name)) ORDER BY name",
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
        sqlx::query("DELETE FROM api_specs WHERE id=?")
            .bind(id.0.to_string())
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

fn spec_for_calls_from_row(row: sqlx::sqlite::SqliteRow) -> Result<SpecForCalls, GatewayError> {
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

fn api_spec_from_row(row: sqlx::sqlite::SqliteRow) -> Result<ApiSpec, GatewayError> {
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
impl ToolWorkflowRepository for SqliteStore {
    async fn save(&self, workflow: ToolWorkflow) -> Result<(), GatewayError> {
        sqlx::query(
            r#"INSERT INTO workflows
            (id, name, description, input_schema, api_spec_id, steps, created_at, tenant_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (id) DO UPDATE SET
              name = excluded.name,
              description = excluded.description,
              input_schema = excluded.input_schema,
              api_spec_id = excluded.api_spec_id,
              steps = excluded.steps,
              created_at = excluded.created_at,
              tenant_id = excluded.tenant_id"#,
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
            "SELECT id,name,description,input_schema,api_spec_id,steps,created_at,tenant_id FROM workflows WHERE id=?",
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
            "SELECT id,name,description,input_schema,api_spec_id,steps,created_at,tenant_id FROM workflows WHERE name=?1 AND (tenant_id=?2 OR tenant_id IS NULL) ORDER BY tenant_id IS NULL LIMIT 1",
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
            "SELECT id,name,description,input_schema FROM workflows WHERE tenant_id=?1 OR (tenant_id IS NULL AND NOT EXISTS (SELECT 1 FROM workflows own WHERE own.tenant_id=?1 AND own.name=workflows.name)) ORDER BY name",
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
        sqlx::query("DELETE FROM workflows WHERE id=?")
            .bind(id.0.to_string())
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

fn workflow_from_row(row: sqlx::sqlite::SqliteRow) -> Result<ToolWorkflow, GatewayError> {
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
impl EphemeralCliToolRepository for SqliteStore {
    async fn save(&self, tool: EphemeralCliTool) -> Result<(), GatewayError> {
        tool.validate()?;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            r#"INSERT INTO cli_tools
            (name, description, docker_image, allowed_subcommands, require_semantic_judge, default_timeout_seconds, registry_credential_path, credential, egress_hosts, tenant_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT {} DO UPDATE SET
              description = excluded.description,
              docker_image = excluded.docker_image,
              allowed_subcommands = excluded.allowed_subcommands,
              require_semantic_judge = excluded.require_semantic_judge,
              default_timeout_seconds = excluded.default_timeout_seconds,
              registry_credential_path = excluded.registry_credential_path,
              credential = excluded.credential,
              egress_hosts = excluded.egress_hosts"#,
            name_conflict_target(tool.tenant_id.as_deref())
        )))
        .bind(tool.name)
        .bind(tool.description)
        .bind(tool.docker_image)
        .bind(serde_json::to_string(&tool.allowed_subcommands)?)
        .bind(i64::from(tool.require_semantic_judge))
        .bind(i64::from(tool.default_timeout_seconds))
        .bind(
            tool.registry_credential_path
                .map(|v| serde_json::to_string(&v))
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
            "SELECT name,description,docker_image,allowed_subcommands,require_semantic_judge,default_timeout_seconds,registry_credential_path,credential,egress_hosts,tenant_id FROM cli_tools WHERE name=?1 AND (tenant_id=?2 OR tenant_id IS NULL) ORDER BY tenant_id IS NULL LIMIT 1",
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
            "SELECT name,description,docker_image,allowed_subcommands,require_semantic_judge,egress_hosts,credential FROM cli_tools WHERE tenant_id=?1 OR (tenant_id IS NULL AND NOT EXISTS (SELECT 1 FROM cli_tools own WHERE own.tenant_id=?1 AND own.name=cli_tools.name)) ORDER BY name",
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
        sqlx::query("DELETE FROM cli_tools WHERE name=?1 AND tenant_id IS ?2")
            .bind(name)
            .bind(tenant)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

fn cli_tool_from_row(row: sqlx::sqlite::SqliteRow) -> Result<EphemeralCliTool, GatewayError> {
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
        require_semantic_judge: row.try_get::<i64, _>("require_semantic_judge")? != 0,
        default_timeout_seconds: row.try_get::<i64, _>("default_timeout_seconds")? as u32,
        registry_credential_path: registry_path
            .map(|v| serde_json::from_str(&v))
            .transpose()?,
        credential: credential.map(|v| serde_json::from_str(&v)).transpose()?,
        tenant_id: row.try_get("tenant_id")?,
    })
}

#[async_trait]
impl SealSessionRepository for SqliteStore {
    async fn save(&self, session: SealSessionRecord) -> Result<(), GatewayError> {
        sqlx::query(
            "INSERT OR REPLACE INTO seal_sessions(execution_id, agent_id, security_context, public_key_b64, security_token, session_status, expires_at, allowed_tool_patterns, tenant_id, volumes) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, COALESCE(?10, (SELECT volumes FROM seal_sessions WHERE execution_id=?1)))",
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
            "SELECT execution_id,agent_id,security_context,public_key_b64,security_token,session_status,expires_at,allowed_tool_patterns,tenant_id,volumes FROM seal_sessions WHERE execution_id=?",
        )
        .bind(execution_id)
        .fetch_optional(&self.pool)
        .await?;

        row.map(seal_session_from_sqlite_row).transpose()
    }

    async fn list_active_for_tenant(
        &self,
        tenant_id: Option<&str>,
    ) -> Result<Vec<SealSessionRecord>, GatewayError> {
        let now = session_expiry_text(Utc::now());
        let rows = if let Some(tid) = tenant_id {
            sqlx::query(
                "SELECT execution_id,agent_id,security_context,public_key_b64,security_token,session_status,expires_at,allowed_tool_patterns,tenant_id,volumes FROM seal_sessions WHERE session_status='\"Active\"' AND expires_at > ? AND (tenant_id=? OR tenant_id IS NULL)",
            )
            .bind(now)
            .bind(tid)
            .fetch_all(&self.pool)
            .await?
        } else {
            sqlx::query(
                "SELECT execution_id,agent_id,security_context,public_key_b64,security_token,session_status,expires_at,allowed_tool_patterns,tenant_id,volumes FROM seal_sessions WHERE session_status='\"Active\"' AND expires_at > ?",
            )
            .bind(now)
            .fetch_all(&self.pool)
            .await?
        };
        rows.into_iter().map(seal_session_from_sqlite_row).collect()
    }

    async fn delete_by_execution_id(&self, execution_id: &str) -> Result<bool, GatewayError> {
        let result = sqlx::query(
            "UPDATE seal_sessions SET session_status='\"Revoked\"' WHERE execution_id=? AND session_status='\"Active\"'",
        )
        .bind(execution_id)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn count_active(&self, now: chrono::DateTime<Utc>) -> Result<u64, GatewayError> {
        let count: i64 = sqlx::query(
            "SELECT COUNT(*) FROM seal_sessions WHERE session_status='\"Active\"' AND expires_at > ?",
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
                 SELECT execution_id FROM seal_sessions WHERE expires_at < ? LIMIT ?\
             )",
        )
        .bind(session_expiry_text(before))
        .bind(i64::from(limit))
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected())
    }
}

fn seal_session_from_sqlite_row(
    r: sqlx::sqlite::SqliteRow,
) -> Result<SealSessionRecord, GatewayError> {
    Ok(SealSessionRecord {
        execution_id: r.try_get("execution_id")?,
        agent_id: r.try_get("agent_id")?,
        security_context: r.try_get("security_context")?,
        public_key_b64: r.try_get("public_key_b64")?,
        security_token: r.try_get("security_token")?,
        session_status: serde_json::from_str(&r.try_get::<String, _>("session_status")?)?,
        expires_at: chrono::DateTime::parse_from_rfc3339(&r.try_get::<String, _>("expires_at")?)
            .map_err(|e| GatewayError::Serialization(e.to_string()))?
            .with_timezone(&Utc),
        allowed_tool_patterns: serde_json::from_str(
            &r.try_get::<String, _>("allowed_tool_patterns")?,
        )?,
        tenant_id: r.try_get("tenant_id")?,
        volumes: r
            .try_get::<Option<String>, _>("volumes")?
            .map(|volumes| serde_json::from_str(&volumes))
            .transpose()?,
    })
}

#[async_trait]
impl SecurityContextRepository for SqliteStore {
    async fn save(&self, context: SecurityContext) -> Result<(), GatewayError> {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            r#"INSERT INTO security_contexts(name, capabilities, deny_list, description, tenant_id, cli_egress, source)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT {} DO UPDATE SET
              capabilities = excluded.capabilities,
              deny_list = excluded.deny_list,
              description = excluded.description,
              cli_egress = excluded.cli_egress,
              source = excluded.source"#,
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
        sqlx::query("DELETE FROM security_contexts WHERE name=?1 AND tenant_id IS ?2")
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
            "SELECT name, capabilities, deny_list, description, tenant_id, cli_egress, source FROM security_contexts WHERE name = ?1 AND (tenant_id=?2 OR tenant_id IS NULL) ORDER BY tenant_id IS NULL LIMIT 1",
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
            "SELECT name, capabilities, deny_list, description, tenant_id, cli_egress, source FROM security_contexts WHERE tenant_id=?1 OR (tenant_id IS NULL AND NOT EXISTS (SELECT 1 FROM security_contexts own WHERE own.tenant_id=?1 AND own.name=security_contexts.name)) ORDER BY name",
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
impl JtiRepository for SqliteStore {
    async fn record_message(
        &self,
        jti: &str,
        message_sha256: &str,
        expires_at: chrono::DateTime<Utc>,
    ) -> Result<bool, GatewayError> {
        let result = sqlx::query("INSERT OR IGNORE INTO seen_jtis (jti, expires_at) VALUES (?, ?)")
            .bind(format!("{jti}:{message_sha256}"))
            .bind(expires_at.to_rfc3339())
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    async fn cleanup_expired(&self) -> Result<u64, GatewayError> {
        let result = sqlx::query("DELETE FROM seen_jtis WHERE expires_at < ?")
            .bind(Utc::now().to_rfc3339())
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected())
    }
}

#[cfg(test)]
mod tests {
    use super::SqliteStore;

    /// `SqliteStore::new` executes `schema.sql` on every connect, so the schema
    /// must apply cleanly to a database an earlier process already created.
    /// Observed 2026-10-23 on an `aegis init` stack whose SQLite volume survived
    /// an upgrade: the gateway crash-looped on "table seen_jtis already exists".
    #[tokio::test]
    async fn new_connects_twice_to_the_same_database_file() {
        let dir = std::env::temp_dir().join(format!(
            "aegis-seal-gateway-sqlite-{}",
            uuid::Uuid::new_v4()
        ));
        let url = format!("sqlite://{}", dir.join("gateway.db").display());

        SqliteStore::new(&url)
            .await
            .expect("the first connect creates the schema");
        let second = SqliteStore::new(&url).await;
        let _ = std::fs::remove_dir_all(&dir);

        second.expect("the second connect reuses the schema it finds");
    }

    /// A database an earlier gateway made, whose `cli_tools` has no
    /// `credential` column, gains it on connect, and a tool with a credential
    /// saves and reads back (ADR-167 D11.2).
    #[tokio::test]
    async fn an_earlier_database_gains_the_cli_tool_credential_column() {
        use crate::domain::{CliToolCredential, EphemeralCliTool, EphemeralCliToolRepository};
        let dir = std::env::temp_dir().join(format!(
            "aegis-seal-gateway-sqlite-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let url = format!("sqlite://{}", dir.join("gateway.db").display());
        {
            let options = <sqlx::sqlite::SqliteConnectOptions as std::str::FromStr>::from_str(&url)
                .expect("url")
                .create_if_missing(true);
            let pool = sqlx::SqlitePool::connect_with(options).await.expect("pool");
            sqlx::query(
                "CREATE TABLE cli_tools (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, description TEXT NOT NULL, docker_image TEXT NOT NULL, allowed_subcommands TEXT NOT NULL, require_semantic_judge INTEGER NOT NULL, default_timeout_seconds INTEGER NOT NULL, registry_credential_path TEXT, tenant_id TEXT)",
            )
            .execute(&pool)
            .await
            .expect("an earlier cli_tools");
            pool.close().await;
        }
        let store = SqliteStore::new(&url).await.expect("connect");
        let credential = CliToolCredential::TenantSecret {
            path: "cloudflare/pages-deploy".to_string(),
            field: "token".to_string(),
            env: "CLOUDFLARE_API_TOKEN".to_string(),
        };
        store
            .save(EphemeralCliTool {
                egress_hosts: vec![],
                name: "wrangler-pages-deploy".to_string(),
                description: "deploy".to_string(),
                docker_image: "example/wrangler:1".to_string(),
                allowed_subcommands: vec!["pages".to_string()],
                require_semantic_judge: false,
                default_timeout_seconds: 60,
                registry_credential_path: None,
                credential: Some(credential.clone()),
                tenant_id: Some("tenant-a".to_string()),
            })
            .await
            .expect("save");
        let read = EphemeralCliToolRepository::find_by_name(
            &store,
            Some("tenant-a"),
            "wrangler-pages-deploy",
        )
        .await
        .expect("read")
        .expect("found");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(read.credential, Some(credential));
    }

    /// **Active means status Active and not yet expired**, in the SQLite
    /// store as in Postgres; and the purge removes what expired before the
    /// cutoff, whatever its status.
    #[tokio::test]
    async fn sqlite_active_count_list_and_purge_honour_expiry() {
        use crate::domain::{
            purge_expired_sessions, SealSessionRecord, SealSessionRepository, SealSessionStatus,
        };
        use chrono::Utc;

        let dir = std::env::temp_dir().join(format!(
            "aegis-seal-gateway-sqlite-{}",
            uuid::Uuid::new_v4()
        ));
        let url = format!("sqlite://{}", dir.join("gateway.db").display());
        let store = SqliteStore::new(&url).await.expect("a store");
        let now = Utc::now();
        let hour = chrono::Duration::hours(1);
        for (id, status, expires_at) in [
            ("live", SealSessionStatus::Active, now + hour),
            ("expired", SealSessionStatus::Active, now - hour),
            ("long-expired", SealSessionStatus::Active, now - hour * 3),
            ("revoked", SealSessionStatus::Revoked, now + hour),
        ] {
            SealSessionRepository::save(
                &store,
                SealSessionRecord {
                    execution_id: id.to_string(),
                    agent_id: "agent".to_string(),
                    security_context: "ctx".to_string(),
                    public_key_b64: "AAAA".to_string(),
                    security_token: "token".to_string(),
                    session_status: status,
                    expires_at,
                    allowed_tool_patterns: vec!["*".to_string()],
                    tenant_id: None,
                    volumes: None,
                },
            )
            .await
            .expect("save");
        }

        let count = store.count_active(now).await.expect("count");
        let listed: Vec<String> = store
            .list_active_for_tenant(None)
            .await
            .expect("list")
            .into_iter()
            .map(|s| s.execution_id)
            .collect();
        let removed = purge_expired_sessions(&store, now - hour * 2, std::time::Duration::ZERO)
            .await
            .expect("purge");
        let remaining = store.find_by_execution_id("expired").await.expect("find");
        let gone = store
            .find_by_execution_id("long-expired")
            .await
            .expect("find");
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(count, 1, "the gauge's count");
        assert_eq!(listed, vec!["live".to_string()], "the operator's list");
        assert_eq!(removed, 1, "only the session expired before the cutoff");
        assert!(remaining.is_some(), "a session inside the grace is kept");
        assert!(
            gone.is_none(),
            "a session expired before the cutoff is purged"
        );
    }
}
