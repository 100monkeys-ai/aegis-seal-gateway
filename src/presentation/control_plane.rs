use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::Semaphore;

use crate::domain::{
    ApiSpec, ApiSpecId, Capability, CredentialResolutionPath, EphemeralCliTool, GatewayEvent,
    SealSessionRecord, SealSessionView, SecurityContext, ToolWorkflow, WorkflowId,
};
use crate::infrastructure::auth::TenantContext;
use crate::infrastructure::errors::{GatewayError, RefusalCode, SealCode, SealErrorResponse};
use crate::infrastructure::http_client::HttpClient;
use crate::infrastructure::openapi::parse_operations;
use crate::presentation::state::AppState;
use crate::presentation::tenant_scope::{
    change, claim, ensure_workflow_spec, reach, read, session_reach, Reach,
};

/// Two specs are fetched and stored at a time, and a further one waits: each
/// is up to 32 MiB, and several times that once it is parsed.
static SPEC_PLACES: Semaphore = Semaphore::const_new(2);

#[derive(Deserialize, utoipa::ToSchema)]
pub struct RegisterSpecRequest {
    pub name: String,
    pub base_url: String,
    pub source_url: Option<String>,
    pub inline_json: Option<Value>,
    pub source_fetch_url: Option<String>,
    pub credential_path: CredentialResolutionPath,
}

#[utoipa::path(
    post,
    path = "/v1/specs",
    tag = "API Specs",
    request_body = RegisterSpecRequest,
    responses(
        (status = 200, description = "Spec registered"),
        (status = 409, description = "A spec of this name is already registered in the caller's namespace"),
        (status = 400, description = "Validation error"),
        (status = 401, description = "Unauthorized"),
    ),
    security(("bearer_jwt" = [])),
)]

pub async fn register_spec(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(req): Json<RegisterSpecRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_registrar(&tenant)?;
    if tenant.tenant_id.is_some() && req.credential_path.is_a_persons() {
        return Err(error_response(GatewayError::Validation(
            "a workspace's own API never acts with a person's credential: its credential_path must \
             be StaticRef or SystemJit"
                .to_string(),
        )));
    }
    if let Some(source_url) = req.source_url.as_ref() {
        let existing = state
            .specs
            .find_by_source_url(source_url)
            .await
            .map_err(error_response)?
            .filter(|spec| {
                reach(tenant.tenant_id.as_deref(), spec.tenant_id.as_deref()) != Reach::None
            });
        if let Some(spec) = existing {
            if let Some(why) = spec.address_refusal() {
                return Err(error_response(GatewayError::Conflict(why)));
            }
            return Ok(Json(
                json!({"id": spec.id.0.to_string(), "deduplicated": true}),
            ));
        }
    }

    // The place is kept until the spec is stored.
    let (raw_spec, _place) = if let Some(inline) = req.inline_json {
        (inline, None)
    } else if let Some(url) = req.source_fetch_url {
        // The registrar names the URL, so it is fetched under the address,
        // redirect and proxy rules of the API client (zaru ITEM-1527), not
        // with a default client that dials anything and follows redirects.
        let place = SPEC_PLACES
            .acquire()
            .await
            .map_err(|e| error_response(GatewayError::Internal(e.to_string())))?;
        let spec = HttpClient::new()
            .map_err(error_response)?
            .get_json(&url)
            .await
            .map_err(error_response)?;
        (spec, Some(place))
    } else {
        return Err(error_response(GatewayError::Validation(
            "provide inline_json or source_fetch_url".to_string(),
        )));
    };

    let operations = parse_operations(&raw_spec).map_err(error_response)?;
    let mut spec = ApiSpec::new(
        req.name,
        req.base_url,
        req.source_url,
        raw_spec,
        operations,
        req.credential_path,
    )
    .map_err(error_response)?;
    spec.tenant_id = tenant.tenant_id;

    let id = spec.id;
    let name = spec.name.clone();
    state.specs.save(spec).await.map_err(error_response)?;
    state
        .audit_store
        .append_event(
            "ApiSpecRegistered",
            &serde_json::to_value(GatewayEvent::ApiSpecRegistered {
                spec_id: id,
                name,
                registered_by: "operator".to_string(),
                registered_at: chrono::Utc::now(),
            })
            .map_err(|e| error_response(GatewayError::Serialization(e.to_string())))?,
        )
        .await
        .map_err(error_response)?;

    Ok(Json(json!({"id": id.0.to_string()})))
}

#[utoipa::path(
    get,
    path = "/v1/specs",
    tag = "API Specs",
    responses(
        (status = 200, description = "List of registered API specs"),
        (status = 401, description = "Unauthorized"),
    ),
    security(("bearer_jwt" = [])),
)]
pub async fn list_specs(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let specs = state
        .specs
        .list_for_tenant(tenant.tenant_id.as_deref())
        .await
        .map_err(error_response)?;
    Ok(Json(json!(specs)))
}

#[utoipa::path(
    get,
    path = "/v1/specs/{id}",
    tag = "API Specs",
    params(("id" = String, Path, description = "API spec UUID")),
    responses(
        (status = 200, description = "API spec details"),
        (status = 404, description = "Not found, or another tenant's"),
        (status = 401, description = "Unauthorized"),
    ),
    security(("bearer_jwt" = [])),
)]
pub async fn get_spec(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Path(id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let parsed = parse_api_spec_id(&id).map_err(error_response)?;
    let found = state
        .specs
        .find_by_id(parsed)
        .await
        .map_err(error_response)?;
    let caller = tenant.tenant_id.as_deref();
    let spec =
        read(found, |s| reach(caller, s.tenant_id.as_deref()), "spec").map_err(error_response)?;
    Ok(Json(json!(spec)))
}

#[utoipa::path(
    delete,
    path = "/v1/specs/{id}",
    tag = "API Specs",
    params(("id" = String, Path, description = "API spec UUID")),
    responses(
        (status = 200, description = "Deleted"),
        (status = 403, description = "A global spec, to a tenant's operator"),
        (status = 404, description = "Not found, or another tenant's"),
        (status = 401, description = "Unauthorized"),
    ),
    security(("bearer_jwt" = [])),
)]
pub async fn delete_spec(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Path(id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_registrar(&tenant)?;
    let parsed = parse_api_spec_id(&id).map_err(error_response)?;
    let found = state
        .specs
        .find_for_calls(parsed)
        .await
        .map_err(error_response)?;
    let caller = tenant.tenant_id.as_deref();
    let spec =
        change(found, |s| reach(caller, s.tenant_id.as_deref()), "spec").map_err(error_response)?;
    state.specs.delete(parsed).await.map_err(error_response)?;
    audit_deletion(
        &state,
        "ApiSpecDeleted",
        GatewayEvent::ApiSpecDeleted {
            spec_id: parsed,
            name: spec.name,
            tenant_id: spec.tenant_id,
            deleted_at: chrono::Utc::now(),
        },
    )
    .await?;
    Ok(Json(json!({"deleted": true})))
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct RegisterWorkflowRequest {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
    pub api_spec_id: String,
    pub steps: Vec<crate::domain::WorkflowStep>,
}

#[utoipa::path(
    post,
    path = "/v1/workflows",
    tag = "Workflows",
    request_body = RegisterWorkflowRequest,
    responses(
        (status = 200, description = "Workflow registered"),
        (status = 400, description = "Validation error"),
        (status = 409, description = "A workflow of this name is already registered in the caller's namespace"),
        (status = 401, description = "Unauthorized"),
    ),
    security(("bearer_jwt" = [])),
)]
pub async fn register_workflow(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(req): Json<RegisterWorkflowRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_registrar(&tenant)?;
    let api_spec_id = parse_api_spec_id(&req.api_spec_id).map_err(error_response)?;
    ensure_workflow_spec(&state, tenant.tenant_id.as_deref(), api_spec_id, &req.steps)
        .await
        .map_err(error_response)?;
    let mut workflow = ToolWorkflow::new(
        req.name,
        req.description,
        req.input_schema,
        api_spec_id,
        req.steps,
    )
    .map_err(error_response)?;
    workflow.tenant_id = tenant.tenant_id;
    let id = workflow.id;
    let step_count = workflow.steps.len();
    let name = workflow.name.clone();
    state
        .workflows
        .save(workflow)
        .await
        .map_err(error_response)?;
    state
        .audit_store
        .append_event(
            "WorkflowRegistered",
            &serde_json::to_value(GatewayEvent::WorkflowRegistered {
                workflow_id: id,
                name,
                step_count,
                registered_by: "operator".to_string(),
                registered_at: chrono::Utc::now(),
            })
            .map_err(|e| error_response(GatewayError::Serialization(e.to_string())))?,
        )
        .await
        .map_err(error_response)?;
    Ok(Json(json!({"id": id.0.to_string()})))
}

#[utoipa::path(
    get,
    path = "/v1/workflows",
    tag = "Workflows",
    responses(
        (status = 200, description = "List of registered workflows"),
        (status = 401, description = "Unauthorized"),
    ),
    security(("bearer_jwt" = [])),
)]
pub async fn list_workflows(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let list = state
        .workflows
        .list_for_tenant(tenant.tenant_id.as_deref())
        .await
        .map_err(error_response)?;
    Ok(Json(json!(list)))
}

#[utoipa::path(
    get,
    path = "/v1/workflows/{id}",
    tag = "Workflows",
    params(("id" = String, Path, description = "Workflow UUID")),
    responses(
        (status = 200, description = "Workflow details"),
        (status = 404, description = "Not found, or another tenant's"),
        (status = 401, description = "Unauthorized"),
    ),
    security(("bearer_jwt" = [])),
)]
pub async fn get_workflow(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Path(id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let parsed = parse_workflow_id(&id).map_err(error_response)?;
    let found = state
        .invocation_service
        .find_workflow_by_id(parsed)
        .await
        .map_err(error_response)?;
    let caller = tenant.tenant_id.as_deref();
    let workflow = read(found, |w| reach(caller, w.tenant_id.as_deref()), "workflow")
        .map_err(error_response)?;
    Ok(Json(json!(workflow)))
}

#[utoipa::path(
    delete,
    path = "/v1/workflows/{id}",
    tag = "Workflows",
    params(("id" = String, Path, description = "Workflow UUID")),
    responses(
        (status = 200, description = "Deleted"),
        (status = 403, description = "A global workflow, to a tenant's operator"),
        (status = 404, description = "Not found, or another tenant's"),
        (status = 401, description = "Unauthorized"),
    ),
    security(("bearer_jwt" = [])),
)]
pub async fn delete_workflow(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Path(id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_registrar(&tenant)?;
    let parsed = parse_workflow_id(&id).map_err(error_response)?;
    let found = state
        .workflows
        .find_by_id(parsed)
        .await
        .map_err(error_response)?;
    let caller = tenant.tenant_id.as_deref();
    let workflow = change(found, |w| reach(caller, w.tenant_id.as_deref()), "workflow")
        .map_err(error_response)?;
    state
        .workflows
        .delete(parsed)
        .await
        .map_err(error_response)?;
    audit_deletion(
        &state,
        "WorkflowDeleted",
        GatewayEvent::WorkflowDeleted {
            workflow_id: parsed,
            name: workflow.name,
            tenant_id: workflow.tenant_id,
            deleted_at: chrono::Utc::now(),
        },
    )
    .await?;
    Ok(Json(json!({"deleted": true})))
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct RegisterCliToolRequest {
    pub name: String,
    pub description: String,
    pub docker_image: String,
    pub allowed_subcommands: Vec<String>,
    pub require_semantic_judge: bool,
    pub default_timeout_seconds: u32,
    pub registry_credential_path: Option<crate::domain::CredentialResolutionPath>,
    /// The secret the tool's container runs with (ADR-167 D11.2): where it
    /// is in the caller's vault, and the environment variable it is set as.
    #[serde(default)]
    pub credential: Option<crate::domain::CliToolCredential>,
    /// The hosts the tool's container reaches (ADR-167 D11.3). Empty or
    /// absent: none, and it runs with no network. Declared, not yet
    /// enforced: a tool that reaches the network reaches all of it.
    #[serde(default)]
    pub egress_hosts: Vec<String>,
}

#[utoipa::path(
    post,
    path = "/v1/cli-tools",
    tag = "CLI Tools",
    request_body = RegisterCliToolRequest,
    responses(
        (status = 200, description = "CLI tool registered"),
        (status = 400, description = "Validation error"),
        (status = 403, description = "The name is a global tool's, to a tenant's operator"),
        (status = 409, description = "The name was taken in the caller's namespace by a concurrent registration"),
        (status = 401, description = "Unauthorized"),
    ),
    security(("bearer_jwt" = [])),
)]
pub async fn register_cli_tool(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(req): Json<RegisterCliToolRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_registrar(&tenant)?;
    let tool = EphemeralCliTool {
        egress_hosts: req.egress_hosts,
        name: req.name,
        description: req.description,
        docker_image: req.docker_image,
        allowed_subcommands: req.allowed_subcommands,
        require_semantic_judge: req.require_semantic_judge,
        default_timeout_seconds: req.default_timeout_seconds,
        registry_credential_path: req.registry_credential_path,
        credential: req.credential,
        tenant_id: tenant.tenant_id.clone(),
    };
    tool.validate().map_err(error_response)?;
    let caller = tenant.tenant_id.as_deref();
    let existing = state
        .cli_tools
        .find_by_name(caller, &tool.name)
        .await
        .map_err(error_response)?;
    claim(
        existing.as_ref(),
        |t| reach(caller, t.tenant_id.as_deref()),
        "cli tool",
    )
    .map_err(error_response)?;
    let event_name = tool.name.clone();
    let event_image = tool.docker_image.clone();
    state.cli_tools.save(tool).await.map_err(error_response)?;
    state
        .audit_store
        .append_event(
            "CliToolRegistered",
            &serde_json::to_value(GatewayEvent::CliToolRegistered {
                name: event_name,
                docker_image: event_image,
                registered_at: chrono::Utc::now(),
            })
            .map_err(|e| error_response(GatewayError::Serialization(e.to_string())))?,
        )
        .await
        .map_err(error_response)?;
    Ok(Json(json!({"saved": true})))
}

/// The key a CLI tool's tenant secret is sealed to (ADR-167 D11.2): HPKE
/// base mode, the suite it names, the X25519 public key in base64. It is
/// made per process; after a restart a value sealed to the earlier key is
/// refused `CREDENTIAL_KEY_STALE`, and the sealer fetches this again.
#[utoipa::path(
    get,
    path = "/v1/seal/credential-key",
    tag = "SEAL",
    responses(
        (status = 200, description = "The suite and the X25519 public key"),
        (status = 401, description = "Unauthorized"),
    ),
    security(("bearer_jwt" = [])),
)]
pub async fn get_credential_key(
    State(state): State<AppState>,
) -> Json<crate::infrastructure::credential_seal::PublishedCredentialKey> {
    Json(state.credential_key.published())
}

#[utoipa::path(
    get,
    path = "/v1/cli-tools",
    tag = "CLI Tools",
    responses(
        (status = 200, description = "List of registered CLI tools"),
        (status = 401, description = "Unauthorized"),
    ),
    security(("bearer_jwt" = [])),
)]
pub async fn list_cli_tools(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let list = state
        .cli_tools
        .list_for_tenant(tenant.tenant_id.as_deref())
        .await
        .map_err(error_response)?;
    Ok(Json(json!(list)))
}

#[utoipa::path(
    delete,
    path = "/v1/cli-tools/{name}",
    tag = "CLI Tools",
    params(("name" = String, Path, description = "CLI tool name")),
    responses(
        (status = 200, description = "Deleted"),
        (status = 403, description = "A global tool, to a tenant's operator"),
        (status = 404, description = "Not found, or another tenant's"),
        (status = 401, description = "Unauthorized"),
    ),
    security(("bearer_jwt" = [])),
)]
pub async fn delete_cli_tool(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Path(name): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_registrar(&tenant)?;
    let caller = tenant.tenant_id.as_deref();
    let found = state
        .cli_tools
        .find_by_name(caller, &name)
        .await
        .map_err(error_response)?;
    let tool = change(found, |t| reach(caller, t.tenant_id.as_deref()), "cli tool")
        .map_err(error_response)?;
    state
        .cli_tools
        .delete(caller, &name)
        .await
        .map_err(error_response)?;
    audit_deletion(
        &state,
        "CliToolDeleted",
        GatewayEvent::CliToolDeleted {
            name: tool.name,
            tenant_id: tool.tenant_id,
            deleted_at: chrono::Utc::now(),
        },
    )
    .await?;
    Ok(Json(json!({"deleted": true})))
}

/// Refuse a registration's creation or deletion (403) to a caller that is
/// not a registrar: only an `aegis:admin` bound to no tenant and the
/// delegating orchestrator service account create or delete one directly
/// (DEC-84 clause 5; `auth::may_register`; aegis-architecture ITEM-94).
fn require_registrar(tenant: &TenantContext) -> Result<(), (StatusCode, Json<Value>)> {
    if tenant.registrar {
        Ok(())
    } else {
        Err(error_response(GatewayError::Forbidden))
    }
}

/// Append a deletion's event to the audit store; a deletion that cannot be
/// audited answers an error, as a registration that cannot be does
/// (DEC-84 clause 5).
async fn audit_deletion(
    state: &AppState,
    event_type: &str,
    event: GatewayEvent,
) -> Result<(), (StatusCode, Json<Value>)> {
    let payload = serde_json::to_value(event)
        .map_err(|e| error_response(GatewayError::Serialization(e.to_string())))?;
    state
        .audit_store
        .append_event(event_type, &payload)
        .await
        .map_err(error_response)
}

#[utoipa::path(
    get,
    path = "/v1/tools",
    tag = "Tools",
    responses(
        (status = 200, description = "Unified tool listing with kind, schema, tags, and category"),
        (status = 401, description = "Unauthorized"),
    ),
    security(("bearer_jwt" = [])),
)]
pub async fn list_tools(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let workflows = state
        .workflows
        .list_for_tenant(tenant.tenant_id.as_deref())
        .await
        .map_err(error_response)?;
    let cli_tools = state
        .cli_tools
        .list_for_tenant(tenant.tenant_id.as_deref())
        .await
        .map_err(error_response)?;

    let workflow_tools = workflows.into_iter().map(|workflow| {
        json!({
            "name": workflow.name,
            "description": workflow.description,
            "kind": "workflow",
            "input_schema": workflow.input_schema,
            "tags": ["workflow"],
            "category": "external",
        })
    });
    let cli_tool_entries = cli_tools.into_iter().map(|tool| {
        let mut tags = vec!["cli"];
        if tool.require_semantic_judge {
            tags.push("judged");
        }
        let input_schema = json!({
            "type": "object",
            "properties": {
                "subcommand": {
                    "type": "string",
                    "enum": tool.allowed_subcommands,
                },
                "args": {
                    "type": "array",
                    "items": { "type": "string" },
                },
            },
            "required": ["subcommand"],
        });
        json!({
            "name": tool.name,
            "description": tool.description,
            "kind": "cli",
            "input_schema": input_schema,
            "tags": tags,
            "category": "external",
        })
    });

    let native_tool_entries = crate::application::native_tools::native_tool_catalog()
        .into_iter()
        .map(|meta| {
            json!({
                "name": meta.name,
                "description": meta.description,
                "kind": "native",
                "input_schema": meta.input_schema,
                "tags": ["native", "volume"],
                "category": "internal",
            })
        });

    let all = workflow_tools
        .into_iter()
        .chain(cli_tool_entries)
        .chain(native_tool_entries)
        .collect::<Vec<_>>();
    Ok(Json(json!(all)))
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct UpsertSealSessionRequest {
    pub execution_id: String,
    pub agent_id: String,
    pub security_context: String,
    pub public_key_b64: String,
    pub security_token: String,
    pub session_status: Option<crate::domain::SealSessionStatus>,
    pub expires_at: Option<String>,
    pub allowed_tool_patterns: Option<Vec<String>>,
    /// The volumes the execution holds. Left out, a session keeps those it has.
    pub volumes: Option<Vec<crate::domain::SessionVolume>>,
}

#[utoipa::path(
    post,
    path = "/v1/seal/sessions",
    tag = "SEAL Sessions",
    request_body = UpsertSealSessionRequest,
    responses(
        (status = 200, description = "Session saved"),
        (status = 400, description = "Validation error"),
        (status = 403, description = "A global session, to a tenant's operator"),
        (status = 409, description = "Another tenant holds the execution id"),
        (status = 401, description = "Unauthorized"),
    ),
    security(("bearer_jwt" = [])),
)]
pub async fn upsert_seal_session(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(req): Json<UpsertSealSessionRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let existing = state
        .seal_sessions
        .find_by_execution_id(&req.execution_id)
        .await
        .map_err(error_response)?;
    let caller = tenant.tenant_id.as_deref();
    claim(
        existing.as_ref(),
        |s| session_reach(caller, s.tenant_id.as_deref()),
        "session",
    )
    .map_err(error_response)?;
    // A session keeps its owner: the system operator refreshing a tenant's
    // session does not make it global.
    let owner = match existing {
        Some(session) => session.tenant_id,
        None => tenant.tenant_id.clone(),
    };
    state
        .seal_sessions
        .save(SealSessionRecord {
            execution_id: req.execution_id,
            agent_id: req.agent_id,
            security_context: req.security_context,
            public_key_b64: req.public_key_b64,
            security_token: req.security_token,
            session_status: req
                .session_status
                .unwrap_or(crate::domain::SealSessionStatus::Active),
            expires_at: req
                .expires_at
                .as_deref()
                .map(|value| {
                    chrono::DateTime::parse_from_rfc3339(value)
                        .map(|ts| ts.with_timezone(&chrono::Utc))
                        .map_err(|err| {
                            error_response(GatewayError::Validation(format!(
                                "invalid expires_at RFC3339 timestamp: {err}"
                            )))
                        })
                })
                .transpose()?
                .unwrap_or_else(|| chrono::Utc::now() + chrono::Duration::hours(1)),
            allowed_tool_patterns: req
                .allowed_tool_patterns
                .filter(|patterns| !patterns.is_empty())
                .unwrap_or_else(|| vec!["*".to_string()]),
            tenant_id: owner,
            volumes: req.volumes,
        })
        .await
        .map_err(error_response)?;
    Ok(Json(json!({"saved": true})))
}

#[utoipa::path(
    get,
    path = "/v1/seal/sessions",
    tag = "SEAL Sessions",
    responses(
        (status = 200, description = "List of active sessions"),
        (status = 401, description = "Unauthorized"),
    ),
    security(("bearer_jwt" = [])),
)]
pub async fn list_seal_sessions(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let sessions = state
        .seal_sessions
        .list_active_for_tenant(tenant.tenant_id.as_deref())
        .await
        .map_err(error_response)?;
    let sessions: Vec<SealSessionView> = sessions.into_iter().map(SealSessionView::from).collect();
    Ok(Json(json!(sessions)))
}

/// The session `execution_id` names, if the caller may see it: by the list's
/// rule, its tenant's sessions and the system's. Another tenant's session is
/// answered as an absent one, so an id reveals nothing across tenants.
async fn visible_session(
    state: &AppState,
    tenant: &TenantContext,
    execution_id: &str,
) -> Result<Option<SealSessionRecord>, (StatusCode, Json<Value>)> {
    let session = state
        .seal_sessions
        .find_by_execution_id(execution_id)
        .await
        .map_err(error_response)?;
    Ok(session.filter(|s| s.visible_to(tenant.tenant_id.as_deref())))
}

#[utoipa::path(
    get,
    path = "/v1/seal/sessions/{execution_id}",
    tag = "SEAL Sessions",
    params(("execution_id" = String, Path, description = "Execution ID")),
    responses(
        (status = 200, description = "Session details"),
        (status = 404, description = "Not found"),
        (status = 401, description = "Unauthorized"),
    ),
    security(("bearer_jwt" = [])),
)]
pub async fn get_seal_session(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Path(execution_id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    match visible_session(&state, &tenant, &execution_id).await? {
        Some(s) => Ok(Json(json!(SealSessionView::from(s)))),
        None => Err(error_response(GatewayError::NotFound(
            "session not found".to_string(),
        ))),
    }
}

#[utoipa::path(
    delete,
    path = "/v1/seal/sessions/{execution_id}",
    tag = "SEAL Sessions",
    params(("execution_id" = String, Path, description = "Execution ID")),
    responses(
        (status = 200, description = "Session revoked"),
        (status = 404, description = "Not found"),
        (status = 401, description = "Unauthorized"),
    ),
    security(("bearer_jwt" = [])),
)]
pub async fn delete_seal_session(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Path(execution_id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if visible_session(&state, &tenant, &execution_id)
        .await?
        .is_none()
    {
        return Err(error_response(GatewayError::NotFound(
            "session not found".to_string(),
        )));
    }
    let revoked = state
        .seal_sessions
        .delete_by_execution_id(&execution_id)
        .await
        .map_err(error_response)?;
    if revoked {
        Ok(Json(json!({"status": "revoked"})))
    } else {
        Err(error_response(GatewayError::NotFound(
            "session not found or already revoked".to_string(),
        )))
    }
}

#[derive(Deserialize, utoipa::ToSchema)]
pub struct UpsertSecurityContextRequest {
    pub name: String,
    pub capabilities: Vec<Capability>,
    #[serde(default)]
    pub deny_list: Vec<String>,
    #[serde(default)]
    pub description: String,
    /// Whether the CLI tools of calls under this context may reach the
    /// network (ADR-167 D11.3). Absent: `{"mode": "none"}`.
    #[serde(default)]
    pub cli_egress: crate::domain::CliEgress,
}

#[utoipa::path(
    post,
    path = "/v1/security-contexts",
    tag = "Security Contexts",
    request_body = UpsertSecurityContextRequest,
    responses(
        (status = 200, description = "Security context saved"),
        (status = 400, description = "Validation error"),
        (status = 403, description = "The name is a global context's, to a tenant's operator"),
        (status = 409, description = "The name was taken in the caller's namespace by a concurrent registration"),
        (status = 401, description = "Unauthorized"),
    ),
    security(("bearer_jwt" = [])),
)]
pub async fn upsert_security_context(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(req): Json<UpsertSecurityContextRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if req.name.trim().is_empty() {
        return Err(error_response(GatewayError::Validation(
            "security context name cannot be empty".to_string(),
        )));
    }
    // A name the gateway's configuration declares is the configuration's:
    // the API neither changes it nor shadows it with a tenant's own.
    if state
        .security_contexts
        .find_by_name(None, &req.name)
        .await
        .map_err(error_response)?
        .is_some_and(|context| context.source == crate::domain::SecurityContextSource::Config)
    {
        return Err(error_response(GatewayError::Conflict(format!(
            "security context '{}' is declared in the gateway's configuration (spec.security_contexts); change it there",
            req.name
        ))));
    }
    let caller = tenant.tenant_id.as_deref();
    let existing = state
        .security_contexts
        .find_by_name(caller, &req.name)
        .await
        .map_err(error_response)?;
    claim(
        existing.as_ref(),
        |c| reach(caller, c.tenant_id.as_deref()),
        "security context",
    )
    .map_err(error_response)?;
    state
        .security_contexts
        .save(SecurityContext {
            source: Default::default(),
            cli_egress: req.cli_egress,
            name: req.name,
            capabilities: req.capabilities,
            deny_list: req.deny_list,
            description: req.description,
            tenant_id: tenant.tenant_id.clone(),
        })
        .await
        .map_err(error_response)?;
    Ok(Json(json!({"saved": true})))
}

#[utoipa::path(
    get,
    path = "/v1/security-contexts",
    tag = "Security Contexts",
    responses(
        (status = 200, description = "List of security contexts"),
        (status = 401, description = "Unauthorized"),
    ),
    security(("bearer_jwt" = [])),
)]
pub async fn list_security_contexts(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let list = state
        .security_contexts
        .list_for_tenant(tenant.tenant_id.as_deref())
        .await
        .map_err(error_response)?;
    Ok(Json(json!(list)))
}

#[utoipa::path(
    get,
    path = "/v1/security-contexts/{name}",
    tag = "Security Contexts",
    params(("name" = String, Path, description = "Security context name")),
    responses(
        (status = 200, description = "Security context details"),
        (status = 404, description = "Not found, or another tenant's"),
        (status = 401, description = "Unauthorized"),
    ),
    security(("bearer_jwt" = [])),
)]
pub async fn get_security_context(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Path(name): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let caller = tenant.tenant_id.as_deref();
    let found = state
        .security_contexts
        .find_by_name(caller, &name)
        .await
        .map_err(error_response)?;
    let context = read(
        found,
        |c| reach(caller, c.tenant_id.as_deref()),
        "security context",
    )
    .map_err(error_response)?;
    Ok(Json(json!(context)))
}

/// The export the orchestrator imports once (AEGIS DEC-168 C6, C7 step 4):
/// every tenant's own contexts, for the system operator alone. A caller with
/// a tenant, a tenant's operator, is refused, so no tenant reads another's.
pub async fn tenant_context_export(
    caller: Option<&str>,
    contexts: &dyn crate::domain::SecurityContextRepository,
) -> Result<Vec<SecurityContext>, GatewayError> {
    if caller.is_some() {
        return Err(GatewayError::Forbidden);
    }
    contexts.list_tenant_contexts().await
}

#[utoipa::path(
    get,
    path = "/v1/security-context-export",
    tag = "Security Contexts",
    responses(
        (status = 200, description = "Every tenant's own security contexts, for the orchestrator's one-time import (DEC-168 C6)"),
        (status = 403, description = "Not the system operator"),
        (status = 401, description = "Unauthorized"),
    ),
    security(("bearer_jwt" = [])),
)]
pub async fn export_tenant_security_contexts(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let exported = tenant_context_export(
        tenant.tenant_id.as_deref(),
        state.security_contexts.as_ref(),
    )
    .await
    .map_err(error_response)?;
    Ok(Json(
        json!({ "count": exported.len(), "contexts": exported }),
    ))
}

fn parse_api_spec_id(input: &str) -> Result<ApiSpecId, GatewayError> {
    let id = uuid::Uuid::parse_str(input)
        .map_err(|e| GatewayError::Validation(format!("invalid api spec id: {e}")))?;
    Ok(ApiSpecId(id))
}

fn parse_workflow_id(input: &str) -> Result<WorkflowId, GatewayError> {
    let id = uuid::Uuid::parse_str(input)
        .map_err(|e| GatewayError::Validation(format!("invalid workflow id: {e}")))?;
    Ok(WorkflowId(id))
}

/// The standard error answer of a refusal with `code`.
fn seal_refusal(code: SealCode, message: String) -> (StatusCode, Json<Value>) {
    let body =
        SealErrorResponse::new(code, message).with_request_id(uuid::Uuid::new_v4().to_string());
    (code.http_status(), Json(json!(body)))
}

/// The answer to a fault, which is nobody's refusal: a fixed sentence and a
/// request id. The fault's own words go to the log under that id. The answer
/// has this one shape on the agent paths too: the SEAL code registry
/// (ADR-088 §A5) has no code for a gateway's own fault.
fn fault_response(fault: &GatewayError) -> (StatusCode, Json<Value>) {
    let request_id = uuid::Uuid::new_v4().to_string();
    tracing::error!(%request_id, error = %fault, "a request ended in a fault of the gateway");
    let sentence = match fault {
        GatewayError::CliTimeout => "the tool ran longer than its time limit and was stopped",
        GatewayError::Http(_) => {
            "a server this request needs could not be reached, or did not answer as expected"
        }
        _ => "the gateway could not answer this request",
    };
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({"error": sentence, "request_id": request_id})),
    )
}

pub fn error_response(err: GatewayError) -> (StatusCode, Json<Value>) {
    match err {
        GatewayError::Validation(msg) => (StatusCode::BAD_REQUEST, Json(json!({"error": msg}))),
        GatewayError::NotFound(msg) => (StatusCode::NOT_FOUND, Json(json!({"error": msg}))),
        GatewayError::Unauthorized => (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "unauthorized"})),
        ),
        GatewayError::Forbidden => (StatusCode::FORBIDDEN, Json(json!({"error": "forbidden"}))),
        GatewayError::Conflict(msg) => (StatusCode::CONFLICT, Json(json!({"error": msg}))),
        GatewayError::Refused {
            code: RefusalCode::ServiceUnavailable,
            message,
            ..
        } => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": message})),
        ),
        GatewayError::Refused {
            code: RefusalCode::RemoteToolError,
            message,
            ..
        } => (StatusCode::BAD_GATEWAY, Json(json!({"error": message}))),
        GatewayError::Seal { code, message } => seal_refusal(code, message),
        GatewayError::ResponseTooLarge { .. } => {
            seal_refusal(SealCode::NoMatchingCapability, err.to_string())
        }
        // A refusal's message is written for its caller.
        GatewayError::Refused { .. } => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": err.to_string()})),
        ),
        fault => fault_response(&fault),
    }
}

#[cfg(test)]
mod spec_place_tests {
    use std::time::Duration;

    use super::*;
    use crate::domain::CredentialRef;
    use crate::infrastructure::test_tokens::gateway_config_trusting_test_keys;

    #[tokio::test]
    async fn a_third_spec_waits_until_one_of_two_is_done() {
        let dir = std::env::temp_dir().join(format!("gw-spec-places-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let database = format!("sqlite://{}", dir.join("gateway.db").display());
        let (state, _jti) = crate::build_state(gateway_config_trusting_test_keys(&database))
            .await
            .expect("build state");
        // Refused at once when its turn comes: it names a private address.
        let request = RegisterSpecRequest {
            name: "items".to_string(),
            base_url: "https://api.example.com".to_string(),
            source_url: None,
            inline_json: None,
            source_fetch_url: Some("https://127.0.0.1:1/openapi.json".to_string()),
            credential_path: CredentialResolutionPath::StaticRef(CredentialRef {
                key: "items".to_string(),
            }),
        };
        let registrar = TenantContext::new(None, true);

        let both = SPEC_PLACES.acquire_many(2).await.expect("places");
        let registering = register_spec(State(state), Extension(registrar), Json(request));
        tokio::pin!(registering);
        let early = tokio::time::timeout(Duration::from_millis(200), &mut registering).await;
        assert!(early.is_err(), "it did not wait: {early:?}");

        drop(both);
        let (status, _) = registering.await.expect_err("a private address");
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod refusal_answer_tests {
    use super::*;

    /// An API that fails the gateway is no fault of the gateway's own.
    #[test]
    fn an_apis_failure_is_answered_as_a_bad_gateway() {
        let message = "The API's answer is larger than the 8 MiB the gateway reads.";
        let (status, Json(body)) = error_response(GatewayError::refused(
            RefusalCode::RemoteToolError,
            message,
        ));
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert_eq!(body["error"], message);
    }
}
