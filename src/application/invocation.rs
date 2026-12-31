use std::sync::Arc;

use base64::Engine;
use serde_json::Value;

use crate::application::{
    CliEngine, CliFsalMount, CliInvocation, NativeToolEngine, RemoteMcpEngine, RemoteTool,
    WorkflowEngine,
};
use crate::domain::SealEnvelope;
use crate::domain::{ActingIdentity, CredentialHeader, SensitiveString};
use crate::domain::{
    EphemeralCliToolRepository, JtiRepository, SealSessionRepository, SealSessionStatus,
    SecurityContextRepository, SessionVolume, ToolWorkflow, WorkflowId,
};
use crate::infrastructure::config::GatewayConfig;
use crate::infrastructure::errors::{GatewayError, RefusalCode, SealCode};
use crate::infrastructure::metrics::{
    record_attestation, record_policy_violation, record_tool_invocation,
};
use crate::infrastructure::persistence::EventStore;
use crate::infrastructure::seal::verify_and_extract;
use std::time::Instant;

/// One remote server a listing or call names. `server_url` is empty for a
/// server this gateway registers. Header values are secrets of this call.
pub struct RemoteBinding {
    pub server: String,
    pub credential: Option<SensitiveString>,
    pub server_url: String,
    pub headers: Vec<CredentialHeader>,
}

#[derive(Clone)]
pub struct InvocationService {
    workflow_engine: WorkflowEngine,
    cli_engine: CliEngine,
    /// Present only when `orchestrator_url` is configured; enables native tools.
    native_tool_engine: Option<NativeToolEngine>,
    /// Remote MCP servers registered as data (AEGIS ADR-132 G1).
    remote_mcp: Arc<RemoteMcpEngine>,
    cli_tools: Arc<dyn EphemeralCliToolRepository>,
    seal_sessions: Arc<dyn SealSessionRepository>,
    security_contexts: Arc<dyn SecurityContextRepository>,
    jti_repo: Arc<dyn JtiRepository>,
    event_store: Arc<dyn EventStore>,
    config: GatewayConfig,
}

/// Who an internal invocation acts for: the tenant its names resolve in,
/// and the verified operator token's tenant and kind (ADR-100).
#[derive(Debug, Clone)]
pub struct InternalCaller {
    /// The tenant the call acts for; `None` resolves global names only.
    pub tenant: Option<String>,
    /// The `tenant_id` claim of the verified operator token.
    pub verified_tenant: Option<String>,
    pub identity_kind: crate::infrastructure::auth::IdentityKind,
}

/// What an internal CLI call carries beyond its tool and arguments.
#[derive(Debug, Default)]
pub struct CliCallOptions {
    /// The tool's tenant secret, sealed to the gateway (ADR-167 D11.2).
    pub sealed_credential: Option<crate::infrastructure::credential_seal::SealedCredential>,
    /// The security context the call runs under, the run's own, resolved
    /// in the tenant it acts for (ADR-167 D11.3); empty: the gateway's
    /// global `internal` context.
    pub security_context: String,
}

impl InternalCaller {
    /// The tenant a call acts for, from the tenant the request names and
    /// the verified caller (ADR-100): naming none, or its own, the caller
    /// acts for its own tenant; a delegating service account (one of the
    /// configured operator clients, `auth::delegating_kind`; ITEM-56) may act
    /// for another it names; anyone else is refused.
    pub fn acting_for(
        requested: &str,
        verified_tenant: Option<String>,
        identity_kind: crate::infrastructure::auth::IdentityKind,
    ) -> Result<Self, GatewayError> {
        let requested = requested.trim();
        let tenant = if requested.is_empty() || verified_tenant.as_deref() == Some(requested) {
            verified_tenant.clone()
        } else if identity_kind == crate::infrastructure::auth::IdentityKind::ServiceAccount {
            Some(requested.to_string())
        } else {
            return Err(GatewayError::Forbidden);
        };
        Ok(Self {
            tenant,
            verified_tenant,
            identity_kind,
        })
    }
}

impl InvocationService {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        workflow_engine: WorkflowEngine,
        cli_engine: CliEngine,
        native_tool_engine: Option<NativeToolEngine>,
        remote_mcp: Arc<RemoteMcpEngine>,
        cli_tools: Arc<dyn EphemeralCliToolRepository>,
        seal_sessions: Arc<dyn SealSessionRepository>,
        security_contexts: Arc<dyn SecurityContextRepository>,
        jti_repo: Arc<dyn JtiRepository>,
        event_store: Arc<dyn EventStore>,
        config: GatewayConfig,
    ) -> Self {
        Self {
            workflow_engine,
            cli_engine,
            native_tool_engine,
            remote_mcp,
            cli_tools,
            seal_sessions,
            security_contexts,
            jti_repo,
            event_store,
            config,
        }
    }

    pub async fn invoke_seal(
        &self,
        envelope: SealEnvelope,
        zaru_user_token: Option<&str>,
    ) -> Result<Value, GatewayError> {
        let unsecured_claims: serde_json::Value = decode_unverified(&envelope.security_token)
            .inspect_err(|_| {
                record_attestation("malformed");
            })?;
        let execution_id = unsecured_claims
            .get("exec_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                record_attestation("malformed");
                GatewayError::seal(
                    SealCode::TokenVerificationFailed,
                    "security token missing exec_id",
                )
            })?;

        // The token is verified only below, with the session's key.
        if execution_id.len() > 256 || execution_id.chars().any(char::is_control) {
            record_attestation("malformed");
            return Err(GatewayError::seal(
                SealCode::TokenVerificationFailed,
                "the security token's exec_id is not an identifier",
            ));
        }

        let session = self
            .seal_sessions
            .find_by_execution_id(execution_id)
            .await?
            .ok_or_else(|| {
                // The orchestrator sends a run's session again until this
                // gateway has it. Nothing here says whether the run exists.
                record_attestation("unauthorized");
                GatewayError::seal(
                    SealCode::SessionNotFound,
                    "no session for the security token's exec_id; it may still be on its way, try again in a few seconds",
                )
            })?;

        let envelope_timestamp = envelope.timestamp;
        let call = verify_and_extract(
            &envelope,
            &session.public_key_b64,
            &self.config.seal_token_trust(),
        )
        .await
        .inspect_err(|e| {
            // Signature-related rejection emits a dedicated outcome label;
            // `aegis_seal_signature_failures_total` is incremented inside
            // `verify_and_extract` itself.
            match e {
                GatewayError::Seal {
                    code: SealCode::InvalidSignature | SealCode::SignatureVerificationFailed,
                    ..
                } => {
                    record_attestation("signature_invalid");
                }
                _ => record_attestation("malformed"),
            }
        })?;

        // JTI is REQUIRED — absence indicates a forged/legacy token (SEAL spec §9.1).
        let jti = call.jti.as_deref().ok_or_else(|| {
            GatewayError::seal(
                SealCode::TokenVerificationFailed,
                "security token missing jti",
            )
        })?;

        // Answered before the message is recorded: the same message is what
        // the caller sends again, and nothing has run.
        if session.volumes.is_none()
            && session.session_status == SealSessionStatus::Active
            && session.expires_at > chrono::Utc::now()
            && call.arguments.get("fsal_mounts").is_some()
            && self
                .cli_tools
                .find_by_name(Some(call.tenant_id.as_str()), &call.tool_name)
                .await?
                .is_some()
        {
            record_attestation("unauthorized");
            return Err(volumes_not_named());
        }

        // One signed message is accepted once (DEC-88 clause 7, A7). The token
        // serves many calls, so its jti alone does not make two messages the
        // same; its jti and the bytes the signature covers do.
        let is_new = self
            .jti_repo
            .record_message(
                jti,
                &call.message_sha256,
                message_remembered_until(envelope_timestamp),
            )
            .await?;
        if !is_new {
            record_attestation("replay");
            return Err(GatewayError::seal(
                SealCode::TokenExpired,
                "message already received — replay detected",
            ));
        }

        // scp claim must match the session's security context (SEAL spec §4.2.2).
        if call.scp != session.security_context {
            record_attestation("context_mismatch");
            return Err(GatewayError::seal(
                SealCode::TokenVerificationFailed,
                "security context mismatch: scp claim does not match session security_context",
            ));
        }

        if call.exec_id != session.execution_id || call.sub != session.agent_id {
            record_attestation("unauthorized");
            return Err(GatewayError::seal(
                SealCode::TokenVerificationFailed,
                "security token is not the session's",
            ));
        }
        if session.session_status != SealSessionStatus::Active {
            record_attestation("unauthorized");
            return Err(GatewayError::seal(
                SealCode::SessionInactive,
                "the session is not active",
            ));
        }
        if session.expires_at <= chrono::Utc::now() {
            record_attestation("expired");
            return Err(GatewayError::seal(
                SealCode::SessionInactive,
                "the session has expired",
            ));
        }
        if !session
            .allowed_tool_patterns
            .iter()
            .any(|pattern| tool_pattern_matches(pattern, &call.tool_name))
        {
            record_attestation("tool_not_allowed");
            return Err(GatewayError::seal(
                SealCode::ToolNotAllowed,
                format!("tool not allowed: {}", call.tool_name),
            ));
        }
        // Every name in this call resolves in the call's tenant (the verified
        // `tenant_id` claim): its own registration, else a global one.
        let identity_kind = call.identity_kind;
        let call_tenant = (!call.tenant_id.is_empty()).then(|| call.tenant_id.clone());
        let security_context = self
            .security_contexts
            .find_by_name(call_tenant.as_deref(), &session.security_context)
            .await?
            .ok_or_else(|| {
                record_attestation("forbidden");
                GatewayError::seal(
                    SealCode::SecurityContextNotFound,
                    "the session's security context is not registered",
                )
            })?;

        // Evaluate the security context against the tool call (ADR-088 A1).
        // Policy violations are recorded with a stable, low-cardinality label
        // before propagation.
        if let Err(violation) = security_context.evaluate(&call.tool_name, &call.arguments) {
            record_policy_violation(&violation);
            record_attestation("forbidden");
            return Err(GatewayError::from(violation));
        }

        // Attestation succeeded: the SEAL envelope and policy evaluation both
        // accepted this call. Subsequent failures are tool-execution failures,
        // not attestation failures.
        record_attestation("ok");

        // Publish ToolCallAuthorized event (Gap 035-7)
        if let Ok(event_val) =
            serde_json::to_value(crate::domain::GatewayEvent::ToolCallAuthorized {
                execution_id: call.exec_id.clone(),
                agent_id: call.sub.clone(),
                tool_name: call.tool_name.clone(),
                security_context: call.scp.clone(),
                tenant_id: call.tenant_id.clone(),
                authorized_at: chrono::Utc::now(),
            })
        {
            let _ = self
                .event_store
                .append_event("ToolCallAuthorized", &event_val)
                .await;
        }

        let allow_human_delegated = security_context.allows_human_delegated_credentials();

        let max_response_size = security_context.max_response_size(&call.tool_name);

        if crate::application::native_tools::is_native_tool(&call.tool_name) {
            let engine = self.native_tool_engine.as_ref().ok_or_else(|| {
                GatewayError::Internal(
                    "orchestrator_url is not configured; native tools are unavailable".to_string(),
                )
            })?;
            let started = Instant::now();
            let result = engine
                .invoke(&call.tool_name, &call.arguments, &envelope.security_token)
                .await;
            let status = if result.is_ok() { "ok" } else { "error" };
            record_tool_invocation(
                &call.tool_name,
                "native",
                status,
                started.elapsed().as_secs_f64(),
            );
            return result;
        }

        if self
            .cli_tools
            .find_by_name(call_tenant.as_deref(), &call.tool_name)
            .await?
            .is_some()
        {
            let command = call
                .arguments
                .get("subcommand")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    GatewayError::Validation("CLI invocation requires subcommand".to_string())
                })?
                .to_string();
            let args = call
                .arguments
                .get("args")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(ToString::to_string))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let fsal_mounts = session_mounts(
                parse_fsal_mounts(&call.arguments)?,
                session.volumes.as_deref(),
                &call.tenant_id,
            )?;

            // The SEAL session's tenant_id is the authenticated tenant
            // (it is the verified JWT claim, equal to `call.tenant_id`).
            // We pass it explicitly so cli_engine can enforce the
            // tenant-arg match per ADR-097 / ADR-100.
            let authenticated_tenant = if call.tenant_id.is_empty() {
                None
            } else {
                Some(call.tenant_id.clone())
            };
            let tool_name_for_metric = call.tool_name.clone();
            let started = Instant::now();
            let result = self
                .cli_engine
                .invoke(CliInvocation {
                    execution_id: call.exec_id,
                    security_context: session.security_context,
                    cli_egress: security_context.cli_egress,
                    max_response_size,
                    tool_name: call.tool_name,
                    command,
                    args,
                    fsal_mounts,
                    tenant_id: Some(call.tenant_id),
                    zaru_user_token: zaru_user_token.map(ToString::to_string),
                    allow_human_delegated_credentials: allow_human_delegated,
                    authenticated_tenant,
                    // Per ADR-100, the identity kind is read from the
                    // verified security token (`verify_and_extract`), so
                    // service-account callers may delegate `tenant_id` while
                    // consumer callers remain bound to their authenticated
                    // tenant.
                    authenticated_identity_kind: identity_kind,
                    // An agent's SEAL call carries no tenant secret; a tool
                    // that runs with one is called by the orchestrator.
                    sealed_credential: None,
                })
                .await;
            let status = if result.is_ok() { "ok" } else { "error" };
            record_tool_invocation(
                &tool_name_for_metric,
                "cli",
                status,
                started.elapsed().as_secs_f64(),
            );
            result
        } else {
            let tenant_id_opt = if call.tenant_id.is_empty() {
                None
            } else {
                Some(call.tenant_id.as_str())
            };
            let started = Instant::now();
            let result = self
                .workflow_engine
                .invoke_by_name(
                    &call.exec_id,
                    &call.tool_name,
                    call.arguments,
                    zaru_user_token,
                    allow_human_delegated,
                    tenant_id_opt,
                    max_response_size,
                )
                .await;
            let status = if result.is_ok() { "ok" } else { "error" };
            record_tool_invocation(
                &call.tool_name,
                "workflow",
                status,
                started.elapsed().as_secs_f64(),
            );
            result
        }
    }

    /// Invoke a CLI tool or workflow for the orchestrator's inner loop (the
    /// gRPC `InvokeCli` and `InvokeWorkflow`), as `caller`.
    pub async fn invoke_internal(
        &self,
        execution_id: &str,
        tool_name: &str,
        args: Value,
        zaru_user_token: Option<&str>,
        caller: &InternalCaller,
        options: CliCallOptions,
    ) -> Result<Value, GatewayError> {
        let CliCallOptions {
            sealed_credential,
            security_context,
        } = options;
        // The call runs under the security context it names, the run's own,
        // resolved in the tenant it acts for (ADR-167 D11.3); a call that
        // names none, under the gateway's global `internal` context.
        let security_context = if security_context.is_empty() {
            self.security_contexts
                .find_by_name(None, "internal")
                .await?
                .ok_or_else(|| {
                    GatewayError::Internal(
                        "missing required security context 'internal'".to_string(),
                    )
                })?
        } else {
            self.security_contexts
                .find_by_name(caller.tenant.as_deref(), &security_context)
                .await?
                .ok_or_else(|| {
                    GatewayError::refused(
                        crate::infrastructure::errors::RefusalCode::NotFound,
                        format!("security context '{security_context}' not found"),
                    )
                })?
        };
        // Evaluate the security context against the tool call (ADR-088 A1)
        security_context.evaluate(tool_name, &args)?;

        let allow_human_delegated = security_context.allows_human_delegated_credentials();

        let max_response_size = security_context.max_response_size(tool_name);

        if crate::application::native_tools::is_native_tool(tool_name) {
            let engine = self.native_tool_engine.as_ref().ok_or_else(|| {
                GatewayError::Internal(
                    "orchestrator_url is not configured; native tools are unavailable".to_string(),
                )
            })?;
            let bearer = zaru_user_token.unwrap_or("");
            return engine.invoke(tool_name, &args, bearer).await;
        }

        // The name resolves in the tenant the caller acts for: its own
        // registration, else a global one; with no tenant, a global one only.
        let tenant = caller.tenant.as_deref();
        if self
            .cli_tools
            .find_by_name(tenant, tool_name)
            .await?
            .is_some()
        {
            let command = args
                .get("subcommand")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    GatewayError::Validation("CLI invocation requires subcommand".to_string())
                })?
                .to_string();
            let cli_args = args
                .get("args")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(ToString::to_string))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let fsal_mounts = parse_fsal_mounts(&args)?;

            self.cli_engine
                .invoke(CliInvocation {
                    execution_id: execution_id.to_string(),
                    security_context: security_context.name.clone(),
                    cli_egress: security_context.cli_egress,
                    max_response_size,
                    tool_name: tool_name.to_string(),
                    command,
                    args: cli_args,
                    fsal_mounts,
                    tenant_id: caller.tenant.clone(),
                    zaru_user_token: zaru_user_token.map(ToString::to_string),
                    allow_human_delegated_credentials: allow_human_delegated,
                    // The engine's tenant gate (ADR-100) checks the tenant
                    // against the verified caller, as for a SEAL call.
                    authenticated_tenant: caller.verified_tenant.clone(),
                    authenticated_identity_kind: caller.identity_kind,
                    sealed_credential,
                })
                .await
        } else {
            self.workflow_engine
                .invoke_by_name(
                    execution_id,
                    tool_name,
                    args,
                    zaru_user_token,
                    allow_human_delegated,
                    tenant,
                    max_response_size,
                )
                .await
        }
    }

    /// Call `tool` on the registered remote MCP server `server` for `acting`,
    /// with the credential the orchestrator resolved for that user's binding
    /// (AEGIS ADR-132 G1, G3). The credential is used for this call and
    /// dropped when it returns. Policy, metrics and audit as for any gateway
    /// tool.
    #[allow(clippy::too_many_arguments)]
    pub async fn invoke_remote_tool(
        &self,
        execution_id: &str,
        acting: &ActingIdentity,
        server: &str,
        tool: &str,
        arguments: Value,
        credential: Option<SensitiveString>,
        server_url: &str,
        credential_headers: Vec<CredentialHeader>,
    ) -> Result<crate::application::RemoteCallAnswer, GatewayError> {
        let tool_name = format!("{server}.{tool}");
        let server_url = server_url.trim();
        let handed = !server_url.is_empty();
        if handed && self.remote_mcp.is_registered(server) {
            return Err(platform_server_name(server));
        }
        if !handed && !self.remote_mcp.is_registered(server) {
            return Err(GatewayError::refused(
                RefusalCode::NotFound,
                format!("Not found: tool '{tool_name}'."),
            ));
        }
        let headers = if handed {
            credential_headers
        } else {
            Vec::new()
        };
        let bearer = match credential {
            Some(credential) if !credential.expose().is_empty() => credential,
            _ if handed && !headers.is_empty() => SensitiveString::new(String::new()),
            _ => {
                return Err(GatewayError::refused(
                    RefusalCode::CredentialBindingRequired,
                    format!(
                        "This tool needs your own credential for '{server}', granted to this agent."
                    ),
                ));
            }
        };
        let security_context = self
            .security_contexts
            .find_by_name(None, "internal")
            .await?
            .ok_or_else(|| {
                GatewayError::Internal("missing required security context 'internal'".to_string())
            })?;
        security_context.evaluate(&tool_name, &arguments)?;

        let started = Instant::now();
        let result = if handed {
            self.remote_mcp
                .call_own_server(server, server_url, &bearer, &headers, tool, arguments)
                .await
        } else {
            self.remote_mcp
                .call_tool(server, &bearer, tool, arguments)
                .await
        };
        drop(bearer);
        drop(headers);
        let outcome = match &result {
            Ok(_) => "ok".to_string(),
            Err(GatewayError::Refused { code, .. }) => code.as_str().to_string(),
            Err(_) => "error".to_string(),
        };
        record_tool_invocation(
            &tool_name,
            "mcp",
            if result.is_ok() { "ok" } else { "error" },
            started.elapsed().as_secs_f64(),
        );
        if let Ok(event) = serde_json::to_value(crate::domain::GatewayEvent::RemoteToolInvoked {
            execution_id: execution_id.to_string(),
            tool_name: tool_name.clone(),
            acting: acting.clone(),
            outcome,
            duration_ms: started.elapsed().as_millis() as u64,
            invoked_at: chrono::Utc::now(),
        }) {
            let _ = self
                .event_store
                .append_event("RemoteToolInvoked", &event)
                .await;
        }
        result
    }

    /// The tools of each bound remote MCP server, as each shows the holder
    /// of that server's credential (AEGIS ADR-132 G5). A server that is not
    /// registered or fails to list is left out and logged, except when the
    /// request carries exactly one person's own server: that failure is the
    /// answer (AEGIS ADR-137 R6).
    pub async fn list_remote_tools(
        &self,
        bound: Vec<RemoteBinding>,
    ) -> Result<Vec<RemoteTool>, GatewayError> {
        let surface_failure = bound.len() == 1 && !bound[0].server_url.trim().is_empty();
        let mut tools = Vec::new();
        for binding in bound {
            let server_name = binding.server.clone();
            match self.list_one_binding(binding).await {
                Ok(listed) => tools.extend(listed),
                Err(err) if surface_failure => return Err(err),
                Err(err) => {
                    let code = match &err {
                        GatewayError::Refused { code, .. } => code.as_str(),
                        _ => "error",
                    };
                    tracing::warn!(
                        server = %server_name,
                        code,
                        "a bound server's tools could not be listed"
                    );
                }
            }
        }
        Ok(tools)
    }

    async fn list_one_binding(
        &self,
        binding: RemoteBinding,
    ) -> Result<Vec<RemoteTool>, GatewayError> {
        let server_url = binding.server_url.trim();
        if !server_url.is_empty() {
            if self.remote_mcp.is_registered(&binding.server) {
                return Err(platform_server_name(&binding.server));
            }
            let bearer = match binding.credential {
                Some(credential) if !credential.expose().is_empty() => credential,
                _ if !binding.headers.is_empty() => SensitiveString::new(String::new()),
                _ => {
                    return Err(GatewayError::refused(
                        RefusalCode::CredentialBindingRequired,
                        format!(
                            "This tool needs your own credential for '{}', granted to this agent.",
                            binding.server
                        ),
                    ));
                }
            };
            let listed = self
                .remote_mcp
                .list_own_server(&binding.server, server_url, &bearer, &binding.headers)
                .await;
            drop(bearer);
            return listed;
        }
        if !self.remote_mcp.is_registered(&binding.server) {
            tracing::warn!(server = %binding.server, "a bound server is not registered here");
            return Ok(Vec::new());
        }
        let Some(credential) = binding
            .credential
            .filter(|credential| !credential.expose().is_empty())
        else {
            return Ok(Vec::new());
        };
        self.remote_mcp
            .list_tools(&binding.server, &credential)
            .await
    }

    pub async fn find_workflow_by_id(
        &self,
        id: WorkflowId,
    ) -> Result<Option<ToolWorkflow>, GatewayError> {
        self.workflow_engine.find_workflow_by_id(id).await
    }
}

fn platform_server_name(server: &str) -> GatewayError {
    GatewayError::refused(
        RefusalCode::InvalidArguments,
        format!(
            "'{server}' is a server of this platform; a person's own server cannot take its name."
        ),
    )
}

fn tool_pattern_matches(pattern: &str, tool_name: &str) -> bool {
    if pattern == "*" || pattern.ends_with(".*") {
        return crate::domain::security_context::matches_pattern(pattern, tool_name);
    }
    if let Some((prefix, suffix)) = pattern.split_once('*') {
        return tool_name.starts_with(prefix) && tool_name.ends_with(suffix);
    }
    pattern == tool_name
}

fn decode_unverified(token: &str) -> Result<serde_json::Value, GatewayError> {
    let refused = || {
        GatewayError::seal(
            SealCode::TokenVerificationFailed,
            "security token is not a JWT",
        )
    };
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(refused());
    }
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|_| refused())?;
    serde_json::from_slice(&payload).map_err(|_| refused())
}

fn parse_fsal_mounts(args: &Value) -> Result<Vec<CliFsalMount>, GatewayError> {
    let mounts = args
        .get("fsal_mounts")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            GatewayError::Validation("CLI invocation requires fsal_mounts array".to_string())
        })?;
    let parsed = mounts
        .iter()
        .map(|entry| {
            let volume_id = entry
                .get("volume_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    GatewayError::Validation("fsal_mounts[].volume_id is required".to_string())
                })?;
            let mount_path = entry
                .get("mount_path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    GatewayError::Validation("fsal_mounts[].mount_path is required".to_string())
                })?;
            let read_only = entry
                .get("read_only")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let remote_path = entry
                .get("remote_path")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    GatewayError::Validation("fsal_mounts[].remote_path is required".to_string())
                })?;
            Ok(CliFsalMount {
                volume_id: volume_id.to_string(),
                mount_path: mount_path.to_string(),
                read_only,
                remote_path: remote_path.to_string(),
            })
        })
        .collect::<Result<Vec<CliFsalMount>, GatewayError>>()?;
    if parsed.is_empty() {
        return Err(GatewayError::Validation(
            "CLI invocation requires at least one fsal mount".to_string(),
        ));
    }
    Ok(parsed)
}

/// The refusal of a call that comes before its session's volumes are named:
/// the orchestrator sends them again until this gateway has them.
fn volumes_not_named() -> GatewayError {
    GatewayError::refused(
        RefusalCode::ServiceUnavailable,
        "This run's volumes have not reached the gateway yet. Try again in a few seconds.",
    )
}

/// The mounts an agent's own call asks for, held to its session's `volumes`
/// (zaru ITEM-1795): a volume the session does not hold is refused, and each
/// one is mounted where and as the session says. A call may only ask for less,
/// a volume it could write mounted read-only.
fn session_mounts(
    asked: Vec<CliFsalMount>,
    volumes: Option<&[SessionVolume]>,
    tenant: &str,
) -> Result<Vec<CliFsalMount>, GatewayError> {
    let volumes = volumes.ok_or_else(volumes_not_named)?;
    asked
        .into_iter()
        .map(|mount| {
            let held = volumes
                .iter()
                .find(|held| held.volume_id == mount.volume_id)
                .ok_or_else(|| {
                    tracing::warn!(
                        tenant = %tenant,
                        volume_id = ?mount.volume_id,
                        "rejecting CLI invocation: the session does not hold the volume"
                    );
                    GatewayError::Forbidden
                })?;
            Ok(CliFsalMount {
                volume_id: held.volume_id.clone(),
                mount_path: held.mount_path.clone(),
                read_only: held.read_only || mount.read_only,
                remote_path: format!("/aegis/volumes/{tenant}/{}", held.volume_id),
            })
        })
        .collect()
}

/// Until when a message is remembered (DEC-88 clause 7, A7): until it is too
/// old to be accepted, and as long again. The margin covers what the signed
/// whole second leaves open (its fraction, a leap second) and the time a copy
/// spends between the check of its age and the replay record.
fn message_remembered_until(
    envelope_timestamp: chrono::DateTime<chrono::Utc>,
) -> chrono::DateTime<chrono::Utc> {
    envelope_timestamp
        + chrono::Duration::milliseconds(2 * crate::infrastructure::seal::FRESHNESS_WINDOW_MS)
}

#[cfg(test)]
mod tool_pattern_tests {
    use super::tool_pattern_matches;

    #[test]
    fn test_session_family_pattern_refuses_its_bare_prefix_and_dot() {
        assert!(tool_pattern_matches("fs.*", "fs.read"));
        assert!(!tool_pattern_matches("fs.*", "fs."));
        assert!(!tool_pattern_matches("fs.*", "fs"));
        assert!(!tool_pattern_matches("fs.*", "fsx.read"));
    }
}
