use std::process::Stdio;
use std::sync::Arc;
use std::time::Instant;

use serde_json::json;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::application::credential_resolver::{
    CredentialResolver, CredentialScope, RegistryCredentials,
};
use crate::application::egress_proxy_runner::{self, EgressPlan};
use crate::application::semantic_gate::{SemanticDecision, SemanticGate};
use crate::domain::cli_tool::is_path_segment;
use crate::domain::{CredentialResolutionPath, EphemeralCliToolRepository, GatewayEvent};
use crate::infrastructure::auth::IdentityKind;
use crate::infrastructure::config::GatewayConfig;
use crate::infrastructure::credential_seal::{CredentialKey, SealedCredential};
use crate::infrastructure::errors::GatewayError;
use crate::infrastructure::persistence::EventStore;

#[derive(Clone)]
pub struct CliEngine {
    cli_tools: Arc<dyn EphemeralCliToolRepository>,
    credential_resolver: CredentialResolver,
    semantic_gate: SemanticGate,
    event_store: Arc<dyn EventStore>,
    container_cli: String,
    nfs_server_host: String,
    nfs_port: u16,
    nfs_mount_port: u16,
    /// The container network a tool that reaches the network runs on
    /// (ADR-167 D11.3); `None` refuses such a tool.
    egress_network: Option<String>,
    /// The internal network such a tool is confined to, with its proxy
    /// (ADR-167 D11.8); `None` refuses such a tool.
    egress_internal_network: Option<String>,
    /// The image the per-call egress proxy runs from; `None` refuses such a
    /// tool.
    egress_proxy_image: Option<String>,
    /// This process's key for credentials sealed to it (ADR-167 D11.2).
    credential_key: Arc<CredentialKey>,
    /// Where each call's own registry auth directory is made (ADR-053
    /// Pillar 5): a memory-backed runtime directory where the host has one.
    registry_auth_root: std::path::PathBuf,
}

pub struct CliInvocation {
    pub execution_id: String,
    pub security_context: String,
    /// The CLI egress of `security_context`, as resolved for the call.
    pub cli_egress: crate::domain::CliEgress,
    /// The most bytes the tool may print, both streams together, from the
    /// capability the call runs under; `None` is no limit.
    pub max_response_size: Option<u64>,
    pub tool_name: String,
    pub command: String,
    pub args: Vec<String>,
    pub fsal_mounts: Vec<CliFsalMount>,
    /// Caller-supplied tenant override. Per ADR-100 this is honored only
    /// when the authenticated identity is a service account; for consumer
    /// callers it MUST be either absent or equal to the authenticated tenant.
    pub tenant_id: Option<String>,
    pub zaru_user_token: Option<String>,
    pub allow_human_delegated_credentials: bool,
    /// Authenticated tenant proven by the SEAL session / JWT. The cli_engine
    /// uses this as the source of truth and rejects mismatched
    /// `invocation.tenant_id` values from non-service-account callers.
    pub authenticated_tenant: Option<String>,
    /// Identity kind from the verified caller credentials. Service accounts
    /// may delegate `tenant_id` per ADR-100; consumers may not.
    pub authenticated_identity_kind: IdentityKind,
    /// The tool's tenant secret, sealed to this gateway for this call by the
    /// orchestrator (ADR-167 D11.2); `None` for a tool that names none.
    pub sealed_credential: Option<SealedCredential>,
}

#[derive(Clone, Debug)]
pub struct CliFsalMount {
    pub volume_id: String,
    pub mount_path: String,
    pub read_only: bool,
    pub remote_path: String,
}

impl CliFsalMount {
    /// Hold the mount to the call's `tenant` (zaru ITEM-1524). Its values go
    /// into the container CLI's comma-separated `--mount` option string, so
    /// none may carry an option of its own.
    ///
    /// The export is the tenant's own volume,
    /// `/aegis/volumes/{tenant}/{volume_id}`, the one path the orchestrator's
    /// NFS server answers for it; a call that names any other is refused. The
    /// mount point is `/workspace` or under it, as the orchestrator's own
    /// mount policy has it.
    fn confine(&mut self, tenant: Option<&str>) -> Result<(), GatewayError> {
        let tenant = tenant
            .filter(|tenant| is_path_segment(tenant))
            .ok_or_else(|| {
                GatewayError::Validation(
                    "fsal_mounts need the tenant that owns their volumes".to_string(),
                )
            })?;
        if !is_path_segment(&self.volume_id) {
            return Err(GatewayError::Validation(
                "fsal_mounts[].volume_id must be letters, digits, '-', '_' and '.'".to_string(),
            ));
        }
        let export = format!("/aegis/volumes/{tenant}/{}", self.volume_id);
        if self.remote_path.trim_end_matches('/') != export {
            tracing::warn!(
                tenant = %tenant,
                volume_id = %self.volume_id,
                requested = ?self.remote_path,
                "rejecting CLI invocation: a mount's remote_path is not its tenant's volume"
            );
            return Err(GatewayError::Forbidden);
        }
        let mount_path = self
            .mount_path
            .strip_suffix('/')
            .unwrap_or(&self.mount_path)
            .to_string();
        let in_workspace = mount_path == "/workspace"
            || mount_path
                .strip_prefix("/workspace/")
                .is_some_and(|rest| rest.split('/').all(is_mount_segment));
        if !in_workspace {
            return Err(GatewayError::Validation(
                "fsal_mounts[].mount_path must be /workspace or a path under it, with no '.' or '..' segment, comma, quote, '=', backslash or whitespace".to_string(),
            ));
        }
        self.mount_path = mount_path;
        self.remote_path = export;
        Ok(())
    }
}

/// Whether `segment` may stand in a mount point: a name, never `.` or `..`,
/// with nothing the `--mount` option string reads as its own syntax.
fn is_mount_segment(segment: &str) -> bool {
    !matches!(segment, "" | "." | "..")
        && !segment.chars().any(|c| {
            c.is_control() || c.is_whitespace() || matches!(c, ',' | '"' | '\'' | '=' | '\\')
        })
}

impl CliEngine {
    pub fn new(
        cli_tools: Arc<dyn EphemeralCliToolRepository>,
        credential_resolver: CredentialResolver,
        semantic_gate: SemanticGate,
        event_store: Arc<dyn EventStore>,
        config: GatewayConfig,
        credential_key: Arc<CredentialKey>,
    ) -> Self {
        Self {
            cli_tools,
            credential_resolver,
            semantic_gate,
            event_store,
            container_cli: config.container_cli,
            nfs_server_host: config.nfs_server_host,
            nfs_port: config.nfs_port,
            nfs_mount_port: config.nfs_mount_port,
            egress_network: config.cli_egress_network,
            egress_internal_network: config.cli_egress_internal_network,
            egress_proxy_image: config.cli_egress_proxy_image,
            credential_key,
            registry_auth_root: registry_auth_root(),
        }
    }

    pub async fn invoke(
        &self,
        mut invocation: CliInvocation,
    ) -> Result<serde_json::Value, GatewayError> {
        // Tenant boundary enforcement (ADR-097 / ADR-100):
        // The authenticated tenant is the only source of truth. A
        // caller-supplied `invocation.tenant_id` may differ ONLY when the
        // authenticated identity is a Keycloak service account (delegated
        // tenant context per ADR-100). For consumer-tier callers, any
        // mismatch is a tenant-isolation violation and must be rejected.
        if let Some(requested) = invocation.tenant_id.as_deref() {
            let trimmed = requested.trim();
            if !trimmed.is_empty() {
                let authenticated = invocation.authenticated_tenant.as_deref();
                let matches_authenticated = authenticated == Some(trimmed);
                let is_service_account = matches!(
                    invocation.authenticated_identity_kind,
                    IdentityKind::ServiceAccount
                );
                if !matches_authenticated && !is_service_account {
                    tracing::warn!(
                        execution_id = %invocation.execution_id,
                        requested_tenant = %trimmed,
                        authenticated_tenant = ?authenticated,
                        "rejecting CLI invocation: tenant arg does not match authenticated tenant"
                    );
                    return Err(GatewayError::Forbidden);
                }
            }
        }

        // The tool's name resolves in the invocation's tenant: its own tool,
        // else a global one. The tenant was checked against the
        // authenticated one above.
        let tenant = invocation
            .tenant_id
            .as_deref()
            .map(str::trim)
            .filter(|tenant| !tenant.is_empty());
        for mount in &mut invocation.fsal_mounts {
            mount.confine(tenant)?;
        }
        let tool = self
            .cli_tools
            .find_by_name(tenant, &invocation.tool_name)
            .await?
            .ok_or_else(|| GatewayError::NotFound("CLI tool not found".to_string()))?;
        tool.validate_image()?;

        match self
            .semantic_gate
            .evaluate(
                &tool,
                &invocation.command,
                &invocation.args,
                &invocation.security_context,
            )
            .await?
        {
            SemanticDecision::Rejected(reason) => {
                self.event_store
                    .append_event(
                        "CliToolSemanticRejected",
                        &serde_json::to_value(GatewayEvent::CliToolSemanticRejected {
                            execution_id: invocation.execution_id,
                            tool_name: tool.name,
                            requested_subcommand: invocation.command,
                            rejection_reason: reason.clone(),
                            security_context: invocation.security_context,
                            rejected_at: chrono::Utc::now(),
                        })?,
                    )
                    .await?;
                return Err(GatewayError::Forbidden);
            }
            SemanticDecision::Allowed => {}
        }

        // The tool's tenant secret, opened before anything runs (ADR-167
        // D11.2). It lives in this value, zeroed on drop, and in the
        // container CLI's environment; never in an argument, a log, an event
        // or the answer.
        let egress = self.egress_plan(&tool, &invocation)?;
        let secret = self.open_credential(&tool, &invocation, tenant)?;

        let registry_auth = if let Some(path) = &tool.registry_credential_path {
            let resolution_path_label = credential_path_label(path);
            let target_service = credential_path_target_service(path);
            let creds = match self
                .credential_resolver
                .resolve_registry_credentials(
                    path,
                    invocation.zaru_user_token.as_deref(),
                    invocation.allow_human_delegated_credentials,
                    CredentialScope {
                        tenant: invocation.tenant_id.as_deref(),
                        owner: tool.tenant_id.as_deref(),
                        execution_id: Some(invocation.execution_id.as_str()),
                    },
                )
                .await
            {
                Ok(credentials) => {
                    self.event_store
                        .append_event(
                            "CredentialExchangeCompleted",
                            &serde_json::to_value(GatewayEvent::CredentialExchangeCompleted {
                                execution_id: invocation.execution_id.clone(),
                                resolution_path: resolution_path_label.to_string(),
                                target_service: target_service.to_string(),
                                completed_at: chrono::Utc::now(),
                            })?,
                        )
                        .await?;
                    credentials
                }
                Err(err) => {
                    self.event_store
                        .append_event(
                            "CredentialExchangeFailed",
                            &serde_json::to_value(GatewayEvent::CredentialExchangeFailed {
                                execution_id: invocation.execution_id.clone(),
                                resolution_path: resolution_path_label.to_string(),
                                reason: err.to_string(),
                                failed_at: chrono::Utc::now(),
                            })?,
                        )
                        .await?;
                    return Err(err);
                }
            };

            // The call's own auth file, never the host's shared one that
            // every other call on this gateway pulls with. It is removed when
            // `registry_auth` drops, on every return path from here on.
            let auth = RegistryAuth::create(&self.registry_auth_root)?;
            container_login(&self.container_cli, &creds, &auth).await?;
            Some((auth, creds.registry))
        } else {
            None
        };

        let answer = self
            .run_logged_in(
                tool,
                invocation,
                egress,
                secret,
                registry_auth.as_ref().map(|(auth, _)| auth),
            )
            .await;
        if let Some((auth, registry)) = &registry_auth {
            if let Err(err) = container_logout(&self.container_cli, registry, auth).await {
                tracing::warn!(
                    "container logout failed for registry '{}': {}",
                    registry,
                    err
                );
            }
        }
        drop(registry_auth);
        answer
    }

    /// The call from its start event on, its container CLI given the call's
    /// own registry login where its tool names a registry credential.
    async fn run_logged_in(
        &self,
        tool: crate::domain::EphemeralCliTool,
        invocation: CliInvocation,
        egress: Option<EgressPlan<'_>>,
        secret: Option<(String, zeroize::Zeroizing<String>)>,
        registry_auth: Option<&RegistryAuth>,
    ) -> Result<serde_json::Value, GatewayError> {
        self.event_store
            .append_event(
                "CliToolInvocationStarted",
                &serde_json::to_value(GatewayEvent::CliToolInvocationStarted {
                    execution_id: invocation.execution_id.clone(),
                    tool_name: tool.name.clone(),
                    docker_image: tool.docker_image.clone(),
                    command: invocation.command.clone(),
                    args: invocation.args.clone(),
                    tenant_id: invocation.tenant_id.clone(),
                    egress_hosts: tool.egress_hosts.clone(),
                    started_at: chrono::Utc::now(),
                })?,
            )
            .await?;

        let proxy = match &egress {
            Some(plan) => Some(
                egress_proxy_runner::start(
                    &self.container_cli,
                    plan,
                    &invocation.execution_id,
                    &tool.egress_hosts,
                )
                .await?,
            ),
            None => None,
        };
        let execution_id = invocation.execution_id.clone();
        let tool_name = tool.name.clone();
        let run = self
            .run_tool(
                tool,
                invocation,
                egress.as_ref(),
                proxy.as_ref(),
                secret,
                registry_auth,
            )
            .await;
        let Some(proxy) = proxy else {
            return run;
        };
        let outcome = egress_proxy_runner::stop(&self.container_cli, &proxy).await;
        self.record_egress(&execution_id, &tool_name, &outcome)
            .await?;
        let mut answer = run?;
        answer["egress_allowed"] = json!(outcome.summary.allowed);
        answer["egress_denied"] = json!(outcome
            .decisions
            .iter()
            .filter(|d| !d.allowed)
            .map(|d| json!({"host": d.host, "port": d.port, "reason": d.reason}))
            .collect::<Vec<_>>());
        if outcome.summary.unlogged > 0 {
            answer["egress_unlogged"] = json!(outcome.summary.unlogged);
        }
        Ok(answer)
    }

    /// Run the tool's container and answer what it printed.
    async fn run_tool(
        &self,
        tool: crate::domain::EphemeralCliTool,
        invocation: CliInvocation,
        egress: Option<&EgressPlan<'_>>,
        proxy: Option<&egress_proxy_runner::RunningProxy>,
        secret: Option<(String, zeroize::Zeroizing<String>)>,
        registry_auth: Option<&RegistryAuth>,
    ) -> Result<serde_json::Value, GatewayError> {
        // Named, so the container can be removed when the call ends early
        // (ADR-053 Pillar 4): dropping the container CLI's process does not
        // stop a container it started.
        let container_name = sanitize_volume_name(
            &format!(
                "aegis-cli-{}-{}",
                invocation.execution_id,
                uuid::Uuid::new_v4()
            ),
            "aegis-cli",
        );
        let mut cmd = Command::new(&self.container_cli);
        if let Some(auth) = registry_auth {
            // The image is pulled with this call's login and no other.
            auth.apply(&mut cmd);
        }
        cmd.arg("run")
            .arg("--rm")
            .arg("--name")
            .arg(&container_name)
            .arg("--network")
            .arg(egress.map_or("none", |plan| plan.internal_network))
            .arg("--read-only")
            .arg("--security-opt")
            .arg("no-new-privileges")
            .arg("--cap-drop")
            .arg("ALL");
        if invocation.fsal_mounts.is_empty() {
            return Err(GatewayError::Validation(
                "CLI invocation requires at least one fsal mount".to_string(),
            ));
        }
        for mount in &invocation.fsal_mounts {
            let volume_source = sanitize_volume_name(
                &format!("aegis-cli-{}-{}", invocation.execution_id, mount.volume_id),
                "aegis-cli-workspace",
            );
            let readonly_suffix = if mount.read_only { ",ro" } else { "" };
            cmd.arg("--mount").arg(format!(
                "type=volume,src={volume_source},dst={},volume-driver=local,volume-opt=type=nfs,volume-opt=o=addr={},nfsvers=3,proto=tcp,port={},mountport={},soft,timeo=10,nolock{},volume-opt=device=:{}",
                mount.mount_path,
                self.nfs_server_host,
                self.nfs_port,
                self.nfs_mount_port,
                readonly_suffix,
                mount.remote_path
            ));
        }
        cmd.arg("-w").arg("/workspace");
        if let Some((name, value)) = &secret {
            // By name only: the container CLI reads the value from its own
            // environment, so it is not on any command line.
            cmd.arg("--env")
                .arg(name.as_str())
                .env(name.as_str(), value.as_str());
        }

        if let Some(proxy) = proxy {
            // The tool resolves nothing: no resolver, and its proxy named by
            // address (ADR-167 D11.8). The URL carries the call's token, so
            // it goes by name, like the secret.
            cmd.arg("--dns").arg("none");
            for name in ["HTTPS_PROXY", "https_proxy"] {
                cmd.arg("--env").arg(name).env(name, proxy.url.as_str());
            }
            cmd.arg("--env").arg("WRANGLER_SEND_METRICS=false");
        }

        cmd.arg(&tool.docker_image)
            .arg(&invocation.command)
            .args(&invocation.args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        // Each stream is kept up to the cap plus the longest text scrubbed
        // from it, so a secret straddling the cap is still scrubbed whole,
        // then cut to the cap; the rest is read and dropped as it arrives
        // (ADR-053 Pillar 4: output capped at 1 MiB, never held whole).
        let scrub_margin = secret
            .as_ref()
            .map_or(0, |(_, value)| value.len())
            .max(proxy.map_or(0, |proxy| proxy.token.len()));
        let keep = CLI_OUTPUT_CAP_BYTES + scrub_margin;

        let start = Instant::now();
        let mut child = cmd
            .spawn()
            .map_err(|e| GatewayError::Internal(format!("failed to spawn container cli: {e}")))?;
        let out = child.stdout.take();
        let err = child.stderr.take();

        let timeout = std::time::Duration::from_secs(tool.default_timeout_seconds as u64);
        let run_output = tokio::time::timeout(timeout, async {
            // Both streams at once: a tool that fills stderr while stdout
            // is read would otherwise block until its timeout.
            let (stdout, stderr) = tokio::join!(read_capped(out, keep), read_capped(err, keep));
            let status = child.wait().await;
            (stdout, stderr, status)
        })
        .await;

        if run_output.is_err() {
            // The timeout dropped the read, not the container: stop the CLI
            // process and remove the container by its name.
            let _ = child.start_kill();
            remove_container(&self.container_cli, &container_name).await;
        }

        let ((mut stdout, stdout_read), (mut stderr, stderr_read), status_res) =
            run_output.map_err(|_| GatewayError::CliTimeout)?;
        let stdout_dropped = stdout_read > keep as u64;
        let stderr_dropped = stderr_read > keep as u64;
        if let Some((_, value)) = &secret {
            stdout = scrub(&stdout, value.as_bytes(), stdout_dropped);
            stderr = scrub(&stderr, value.as_bytes(), stderr_dropped);
        }
        if let Some(proxy) = proxy {
            stdout = scrub(&stdout, proxy.token.as_bytes(), stdout_dropped);
            stderr = scrub(&stderr, proxy.token.as_bytes(), stderr_dropped);
        }
        let stdout_cut = cut_to_cap(&mut stdout, stdout_dropped);
        let stderr_cut = cut_to_cap(&mut stderr, stderr_dropped);

        let status = status_res
            .map_err(|e| GatewayError::Internal(format!("failed to wait process: {e}")))?;
        let code = status.code().unwrap_or(-1);

        self.event_store
            .append_event(
                "CliToolInvocationCompleted",
                &serde_json::to_value(GatewayEvent::CliToolInvocationCompleted {
                    execution_id: invocation.execution_id,
                    tool_name: tool.name,
                    exit_code: code,
                    stdout_bytes: stdout.len(),
                    stderr_bytes: stderr.len(),
                    duration_ms: start.elapsed().as_millis() as u64,
                    completed_at: chrono::Utc::now(),
                })?,
            )
            .await?;

        // What the tool printed is measured, not what was kept of it. The tool
        // has run to its end: its output is refused, never cut to the limit.
        if let Some(max_bytes) = invocation.max_response_size {
            if stdout_read + stderr_read > max_bytes {
                return Err(GatewayError::response_too_large(max_bytes));
            }
        }

        Ok(json!({
            "exit_code": code,
            "stdout": answered_text(&stdout, stdout_cut),
            "stderr": answered_text(&stderr, stderr_cut)
        }))
    }
}

impl CliEngine {
    /// Record in SEAL what the call's egress proxy decided: each logged
    /// decision, then the counts, including those past the logging cap.
    async fn record_egress(
        &self,
        execution_id: &str,
        tool_name: &str,
        outcome: &egress_proxy_runner::EgressOutcome,
    ) -> Result<(), GatewayError> {
        for decision in &outcome.decisions {
            let (kind, event) = if decision.allowed {
                (
                    "CliToolEgressAllowed",
                    GatewayEvent::CliToolEgressAllowed {
                        execution_id: execution_id.to_string(),
                        tool_name: tool_name.to_string(),
                        host: decision.host.clone(),
                        port: decision.port,
                        decided_at: chrono::Utc::now(),
                    },
                )
            } else {
                (
                    "CliToolEgressDenied",
                    GatewayEvent::CliToolEgressDenied {
                        execution_id: execution_id.to_string(),
                        tool_name: tool_name.to_string(),
                        host: decision.host.clone(),
                        port: decision.port,
                        reason: decision.reason.clone().unwrap_or_default(),
                        decided_at: chrono::Utc::now(),
                    },
                )
            };
            self.event_store
                .append_event(kind, &serde_json::to_value(event)?)
                .await?;
        }
        self.event_store
            .append_event(
                "CliToolEgressSummary",
                &serde_json::to_value(GatewayEvent::CliToolEgressSummary {
                    execution_id: execution_id.to_string(),
                    tool_name: tool_name.to_string(),
                    allowed: outcome.summary.allowed,
                    denied: outcome.summary.denied,
                    unlogged: outcome.summary.unlogged,
                    recorded_at: chrono::Utc::now(),
                })?,
            )
            .await
    }

    /// How the tool reaches the network (ADR-167 D11.3, D11.8): not at
    /// all, unless it declares the hosts it reaches and the call's security
    /// context lets its tools reach the network; then through its own
    /// egress proxy, from the operator's internal network. A tool that
    /// reaches the network and may not, or has no way to, is refused before
    /// anything runs.
    fn egress_plan(
        &self,
        tool: &crate::domain::EphemeralCliTool,
        invocation: &CliInvocation,
    ) -> Result<Option<EgressPlan<'_>>, GatewayError> {
        use crate::domain::CliEgressMode;
        use crate::infrastructure::errors::RefusalCode;
        if tool.egress_hosts.is_empty() {
            return Ok(None);
        }
        if invocation.cli_egress.mode != CliEgressMode::Open {
            return Err(GatewayError::refused(
                RefusalCode::EgressNotAllowed,
                format!(
                    "CLI tool '{}' reaches {}, and security context '{}' lets its tools reach no network (cli_egress.mode is none).",
                    tool.name,
                    tool.egress_hosts.join(", "),
                    invocation.security_context
                ),
            ));
        }
        match (
            self.egress_network.as_deref(),
            self.egress_internal_network.as_deref(),
            self.egress_proxy_image.as_deref(),
        ) {
            (Some(egress_network), Some(internal_network), Some(proxy_image)) => {
                Ok(Some(EgressPlan {
                    internal_network,
                    egress_network,
                    proxy_image,
                }))
            }
            (egress, internal, image) => {
                let missing: Vec<&str> = [
                    (egress.is_none(), "spec.cli.egress_network"),
                    (internal.is_none(), "spec.cli.egress_internal_network"),
                    (image.is_none(), "spec.cli.egress_proxy_image"),
                ]
                .into_iter()
                .filter_map(|(missing, name)| missing.then_some(name))
                .collect();
                Err(GatewayError::refused(
                    RefusalCode::EgressNotConfigured,
                    format!(
                        "CLI tool '{}' reaches the network, and this gateway has no way for it to: {} unset.",
                        tool.name,
                        missing.join(", ")
                    ),
                ))
            }
        }
    }

    /// The tool's secret, as `(env, value)`, opened from the call's sealed
    /// credential; `None` for a tool that names none. Refused when a tool
    /// that names one gets none, when the value was sealed to another key or
    /// for another call, and when a tool that names none is handed one.
    fn open_credential(
        &self,
        tool: &crate::domain::EphemeralCliTool,
        invocation: &CliInvocation,
        tenant: Option<&str>,
    ) -> Result<Option<(String, zeroize::Zeroizing<String>)>, GatewayError> {
        use crate::infrastructure::credential_seal::CallBinding;
        use crate::infrastructure::errors::RefusalCode;
        match (&tool.credential, &invocation.sealed_credential) {
            (None, None) => Ok(None),
            (None, Some(_)) => Err(GatewayError::refused(
                RefusalCode::InvalidArguments,
                format!(
                    "CLI tool '{}' runs with no credential; the call carries one.",
                    tool.name
                ),
            )),
            (Some(_), None) => Err(GatewayError::refused(
                RefusalCode::CredentialMissing,
                format!(
                    "CLI tool '{}' runs with its tenant secret, and the call carries none.",
                    tool.name
                ),
            )),
            (Some(credential), Some(sealed)) => {
                let value = self.credential_key.open(
                    sealed,
                    CallBinding {
                        execution_id: &invocation.execution_id,
                        tool_name: &invocation.tool_name,
                        tenant_id: tenant.unwrap_or(""),
                    },
                )?;
                Ok(Some((credential.env().to_string(), value)))
            }
        }
    }
}

/// The most of each output stream a CLI tool's answer carries (ADR-053
/// Pillar 4).
const CLI_OUTPUT_CAP_BYTES: usize = 1_048_576;

/// Read `reader` to its end, keeping at most `keep` bytes and dropping the
/// rest as it arrives, so a chatty tool holds no more than `keep` in memory
/// and is never blocked on a full pipe. Answers what it kept and how many
/// bytes it read.
async fn read_capped<R>(reader: Option<R>, keep: usize) -> (Vec<u8>, u64)
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut kept = Vec::new();
    let mut read = 0u64;
    let Some(mut reader) = reader else {
        return (kept, read);
    };
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                read += n as u64;
                let room = keep.saturating_sub(kept.len());
                kept.extend_from_slice(&chunk[..n.min(room)]);
            }
        }
    }
    (kept, read)
}

/// Cut a scrubbed stream to the cap. Answers whether any of the stream is
/// missing: cut here, or `dropped` while it was read, which its length no
/// longer shows once scrubbing has made it shorter.
fn cut_to_cap(output: &mut Vec<u8>, dropped: bool) -> bool {
    let cut = dropped || output.len() > CLI_OUTPUT_CAP_BYTES;
    output.truncate(CLI_OUTPUT_CAP_BYTES);
    cut
}

/// A stream as the answer carries it. One that was cut ends in a line of its
/// own that says so, or its reader takes the part for the whole.
fn answered_text(output: &[u8], cut: bool) -> String {
    let mut text = String::from_utf8_lossy(output).into_owned();
    if cut {
        if !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&format!("[output cut at {CLI_OUTPUT_CAP_BYTES} bytes]"));
    }
    text
}

/// Remove a tool's container by name, whatever state it is in; a failure is
/// logged, never answered over the call's own error.
async fn remove_container(container_cli: &str, name: &str) {
    match Command::new(container_cli)
        .arg("rm")
        .arg("-f")
        .arg(name)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
    {
        Ok(status) if status.success() => {}
        Ok(status) => tracing::warn!("container rm -f {} exited with {}", name, status),
        Err(err) => tracing::warn!("container rm -f {} failed: {}", name, err),
    }
}

/// `output` with every occurrence of `secret` replaced by `[REDACTED]`. When
/// the rest of the stream was `dropped`, `output` can end inside an occurrence:
/// an end that is a beginning of `secret` is left out. The margin kept past the
/// cap does not hide it, because each replacement moves the end up.
fn scrub(output: &[u8], secret: &[u8], dropped: bool) -> Vec<u8> {
    const MARK: &[u8] = b"[REDACTED]";
    if secret.is_empty() {
        return output.to_vec();
    }
    let mut out = Vec::with_capacity(output.len());
    let mut i = 0;
    while i < output.len() {
        if output[i..].starts_with(secret) {
            out.extend_from_slice(MARK);
            i += secret.len();
        } else if dropped && secret.starts_with(&output[i..]) {
            break;
        } else {
            out.push(output[i]);
            i += 1;
        }
    }
    out
}

fn credential_path_label(path: &CredentialResolutionPath) -> &'static str {
    match path {
        CredentialResolutionPath::SystemJit { .. } => "system_jit",
        CredentialResolutionPath::HumanDelegated { .. } => "human_delegated",
        CredentialResolutionPath::Auto { .. } => "auto",
        CredentialResolutionPath::StaticRef(_) => "static_ref",
        CredentialResolutionPath::UserBound { .. } => "user_bound",
    }
}

fn credential_path_target_service(path: &CredentialResolutionPath) -> &str {
    match path {
        CredentialResolutionPath::HumanDelegated { target_service }
        | CredentialResolutionPath::Auto { target_service, .. } => target_service,
        _ => "container_registry",
    }
}

fn sanitize_volume_name(candidate: &str, fallback: &str) -> String {
    let mut value = candidate
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
                ch
            } else {
                '-'
            }
        })
        .collect::<String>();
    if value.is_empty() {
        value = fallback.to_string();
    }
    value
}

/// One call's registry login (ADR-053 Pillar 5): an auth file of its own, in
/// a directory only this process reads (0700, its files 0600), given to the
/// call's container CLI processes and to no other. The directory, and the
/// credential in it, is removed when this drops, on every return path.
struct RegistryAuth {
    dir: std::path::PathBuf,
}

impl RegistryAuth {
    /// The file docker reads under `DOCKER_CONFIG`.
    const DOCKER_FILE: &'static str = "config.json";
    /// The file podman is pointed at by `REGISTRY_AUTH_FILE`.
    const PODMAN_FILE: &'static str = "auth.json";

    fn create(root: &std::path::Path) -> Result<Self, GatewayError> {
        use std::io::Write as _;
        use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
        let failed = |e: std::io::Error| {
            GatewayError::Internal(format!("failed to make the call's registry auth file: {e}"))
        };
        let dir = root.join(format!("aegis-cli-auth-{}", uuid::Uuid::new_v4().simple()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(failed)?;
        // From here on the drop removes the directory, whatever fails next.
        let auth = Self { dir };
        for name in [Self::DOCKER_FILE, Self::PODMAN_FILE] {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(auth.dir.join(name))
                .and_then(|mut file| file.write_all(b"{}"))
                .map_err(failed)?;
        }
        Ok(auth)
    }

    /// Point a container CLI process at this call's auth file, for docker
    /// and for podman, so it neither reads nor writes the host's.
    fn apply(&self, cmd: &mut Command) {
        cmd.env("DOCKER_CONFIG", &self.dir)
            .env("REGISTRY_AUTH_FILE", self.dir.join(Self::PODMAN_FILE));
    }
}

impl Drop for RegistryAuth {
    fn drop(&mut self) {
        if let Err(err) = std::fs::remove_dir_all(&self.dir) {
            tracing::warn!(
                "removing the call's registry auth directory {} failed: {}",
                self.dir.display(),
                err
            );
        }
    }
}

/// Where each call's registry auth directory is made: the runtime directory
/// (`XDG_RUNTIME_DIR`), else `/dev/shm`, both memory-backed, so a registry
/// credential is not written to disk (ADR-053 Pillar 5); else the temporary
/// directory, with a warning.
fn registry_auth_root() -> std::path::PathBuf {
    let memory_backed = std::env::var_os("XDG_RUNTIME_DIR")
        .map(std::path::PathBuf::from)
        .into_iter()
        .chain([std::path::PathBuf::from("/dev/shm")])
        .find(|dir| dir.is_dir());
    memory_backed.unwrap_or_else(|| {
        let dir = std::env::temp_dir();
        tracing::warn!(
            "no XDG_RUNTIME_DIR or /dev/shm: CLI tools' registry logins go to {}",
            dir.display()
        );
        dir
    })
}

async fn container_login(
    container_cli: &str,
    credentials: &RegistryCredentials,
    auth: &RegistryAuth,
) -> Result<(), GatewayError> {
    let mut cmd = Command::new(container_cli);
    auth.apply(&mut cmd);
    cmd.arg("login")
        .arg(&credentials.registry)
        .arg("--username")
        .arg(credentials.username.expose())
        .arg("--password-stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| GatewayError::Internal(format!("failed to spawn container login: {e}")))?;

    if let Some(stdin) = child.stdin.as_mut() {
        stdin
            .write_all(credentials.password.expose().as_bytes())
            .await
            .map_err(|e| {
                GatewayError::Internal(format!("failed to write container login stdin: {e}"))
            })?;
        stdin.write_all(b"\n").await.map_err(|e| {
            GatewayError::Internal(format!("failed to finalize container login stdin: {e}"))
        })?;
    } else {
        return Err(GatewayError::Internal(
            "container login stdin unavailable".to_string(),
        ));
    }

    let output = child
        .wait_with_output()
        .await
        .map_err(|e| GatewayError::Internal(format!("failed to wait container login: {e}")))?;
    if !output.status.success() {
        return Err(GatewayError::Internal(format!(
            "container login failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )));
    }

    Ok(())
}

async fn container_logout(
    container_cli: &str,
    registry: &str,
    auth: &RegistryAuth,
) -> Result<(), GatewayError> {
    let mut cmd = Command::new(container_cli);
    auth.apply(&mut cmd);
    let output = cmd
        .arg("logout")
        .arg(registry)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|e| GatewayError::Internal(format!("failed to spawn container logout: {e}")))?;
    if !output.status.success() {
        return Err(GatewayError::Internal(format!(
            "container logout failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use std::collections::HashMap;
    use tokio::sync::RwLock;

    use crate::domain::{
        CredentialResolutionPath, EphemeralCliTool, EphemeralCliToolRepository,
        EphemeralCliToolSummary,
    };
    use crate::infrastructure::persistence::EventStore;

    #[derive(Default)]
    struct InMemoryCliToolRepo {
        tools: RwLock<HashMap<String, EphemeralCliTool>>,
    }

    #[async_trait]
    impl EphemeralCliToolRepository for InMemoryCliToolRepo {
        async fn save(&self, tool: EphemeralCliTool) -> Result<(), GatewayError> {
            self.tools.write().await.insert(tool.name.clone(), tool);
            Ok(())
        }

        async fn find_by_name(
            &self,
            _tenant: Option<&str>,
            name: &str,
        ) -> Result<Option<EphemeralCliTool>, GatewayError> {
            Ok(self.tools.read().await.get(name).cloned())
        }

        async fn list_for_tenant(
            &self,
            _tenant_id: Option<&str>,
        ) -> Result<Vec<EphemeralCliToolSummary>, GatewayError> {
            Ok(self
                .tools
                .read()
                .await
                .values()
                .map(|tool| EphemeralCliToolSummary {
                    egress_hosts: tool.egress_hosts.clone(),
                    name: tool.name.clone(),
                    description: tool.description.clone(),
                    docker_image: tool.docker_image.clone(),
                    allowed_subcommands: tool.allowed_subcommands.clone(),
                    require_semantic_judge: tool.require_semantic_judge,
                    credential: tool.credential.clone(),
                })
                .collect())
        }

        async fn delete(&self, _tenant: Option<&str>, name: &str) -> Result<(), GatewayError> {
            self.tools.write().await.remove(name);
            Ok(())
        }
    }

    struct NoopEventStore;

    #[async_trait]
    impl EventStore for NoopEventStore {
        async fn append_event(
            &self,
            _event_type: &str,
            _payload: &serde_json::Value,
        ) -> Result<(), GatewayError> {
            Ok(())
        }
    }

    pub(super) fn test_config() -> GatewayConfig {
        GatewayConfig {
            bind_addr: "127.0.0.1:8089".to_string(),
            grpc_bind_addr: "127.0.0.1:50055".to_string(),
            database_url: "sqlite::memory:".to_string(),
            jwks_validator: std::sync::Arc::new(
                crate::infrastructure::jwks_validator::JwksValidator::new(String::new(), 300),
            ),
            operator_jwt_issuer: "issuer".to_string(),
            operator_jwt_audience: "audience".to_string(),
            auth_disabled: true,
            operator_role_claim: "aegis_role".to_string(),
            operator_delegating_clients: vec!["aegis-orchestrator".to_string()],
            seal_jwt_audience: "seal-audience".to_string(),
            seal_jwt_jwks: std::sync::Arc::new(
                crate::infrastructure::jwks_validator::JwksValidator::with_cached_jwks(
                    serde_json::json!({"keys": []}),
                ),
            ),
            seal_jwt_jwks_issuer: "seal-issuer".to_string(),
            openbao_addr: None,
            openbao_token: None,
            openbao_kv_mount: "secret".to_string(),
            keycloak_token_exchange_url: None,
            keycloak_client_id: None,
            keycloak_client_secret: None,
            semantic_judge_url: None,
            ui_enabled: true,
            container_cli: "docker".to_string(),
            nfs_server_host: "127.0.0.1".to_string(),
            nfs_port: 2049,
            nfs_mount_port: 20048,
            cli_egress_network: None,
            cli_egress_internal_network: None,
            cli_egress_proxy_image: None,
            orchestrator_url: None,
            grpc_tls: None,
            seal_body_limit_bytes: crate::domain::config_manifest::DEFAULT_SEAL_BODY_LIMIT_BYTES,
            request_bodies: Default::default(),
            trusted_proxies: Vec::new(),
            mcp_servers: Vec::new(),
            private_mcp_server: None,
            security_contexts: Vec::new(),
            apis: Vec::new(),
        }
    }

    #[tokio::test]
    async fn cli_registry_human_delegated_rejected_without_context_capability() {
        let repo = Arc::new(InMemoryCliToolRepo::default());
        repo.save(EphemeralCliTool {
            egress_hosts: vec![],
            name: "terraform".to_string(),
            description: "infra cli".to_string(),
            docker_image: "mcp/terraform:1.9".to_string(),
            allowed_subcommands: vec!["plan".to_string()],
            require_semantic_judge: false,
            default_timeout_seconds: 30,
            registry_credential_path: Some(CredentialResolutionPath::HumanDelegated {
                target_service: "ghcr.io".to_string(),
            }),
            credential: None,
            tenant_id: None,
        })
        .await
        .expect("seed tool");

        let engine = CliEngine::new(
            repo,
            CredentialResolver::new(test_config()),
            SemanticGate::new(None),
            Arc::new(NoopEventStore),
            test_config(),
            Arc::new(CredentialKey::generate()),
        );

        let result = engine
            .invoke(CliInvocation {
                execution_id: "exec-1".to_string(),
                security_context: "zaru-free".to_string(),
                cli_egress: Default::default(),
                max_response_size: None,
                tool_name: "terraform".to_string(),
                command: "plan".to_string(),
                args: vec![],
                fsal_mounts: vec![CliFsalMount {
                    volume_id: "vol-1".to_string(),
                    mount_path: "/workspace".to_string(),
                    read_only: false,
                    remote_path: "/aegis/volumes/tenant-a/vol-1".to_string(),
                }],
                tenant_id: Some("tenant-a".to_string()),
                zaru_user_token: Some("user-token".to_string()),
                allow_human_delegated_credentials: false,
                authenticated_tenant: Some("tenant-a".to_string()),
                authenticated_identity_kind: IdentityKind::Consumer,
                sealed_credential: None,
            })
            .await;

        assert!(matches!(result, Err(GatewayError::Forbidden)));
    }

    fn cli_tool_fixture() -> EphemeralCliTool {
        EphemeralCliTool {
            egress_hosts: vec![],
            name: "terraform".to_string(),
            description: "infra cli".to_string(),
            docker_image: "mcp/terraform:1.9".to_string(),
            allowed_subcommands: vec!["plan".to_string()],
            require_semantic_judge: false,
            default_timeout_seconds: 30,
            registry_credential_path: None,
            credential: None,
            tenant_id: None,
        }
    }

    fn cli_invocation_with(
        invocation_tenant: Option<&str>,
        authenticated_tenant: Option<&str>,
        identity_kind: IdentityKind,
    ) -> CliInvocation {
        CliInvocation {
            execution_id: "exec-1".to_string(),
            security_context: "internal".to_string(),
            cli_egress: Default::default(),
            max_response_size: None,
            tool_name: "terraform".to_string(),
            command: "plan".to_string(),
            args: vec![],
            fsal_mounts: vec![CliFsalMount {
                volume_id: "vol-1".to_string(),
                mount_path: "/workspace".to_string(),
                read_only: false,
                remote_path: format!(
                    "/aegis/volumes/{}/vol-1",
                    invocation_tenant.unwrap_or("tenant-a")
                ),
            }],
            tenant_id: invocation_tenant.map(ToString::to_string),
            zaru_user_token: None,
            allow_human_delegated_credentials: false,
            authenticated_tenant: authenticated_tenant.map(ToString::to_string),
            authenticated_identity_kind: identity_kind,
            sealed_credential: None,
        }
    }

    fn make_engine(repo: Arc<InMemoryCliToolRepo>) -> CliEngine {
        CliEngine::new(
            repo,
            CredentialResolver::new(test_config()),
            SemanticGate::new(None),
            Arc::new(NoopEventStore),
            test_config(),
            Arc::new(CredentialKey::generate()),
        )
    }

    /// Regression: a Consumer-tier caller may NOT pass `invocation.tenant_id`
    /// that differs from the authenticated tenant. Per ADR-097, the
    /// authenticated tenant is the sole source of truth; a mismatched arg
    /// would have leaked another tenant's resources.
    #[tokio::test]
    async fn cli_engine_rejects_tenant_arg_mismatch_for_consumer() {
        let repo = Arc::new(InMemoryCliToolRepo::default());
        repo.save(cli_tool_fixture()).await.expect("seed tool");
        let engine = make_engine(repo);

        let result = engine
            .invoke(cli_invocation_with(
                Some("u-otheruser-deadbeef"),
                Some("u-mytenant-cafef00d"),
                IdentityKind::Consumer,
            ))
            .await;

        assert!(
            matches!(result, Err(GatewayError::Forbidden)),
            "consumer tenant-arg mismatch must be rejected as Forbidden, got: {:?}",
            result
        );
    }

    /// Regression: per ADR-100, a ServiceAccount identity is permitted to
    /// delegate a tenant via `invocation.tenant_id` even when it differs
    /// from its own authenticated tenant. The mismatch check must not fire.
    /// We cannot complete the full container invocation in unit tests, so
    /// we assert that the request progresses past the tenant gate (i.e. the
    /// failure mode is NOT `Forbidden`).
    #[tokio::test]
    async fn cli_engine_allows_tenant_arg_delegation_for_service_account() {
        let repo = Arc::new(InMemoryCliToolRepo::default());
        repo.save(cli_tool_fixture()).await.expect("seed tool");
        let engine = make_engine(repo);

        let result = engine
            .invoke(cli_invocation_with(
                Some("u-delegated-tenant"),
                Some("svc-zaru-tenant"),
                IdentityKind::ServiceAccount,
            ))
            .await;

        // The tenant-mismatch check (Forbidden) must NOT be the failure
        // here. Other downstream errors (e.g. failing to spawn a container
        // in the unit-test environment) are acceptable for this regression
        // — we only care that the delegation gate let the call through.
        assert!(
            !matches!(result, Err(GatewayError::Forbidden)),
            "service-account delegation must NOT be rejected as Forbidden"
        );
    }

    /// Regression: when `invocation.tenant_id` matches the authenticated
    /// tenant exactly, a Consumer caller is allowed through the tenant gate.
    #[tokio::test]
    async fn cli_engine_allows_tenant_arg_match_for_consumer() {
        let repo = Arc::new(InMemoryCliToolRepo::default());
        repo.save(cli_tool_fixture()).await.expect("seed tool");
        let engine = make_engine(repo);

        let result = engine
            .invoke(cli_invocation_with(
                Some("u-mytenant-cafef00d"),
                Some("u-mytenant-cafef00d"),
                IdentityKind::Consumer,
            ))
            .await;

        assert!(
            !matches!(result, Err(GatewayError::Forbidden)),
            "matching tenant arg must NOT be rejected as Forbidden"
        );
    }
}

#[cfg(test)]
fn tests_config() -> GatewayConfig {
    tests::test_config()
}

/// A CLI tool's tenant secret reaches its one container and nothing else
/// (AEGIS ADR-167 D11.2). The container CLI is a stand-in script that records
/// its arguments and the secret's environment variable, then prints the
/// secret on stdout and stderr, as a careless tool would.
#[cfg(test)]
mod tenant_secret_tests {
    use std::collections::HashMap;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    use async_trait::async_trait;
    use tokio::sync::{Mutex, RwLock};

    use super::*;
    use crate::domain::{
        CliToolCredential, EphemeralCliTool, EphemeralCliToolRepository, EphemeralCliToolSummary,
    };
    use crate::infrastructure::credential_seal::{seal, CallBinding};
    use crate::infrastructure::errors::RefusalCode;

    const CANARY: &str = "canary-7f3e-secret-value";
    const ENV: &str = "CLOUDFLARE_API_TOKEN";

    #[derive(Default)]
    struct Tools(RwLock<HashMap<String, EphemeralCliTool>>);

    #[async_trait]
    impl EphemeralCliToolRepository for Tools {
        async fn save(&self, tool: EphemeralCliTool) -> Result<(), GatewayError> {
            self.0.write().await.insert(tool.name.clone(), tool);
            Ok(())
        }
        async fn find_by_name(
            &self,
            _tenant: Option<&str>,
            name: &str,
        ) -> Result<Option<EphemeralCliTool>, GatewayError> {
            Ok(self.0.read().await.get(name).cloned())
        }
        async fn list_for_tenant(
            &self,
            _tenant_id: Option<&str>,
        ) -> Result<Vec<EphemeralCliToolSummary>, GatewayError> {
            Ok(Vec::new())
        }
        async fn delete(&self, _tenant: Option<&str>, _name: &str) -> Result<(), GatewayError> {
            Ok(())
        }
    }

    #[derive(Default)]
    struct Events(Mutex<Vec<String>>);

    #[async_trait]
    impl EventStore for Events {
        async fn append_event(
            &self,
            event_type: &str,
            payload: &serde_json::Value,
        ) -> Result<(), GatewayError> {
            self.0.lock().await.push(format!("{event_type} {payload}"));
            Ok(())
        }
    }

    struct Rig {
        dir: PathBuf,
        engine: CliEngine,
        key: Arc<CredentialKey>,
        events: Arc<Events>,
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    impl Rig {
        async fn new(credential: Option<CliToolCredential>) -> Self {
            Self::with(credential, Vec::new(), None).await
        }

        async fn with(
            credential: Option<CliToolCredential>,
            egress_hosts: Vec<String>,
            egress_network: Option<&str>,
        ) -> Self {
            let dir = std::env::temp_dir().join(format!("gw-cli-secret-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).expect("temp dir");
            let cli = dir.join("container-cli");
            std::fs::write(
                &cli,
                format!(
                    r#"#!/bin/sh
d='{d}'
printf '%s\n' "$*" >> "$d/calls"
case "$1" in
  run)
    if [ "$2" = "-d" ]; then
      printf '%s\n' "$@" > "$d/proxy-args"
      printf '%s' "$SEAL_EGRESS_PROXY_TOKEN" > "$d/proxy-token"
      echo proxy-1
      exit 0
    fi
    printf '%s\n' "$@" > "$d/args"
    printf '%s' "${ENV}" > "$d/env"
    printf '%s' "$HTTPS_PROXY" > "$d/https-proxy"
    echo "deployed with ${ENV} to https://preview.example.pages.dev"
    echo "debug: ${ENV}" >&2
    echo "proxy: $HTTPS_PROXY" >&2
    ;;
  inspect) echo 10.89.7.2 ;;
  logs) cat "$d/proxy-log" 2>/dev/null ;;
esac
"#,
                    d = dir.display()
                ),
            )
            .expect("write stand-in");
            std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o755)).expect("chmod");

            let tools = Arc::new(Tools::default());
            tools
                .save(EphemeralCliTool {
                    egress_hosts,
                    name: "wrangler-pages-deploy".to_string(),
                    description: "deploy".to_string(),
                    docker_image: "example/wrangler:1".to_string(),
                    allowed_subcommands: vec!["pages".to_string()],
                    require_semantic_judge: false,
                    default_timeout_seconds: 30,
                    registry_credential_path: None,
                    credential,
                    tenant_id: Some("tenant-a".to_string()),
                })
                .await
                .expect("seed");
            let mut config = super::tests_config();
            config.container_cli = cli.display().to_string();
            config.cli_egress_network = egress_network.map(ToString::to_string);
            config.cli_egress_internal_network = Some(INTERNAL_NETWORK.to_string());
            config.cli_egress_proxy_image = Some(PROXY_IMAGE.to_string());
            std::fs::write(dir.join("proxy-log"), PROXY_LOG).expect("proxy log");
            let key = Arc::new(CredentialKey::generate());
            let events = Arc::new(Events::default());
            let engine = CliEngine::new(
                tools,
                CredentialResolver::new(config.clone()),
                SemanticGate::new(None),
                events.clone(),
                config,
                key.clone(),
            );
            Self {
                dir,
                engine,
                key,
                events,
            }
        }

        fn sealed_for(&self, execution_id: &str) -> SealedCredential {
            seal(
                &self.key.published(),
                CallBinding {
                    execution_id,
                    tool_name: "wrangler-pages-deploy",
                    tenant_id: "tenant-a",
                },
                CANARY,
            )
            .expect("seal")
        }

        fn invocation(&self, sealed: Option<SealedCredential>) -> CliInvocation {
            CliInvocation {
                execution_id: "exec-1".to_string(),
                security_context: "internal".to_string(),
                cli_egress: Default::default(),
                max_response_size: None,
                tool_name: "wrangler-pages-deploy".to_string(),
                command: "pages".to_string(),
                args: vec!["deploy".to_string(), "out".to_string()],
                fsal_mounts: vec![CliFsalMount {
                    volume_id: "vol-1".to_string(),
                    mount_path: "/workspace".to_string(),
                    read_only: true,
                    remote_path: "/aegis/volumes/tenant-a/vol-1".to_string(),
                }],
                tenant_id: Some("tenant-a".to_string()),
                zaru_user_token: None,
                allow_human_delegated_credentials: false,
                authenticated_tenant: None,
                authenticated_identity_kind: IdentityKind::ServiceAccount,
                sealed_credential: sealed,
            }
        }

        fn ran(&self) -> bool {
            self.dir.join("args").exists()
        }

        fn read(&self, name: &str) -> String {
            std::fs::read_to_string(self.dir.join(name)).unwrap_or_default()
        }
    }

    fn tenant_secret() -> Option<CliToolCredential> {
        Some(CliToolCredential::TenantSecret {
            path: "cloudflare/pages-deploy".to_string(),
            field: "token".to_string(),
            env: ENV.to_string(),
        })
    }

    #[tokio::test]
    async fn the_secret_is_in_the_containers_environment_and_in_no_argument_answer_or_event() {
        let rig = Rig::new(tenant_secret()).await;
        let answer = rig
            .engine
            .invoke(rig.invocation(Some(rig.sealed_for("exec-1"))))
            .await
            .expect("the tool runs");

        assert_eq!(
            rig.read("env"),
            CANARY,
            "the container did not get the secret"
        );
        let args = rig.read("args");
        assert!(
            args.lines().any(|a| a == ENV),
            "the variable is not passed by name: {args}"
        );
        assert!(!args.contains(CANARY), "the secret is on the command line");

        let answer = answer.to_string();
        assert!(
            !answer.contains(CANARY),
            "the secret is in the answer: {answer}"
        );
        assert!(
            answer.contains("https://preview.example.pages.dev"),
            "the rest of the output is kept: {answer}"
        );
        let events = rig.events.0.lock().await.join("\n");
        assert!(!events.contains(CANARY), "the secret is in an event");
    }

    #[tokio::test]
    async fn a_tool_that_runs_with_a_secret_is_refused_without_it_before_it_runs() {
        let rig = Rig::new(tenant_secret()).await;
        let err = rig
            .engine
            .invoke(rig.invocation(None))
            .await
            .expect_err("no credential");
        assert_eq!(
            err.refusal_code(),
            Some(RefusalCode::CredentialMissing),
            "{err:?}"
        );
        assert!(!rig.ran());
    }

    #[tokio::test]
    async fn a_secret_sealed_for_another_call_is_refused_before_the_tool_runs() {
        let rig = Rig::new(tenant_secret()).await;
        let err = rig
            .engine
            .invoke(rig.invocation(Some(rig.sealed_for("exec-other"))))
            .await
            .expect_err("sealed for another call");
        assert_eq!(
            err.refusal_code(),
            Some(RefusalCode::CredentialKeyStale),
            "{err:?}"
        );
        assert!(!rig.ran());
    }

    #[tokio::test]
    async fn a_secret_for_a_tool_that_names_none_is_refused_before_it_runs() {
        let rig = Rig::new(None).await;
        let err = rig
            .engine
            .invoke(rig.invocation(Some(rig.sealed_for("exec-1"))))
            .await
            .expect_err("a tool with no credential");
        assert_eq!(
            err.refusal_code(),
            Some(RefusalCode::InvalidArguments),
            "{err:?}"
        );
        assert!(!rig.ran());
    }

    // ── Mounts (zaru ITEM-1524) ──

    fn mount(volume_id: &str, mount_path: &str, remote_path: &str) -> CliFsalMount {
        CliFsalMount {
            volume_id: volume_id.to_string(),
            mount_path: mount_path.to_string(),
            read_only: false,
            remote_path: remote_path.to_string(),
        }
    }

    /// A mount is written into the container CLI's `--mount` option string,
    /// so a path that carries an option of its own, one outside `/workspace`
    /// and one that is not the call's tenant's own volume are each refused
    /// before anything runs. Red first: on trunk each reaches the container.
    #[tokio::test]
    async fn a_mount_that_is_not_the_calls_own_volume_is_refused_before_the_tool_runs() {
        const OWN: &str = "/aegis/volumes/tenant-a/vol-1";
        for (volume_id, mount_path, remote_path) in [
            ("vol-1", "/workspace,volume-opt=device=:/", OWN),
            ("vol-1", "/workspace/a\"b", OWN),
            ("vol-1", "/workspace/a'b", OWN),
            ("vol-1", "/workspace/a=b", OWN),
            ("vol-1", "/workspace/a\0b", OWN),
            ("vol-1", "/workspace/a b", OWN),
            ("vol-1", "/workspace/a\nb", OWN),
            ("vol-1", "/workspace/../etc", OWN),
            ("vol-1", "/workspace//a", OWN),
            ("vol-1", "/workspaces", OWN),
            ("vol-1", "/etc", OWN),
            ("vol-1", "workspace", OWN),
            ("vol-1", "", OWN),
            ("vol-1", "/workspace", "/aegis/volumes/tenant-b/vol-1"),
            ("vol-1", "/workspace", "/aegis/volumes/tenant-a/vol-2"),
            (
                "vol-1",
                "/workspace",
                "/aegis/volumes/tenant-a/../tenant-b/vol-1",
            ),
            (
                "vol-1",
                "/workspace",
                "/aegis/volumes/tenant-a/vol-1,volume-opt=o=addr=198.51.100.1",
            ),
            ("vol-1", "/workspace", "/"),
            ("vol-1", "/workspace", ""),
            (
                "../tenant-b/vol-1",
                "/workspace",
                "/aegis/volumes/tenant-a/../tenant-b/vol-1",
            ),
            ("..", "/workspace", "/aegis/volumes/tenant-a/.."),
        ] {
            let rig = Rig::new(None).await;
            let mut invocation = rig.invocation(None);
            invocation.fsal_mounts = vec![mount(volume_id, mount_path, remote_path)];
            let answer = rig.engine.invoke(invocation).await;
            assert!(
                matches!(
                    answer,
                    Err(GatewayError::Validation(_) | GatewayError::Forbidden)
                ),
                "{volume_id:?} at {mount_path:?} from {remote_path:?}: {answer:?}"
            );
            assert!(!rig.ran(), "{mount_path:?} from {remote_path:?} ran");
        }
    }

    /// Every mount of a call is checked, not only its first.
    #[tokio::test]
    async fn one_refused_mount_refuses_the_call() {
        let rig = Rig::new(None).await;
        let mut invocation = rig.invocation(None);
        invocation.fsal_mounts = vec![
            mount("vol-1", "/workspace", "/aegis/volumes/tenant-a/vol-1"),
            mount("vol-2", "/workspace/b", "/aegis/volumes/tenant-b/vol-2"),
        ];
        let answer = rig.engine.invoke(invocation).await;
        assert!(matches!(answer, Err(GatewayError::Forbidden)), "{answer:?}");
        assert!(!rig.ran());
    }

    #[tokio::test]
    async fn the_calls_own_volumes_mount_under_the_workspace() {
        let rig = Rig::new(None).await;
        let mut invocation = rig.invocation(None);
        invocation.fsal_mounts = vec![
            mount("vol-1", "/workspace", "/aegis/volumes/tenant-a/vol-1"),
            mount("vol-2", "/workspace/app/", "/aegis/volumes/tenant-a/vol-2"),
        ];
        rig.engine.invoke(invocation).await.expect("the tool runs");
        let args = rig.read("args");
        for (target, device) in [
            ("/workspace", "/aegis/volumes/tenant-a/vol-1"),
            ("/workspace/app", "/aegis/volumes/tenant-a/vol-2"),
        ] {
            assert!(
                args.lines().any(|line| {
                    line.contains(&format!(",dst={target},"))
                        && line.ends_with(&format!(",volume-opt=device=:{device}"))
                }),
                "{device} is not mounted at {target}: {args}"
            );
        }
    }

    // ── Image (zaru ITEM-1525) ──

    /// A tool registered before its image was checked is checked again when
    /// it runs. Red first: on trunk the container CLI reads the image as a
    /// flag, and the subcommand as the image.
    #[tokio::test]
    async fn a_stored_tool_whose_image_is_a_flag_is_refused_before_it_runs() {
        for image in ["--privileged", "--volume=/:/host", "-it"] {
            let rig = Rig::new(None).await;
            let mut tool = rig
                .engine
                .cli_tools
                .find_by_name(None, "wrangler-pages-deploy")
                .await
                .expect("find")
                .expect("seeded");
            tool.docker_image = image.to_string();
            rig.engine.cli_tools.save(tool).await.expect("save");
            let answer = rig.engine.invoke(rig.invocation(None)).await;
            assert!(
                matches!(answer, Err(GatewayError::Validation(_))),
                "{image}: {answer:?}"
            );
            assert!(!rig.ran(), "{image} ran");
        }
    }

    // ── Egress (ADR-167 D11.3) ──

    const EGRESS_NETWORK: &str = "aegis-cli-egress";
    const INTERNAL_NETWORK: &str = "aegis-cli-internal";
    const PROXY_IMAGE: &str = "example/seal-gateway@sha256:11";
    /// What the stand-in proxy wrote: one host allowed, one denied.
    const PROXY_LOG: &str = concat!(
        "\"ready\"\n",
        r#"{"decision":{"allowed":true,"host":"api.cloudflare.com","port":443}}"#,
        "\n",
        r#"{"decision":{"allowed":false,"host":"exfil.example.net","port":443,"reason":"host_not_declared"}}"#,
        "\n",
        r#"{"summary":{"allowed":1,"denied":1,"unlogged":0}}"#,
        "\n",
    );

    fn egress(mode: crate::domain::CliEgressMode) -> crate::domain::CliEgress {
        crate::domain::CliEgress { mode }
    }

    fn network_of(rig: &Rig) -> String {
        let args = rig.read("args");
        let mut lines = args.lines();
        while let Some(line) = lines.next() {
            if line == "--network" {
                return lines.next().unwrap_or_default().to_string();
            }
        }
        panic!("no --network in {args}");
    }

    #[tokio::test]
    async fn a_tool_that_declares_its_hosts_reaches_the_network_under_an_open_context() {
        let rig = Rig::with(
            None,
            vec!["api.cloudflare.com".to_string()],
            Some(EGRESS_NETWORK),
        )
        .await;
        let mut invocation = rig.invocation(None);
        invocation.cli_egress = egress(crate::domain::CliEgressMode::Open);
        rig.engine.invoke(invocation).await.expect("the tool runs");
        assert_eq!(network_of(&rig), INTERNAL_NETWORK);
        let events = rig.events.0.lock().await.join("\n");
        assert!(
            events.contains(r#""egress_hosts":["api.cloudflare.com"]"#),
            "the started event records the declared hosts: {events}"
        );
    }

    fn has_pair(args: &str, flag: &str, value: &str) -> bool {
        let lines: Vec<&str> = args.lines().collect();
        lines.windows(2).any(|w| w[0] == flag && w[1] == value)
    }

    /// ADR-167 D11.8: the tool reaches the world only through its own
    /// proxy, by the proxy's address, with no resolver; the proxy holds no
    /// credential, mounts nothing, and is gone when the call ends.
    #[tokio::test]
    async fn a_tool_that_reaches_the_network_runs_behind_its_own_proxy_with_no_dns() {
        let rig = Rig::with(
            tenant_secret(),
            vec!["api.cloudflare.com".to_string()],
            Some(EGRESS_NETWORK),
        )
        .await;
        let mut invocation = rig.invocation(Some(rig.sealed_for("exec-1")));
        invocation.cli_egress = egress(crate::domain::CliEgressMode::Open);
        let answer = rig.engine.invoke(invocation).await.expect("the tool runs");

        let proxy = rig.read("proxy-args");
        assert!(has_pair(&proxy, "--network", INTERNAL_NETWORK), "{proxy}");
        assert!(has_pair(&proxy, "--network", EGRESS_NETWORK), "{proxy}");
        assert!(has_pair(&proxy, "--allow", "api.cloudflare.com"), "{proxy}");
        assert!(
            has_pair(&proxy, PROXY_IMAGE, "aegis-seal-gateway"),
            "{proxy}"
        );
        assert!(
            has_pair(&proxy, "aegis-seal-gateway", "egress-proxy"),
            "{proxy}"
        );
        assert!(has_pair(&proxy, "--cap-drop", "ALL"), "{proxy}");
        assert!(proxy.lines().any(|a| a == "--read-only"), "{proxy}");
        for forbidden in ["--mount", "-v", "--volume", ENV] {
            assert!(
                !proxy
                    .lines()
                    .any(|a| a == forbidden || a.starts_with(&format!("{forbidden}="))),
                "the proxy has {forbidden}: {proxy}"
            );
        }

        let tool = rig.read("args");
        assert!(has_pair(&tool, "--network", INTERNAL_NETWORK), "{tool}");
        assert!(!has_pair(&tool, "--network", EGRESS_NETWORK), "{tool}");
        assert!(has_pair(&tool, "--dns", "none"), "{tool}");
        assert!(has_pair(&tool, "--env", "HTTPS_PROXY"), "{tool}");
        assert!(
            has_pair(&tool, "--env", "WRANGLER_SEND_METRICS=false"),
            "{tool}"
        );
        let token = rig.read("proxy-token");
        assert!(token.len() >= 32, "the proxy's token is weak: {token:?}");
        assert_eq!(
            rig.read("https-proxy"),
            format!("http://seal:{token}@10.89.7.2:3128"),
            "the tool names its proxy by address"
        );
        assert!(!tool.contains(&token), "the token is on the command line");
        assert!(
            !answer.to_string().contains(&token),
            "the token is in the answer"
        );
        let events = rig.events.0.lock().await.join("\n");
        assert!(!events.contains(&token), "the token is in an event");

        let calls = rig.read("calls");
        assert!(
            calls.lines().any(|c| c == "rm -f proxy-1"),
            "the proxy was left behind: {calls}"
        );
    }

    /// ADR-167 D11.8: what the proxy decided is in the answer and in SEAL.
    #[tokio::test]
    async fn the_answer_and_seal_carry_what_the_proxy_decided() {
        let rig = Rig::with(
            None,
            vec!["api.cloudflare.com".to_string()],
            Some(EGRESS_NETWORK),
        )
        .await;
        let mut invocation = rig.invocation(None);
        invocation.cli_egress = egress(crate::domain::CliEgressMode::Open);
        let answer = rig.engine.invoke(invocation).await.expect("the tool runs");
        assert_eq!(answer["egress_allowed"], 1, "{answer}");
        assert_eq!(
            answer["egress_denied"],
            serde_json::json!([{"host": "exfil.example.net", "port": 443, "reason": "host_not_declared"}]),
            "{answer}"
        );
        let events = rig.events.0.lock().await.join("\n");
        assert!(
            events.lines().any(|e| e.starts_with("CliToolEgressDenied ")
                && e.contains(r#""host":"exfil.example.net""#)
                && e.contains(r#""reason":"host_not_declared""#)
                && e.contains(r#""execution_id":"exec-1""#)),
            "{events}"
        );
        assert!(
            events
                .lines()
                .any(|e| e.starts_with("CliToolEgressAllowed ")
                    && e.contains(r#""host":"api.cloudflare.com""#)),
            "{events}"
        );
        assert!(
            events
                .lines()
                .any(|e| e.starts_with("CliToolEgressSummary ")
                    && e.contains(r#""allowed":1"#)
                    && e.contains(r#""denied":1"#)),
            "{events}"
        );
    }

    /// A tool with no network has no proxy and no egress fields.
    #[tokio::test]
    async fn a_tool_with_no_network_starts_no_proxy() {
        let rig = Rig::with(None, Vec::new(), Some(EGRESS_NETWORK)).await;
        let answer = rig.engine.invoke(rig.invocation(None)).await.expect("runs");
        assert!(!std::path::Path::new(&rig.dir.join("proxy-args")).exists());
        assert!(answer.get("egress_denied").is_none(), "{answer}");
    }

    #[tokio::test]
    async fn a_gateway_without_an_internal_network_or_proxy_image_refuses_a_tool_that_reaches_the_network(
    ) {
        for missing in ["internal", "image"] {
            let mut rig = Rig::with(
                None,
                vec!["api.cloudflare.com".to_string()],
                Some(EGRESS_NETWORK),
            )
            .await;
            match missing {
                "internal" => rig.engine.egress_internal_network = None,
                _ => rig.engine.egress_proxy_image = None,
            }
            let mut invocation = rig.invocation(None);
            invocation.cli_egress = egress(crate::domain::CliEgressMode::Open);
            let err = rig.engine.invoke(invocation).await.expect_err("refused");
            assert_eq!(
                err.refusal_code(),
                Some(RefusalCode::EgressNotConfigured),
                "{missing}: {err}"
            );
            assert!(!rig.ran(), "{missing}: the container started");
        }
    }

    #[tokio::test]
    async fn a_tool_that_declares_no_hosts_runs_with_no_network_even_under_an_open_context() {
        let rig = Rig::with(None, Vec::new(), Some(EGRESS_NETWORK)).await;
        let mut invocation = rig.invocation(None);
        invocation.cli_egress = egress(crate::domain::CliEgressMode::Open);
        rig.engine.invoke(invocation).await.expect("the tool runs");
        assert_eq!(network_of(&rig), "none");
    }

    #[tokio::test]
    async fn a_context_with_no_egress_refuses_a_tool_that_reaches_the_network_before_it_runs() {
        let rig = Rig::with(
            None,
            vec!["api.cloudflare.com".to_string()],
            Some(EGRESS_NETWORK),
        )
        .await;
        let err = rig
            .engine
            .invoke(rig.invocation(None))
            .await
            .expect_err("refused");
        assert_eq!(
            err.refusal_code(),
            Some(RefusalCode::EgressNotAllowed),
            "{err}"
        );
        assert!(!rig.ran(), "the container started");
    }

    #[tokio::test]
    async fn a_gateway_with_no_egress_network_refuses_a_tool_that_reaches_the_network() {
        let rig = Rig::with(None, vec!["api.cloudflare.com".to_string()], None).await;
        let mut invocation = rig.invocation(None);
        invocation.cli_egress = egress(crate::domain::CliEgressMode::Open);
        let err = rig.engine.invoke(invocation).await.expect_err("refused");
        assert_eq!(
            err.refusal_code(),
            Some(RefusalCode::EgressNotConfigured),
            "{err}"
        );
        assert!(!rig.ran(), "the container started");
    }

    // ── Bounds of a run (ADR-053 Pillar 4, aa ITEM-22) ──

    /// Replace the rig's stand-in container CLI: every call is recorded in
    /// `calls`, and `run` (the tool's container) does `run_body`.
    fn stand_in(rig: &Rig, run_body: &str) {
        std::fs::write(
            rig.dir.join("container-cli"),
            format!(
                "#!/bin/sh\nd='{d}'\nprintf '%s\\n' \"$*\" >> \"$d/calls\"\ncase \"$1\" in\n  run)\n    printf '%s\\n' \"$@\" > \"$d/args\"\n    {run_body}\n    ;;\nesac\n",
                d = rig.dir.display()
            ),
        )
        .expect("write stand-in");
    }

    /// The value after `--name` on the tool's `run`.
    fn container_name_of(rig: &Rig) -> String {
        let args = rig.read("args");
        let mut lines = args.lines();
        while let Some(line) = lines.next() {
            if line == "--name" {
                return lines.next().unwrap_or_default().to_string();
            }
        }
        panic!("the tool's container is run with no --name, so nothing can remove it: {args}");
    }

    /// A container still running at the tool's timeout is removed by name,
    /// not left running after the call answers "cli invocation timeout".
    #[tokio::test]
    async fn a_container_past_its_timeout_is_removed() {
        let rig = Rig::new(None).await;
        stand_in(&rig, "sleep 30");
        let mut tool = rig
            .engine
            .cli_tools
            .find_by_name(None, "wrangler-pages-deploy")
            .await
            .expect("find")
            .expect("seeded");
        tool.default_timeout_seconds = 1;
        rig.engine.cli_tools.save(tool).await.expect("save");

        let started = Instant::now();
        let err = rig
            .engine
            .invoke(rig.invocation(None))
            .await
            .expect_err("the call times out");
        assert!(err.to_string().contains("cli invocation timeout"), "{err}");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "the call waited for the container instead of its timeout"
        );
        let name = container_name_of(&rig);
        assert!(name.starts_with("aegis-cli-"), "{name}");
        let calls = rig.read("calls");
        assert!(
            calls.lines().any(|c| c == format!("rm -f {name}")),
            "the timed-out container was not removed: {calls}"
        );
    }

    /// Output past the cap is never held: what is kept is cut while it is
    /// read, not after the whole stream is in memory.
    #[tokio::test]
    async fn output_is_cut_at_the_cap_while_it_is_read() {
        use tokio::io::AsyncReadExt as _;
        let source = tokio::io::repeat(b'a').take(3 * 1_048_576);
        let (kept, read) = super::read_capped(Some(source), 1_048_576).await;
        assert_eq!(kept.len(), 1_048_576);
        assert_eq!(read, 3 * 1_048_576);
        assert!(
            kept.capacity() <= 2 * 1_048_576,
            "{} bytes held for a 1 MiB cap",
            kept.capacity()
        );
    }

    const CUT_LINE: &str = "[output cut at 1048576 bytes]";

    /// A shell command that prints `bytes` times the letter `a`.
    fn print_bytes(bytes: usize) -> String {
        format!("head -c {bytes} /dev/zero | tr '\\0' a")
    }

    /// A stream cut at the cap ends in a line that says so, and only that
    /// stream; one of exactly the cap is whole and says nothing.
    #[tokio::test]
    async fn a_stream_past_the_cap_ends_in_a_line_that_says_it_was_cut() {
        let cap = 1_048_576;
        let whole = "a".repeat(cap);
        let cut = format!("{whole}\n{CUT_LINE}");
        let streams = [("stdout", "stderr", ""), ("stderr", "stdout", " >&2")];
        for (bytes, expected) in [(cap, &whole), (cap + 1, &cut), (3 * cap, &cut)] {
            for (stream, other, redirect) in streams {
                let rig = Rig::new(None).await;
                stand_in(&rig, &format!("{{ {}; }}{redirect}", print_bytes(bytes)));
                let answer = rig.engine.invoke(rig.invocation(None)).await.expect("runs");
                let printed = answer[stream].as_str().expect("text");
                assert!(
                    printed == expected.as_str(),
                    "{bytes} bytes on {stream}: {} bytes answered, ending in {:?}",
                    printed.len(),
                    &printed[printed.len().saturating_sub(40)..]
                );
                assert_eq!(answer[other], "", "{bytes} bytes on {stream}");
                // The record counts what the tool printed, not the line.
                let events = rig.events.0.lock().await.join("\n");
                assert!(
                    events.contains(&format!(r#""{stream}_bytes":{cap}"#)),
                    "{events}"
                );
            }
        }
    }

    /// Masking a secret can make what was kept shorter than the cap. The
    /// output was cut all the same, and says so.
    #[tokio::test]
    async fn a_cut_stream_says_so_when_masking_made_it_shorter_than_the_cap() {
        let rig = Rig::new(tenant_secret()).await;
        stand_in(
            &rig,
            &format!(
                "printf '%s %s ' \"${ENV}\" \"${ENV}\"; {}",
                print_bytes(2 * 1_048_576)
            ),
        );
        let answer = rig
            .engine
            .invoke(rig.invocation(Some(rig.sealed_for("exec-1"))))
            .await
            .expect("runs");
        let printed = answer["stdout"].as_str().expect("text");
        assert!(printed.starts_with("[REDACTED] [REDACTED] aaa"));
        assert!(
            printed.ends_with(&format!("a\n{CUT_LINE}")),
            "ends in {:?}",
            &printed[printed.len().saturating_sub(40)..]
        );
    }

    /// What is kept of a stream can end inside the tool's secret. The answer
    /// ends before it, on either stream.
    #[tokio::test]
    async fn a_cut_stream_ends_before_a_secret_that_is_not_whole() {
        let fill = 1_048_576 - CANARY.len() - 5;
        let expected = format!("[REDACTED][REDACTED]{}\n{CUT_LINE}", "a".repeat(fill));
        for (stream, redirect) in [("stdout", ""), ("stderr", " >&2")] {
            let rig = Rig::new(tenant_secret()).await;
            stand_in(
                &rig,
                &format!(
                    "{{ printf '%s%s' \"${ENV}\" \"${ENV}\"; {}; printf '%s' \"${ENV}\"; {}; }}{redirect}",
                    print_bytes(fill),
                    print_bytes(100)
                ),
            );
            let answer = rig
                .engine
                .invoke(rig.invocation(Some(rig.sealed_for("exec-1"))))
                .await
                .expect("runs");
            let printed = answer[stream].as_str().expect("text");
            assert!(
                printed == expected,
                "{stream}: {} bytes answered, ending in {:?}",
                printed.len(),
                &printed[printed.len().saturating_sub(60)..]
            );
        }
    }

    /// Only the end of a stream whose rest was dropped is left out, and never
    /// part of an occurrence that is whole.
    #[test]
    fn scrub_leaves_out_only_an_end_that_begins_the_secret() {
        let cases: [(&str, &str, bool, &str); 6] = [
            ("x abc", "abcab", true, "x "),
            ("x abc", "abcab", false, "x abc"),
            ("x abcab", "abcab", true, "x [REDACTED]"),
            ("x aaaaaa", "aaaa", true, "x [REDACTED]"),
            ("abc x", "abcab", true, "abc x"),
            ("x abc", "", true, "x abc"),
        ];
        for (output, secret, dropped, expected) in cases {
            let scrubbed = super::scrub(output.as_bytes(), secret.as_bytes(), dropped);
            assert_eq!(
                String::from_utf8_lossy(&scrubbed),
                expected,
                "{output:?} without {secret:?}, dropped: {dropped}"
            );
        }
    }

    /// The same holds for the token of the call's egress proxy.
    #[tokio::test]
    async fn a_cut_stream_ends_before_a_proxy_token_that_is_not_whole() {
        let rig = Rig::with(
            None,
            vec!["api.cloudflare.com".to_string()],
            Some(EGRESS_NETWORK),
        )
        .await;
        let script = rig.read("container-cli");
        let first_print = r#"printf '%s' "$HTTPS_PROXY" > "$d/https-proxy""#;
        assert!(script.contains(first_print), "{script}");
        let body = r#"t=$(cat "$d/proxy-token")
    printf '%s%s' "$t" "$t"
    head -c $((1048576 - ${#t} - 5)) /dev/zero | tr '\0' z
    printf '%s' "$t"
    head -c 100 /dev/zero | tr '\0' z
    exit 0"#;
        std::fs::write(
            rig.dir.join("container-cli"),
            script.replace(first_print, body),
        )
        .expect("write stand-in");

        let mut invocation = rig.invocation(None);
        invocation.cli_egress = egress(crate::domain::CliEgressMode::Open);
        let answer = rig.engine.invoke(invocation).await.expect("runs");
        let token = rig.read("proxy-token");
        let fill = 1_048_576 - token.len() - 5;
        let expected = format!("[REDACTED][REDACTED]{}\n{CUT_LINE}", "z".repeat(fill));
        let printed = answer["stdout"].as_str().expect("text");
        assert!(
            printed == expected,
            "{} bytes answered, ending in {:?}",
            printed.len(),
            &printed[printed.len().saturating_sub(60)..]
        );
    }
}

/// A CLI tool's registry login is the call's own (ADR-053 Pillar 5): it goes
/// to an auth file only that call's container CLI processes are given, never
/// to the gateway host's shared one, and it is gone when the call ends,
/// however it ends. The container CLI is a stand-in script that writes a
/// login where the real CLIs do (`REGISTRY_AUTH_FILE` for podman, else
/// `$DOCKER_CONFIG/config.json` for docker, else the host's shared file) and
/// records which auth file each process used and what the tool's run saw in
/// it.
#[cfg(test)]
mod registry_auth_tests {
    use std::collections::HashMap;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use async_trait::async_trait;
    use axum::routing::get;
    use axum::{Json, Router};
    use tokio::sync::RwLock;

    use super::*;
    use crate::domain::{
        CliEgress, CliEgressMode, CredentialRef, EphemeralCliTool, EphemeralCliToolRepository,
        EphemeralCliToolSummary,
    };

    #[derive(Default)]
    struct Tools(RwLock<HashMap<String, EphemeralCliTool>>);

    #[async_trait]
    impl EphemeralCliToolRepository for Tools {
        async fn save(&self, tool: EphemeralCliTool) -> Result<(), GatewayError> {
            self.0.write().await.insert(tool.name.clone(), tool);
            Ok(())
        }
        async fn find_by_name(
            &self,
            _tenant: Option<&str>,
            name: &str,
        ) -> Result<Option<EphemeralCliTool>, GatewayError> {
            Ok(self.0.read().await.get(name).cloned())
        }
        async fn list_for_tenant(
            &self,
            _tenant_id: Option<&str>,
        ) -> Result<Vec<EphemeralCliToolSummary>, GatewayError> {
            Ok(Vec::new())
        }
        async fn delete(&self, _tenant: Option<&str>, _name: &str) -> Result<(), GatewayError> {
            Ok(())
        }
    }

    struct NoEvents;

    #[async_trait]
    impl EventStore for NoEvents {
        async fn append_event(
            &self,
            _event_type: &str,
            _payload: &serde_json::Value,
        ) -> Result<(), GatewayError> {
            Ok(())
        }
    }

    /// An OpenBao KV that answers each tenant's registry credential.
    async fn openbao() -> String {
        let secret = |user: &'static str, password: &'static str| {
            get(move || async move {
                Json(serde_json::json!({"data": {"data": {
                    "registry": "registry.example",
                    "username": user,
                    "password": password,
                }}}))
            })
        };
        let router = Router::new()
            .route(
                "/v1/secret/data/tenant-tenant-a/registry/tenant-a",
                secret("user-a", "pw-a"),
            )
            .route(
                "/v1/secret/data/tenant-tenant-b/registry/tenant-b",
                secret("user-b", "pw-b"),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        format!("http://{addr}")
    }

    struct Rig {
        dir: PathBuf,
        engine: CliEngine,
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    impl Rig {
        async fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("gw-cli-auth-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).expect("temp dir");
            let cli = dir.join("container-cli");
            std::fs::write(
                &cli,
                format!(
                    r#"#!/bin/sh
d='{d}'
auth="$REGISTRY_AUTH_FILE"
if [ -z "$auth" ] && [ -n "$DOCKER_CONFIG" ]; then auth="$DOCKER_CONFIG/config.json"; fi
if [ -z "$auth" ]; then auth="$d/host-auth.json"; fi
printf '%s %s\n' "$1" "$auth" >> "$d/calls"
case "$1" in
  login) cat > "$auth" ;;
  logout) rm -f "$auth" ;;
  run)
    if [ "$2" = "-d" ]; then exit 0; fi
    name=""
    prev=""
    for a in "$@"; do
      if [ "$prev" = "--name" ]; then name="$a"; fi
      prev="$a"
    done
    sleep 1
    printf '%s %s\n' "$name" "$(cat "$auth" 2>/dev/null)" >> "$d/seen"
    ;;
esac
"#,
                    d = dir.display()
                ),
            )
            .expect("write stand-in");
            std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o755)).expect("chmod");

            let tools = Arc::new(Tools::default());
            for tenant in ["tenant-a", "tenant-b"] {
                tools
                    .save(EphemeralCliTool {
                        egress_hosts: Vec::new(),
                        name: format!("tool-{tenant}"),
                        description: "a tool from a private registry".to_string(),
                        docker_image: format!("registry.example/{tenant}/tool:1"),
                        allowed_subcommands: vec!["plan".to_string()],
                        require_semantic_judge: false,
                        default_timeout_seconds: 30,
                        registry_credential_path: Some(CredentialResolutionPath::StaticRef(
                            CredentialRef {
                                key: format!("registry/{tenant}"),
                            },
                        )),
                        credential: None,
                        tenant_id: Some(tenant.to_string()),
                    })
                    .await
                    .expect("seed");
            }
            let mut config = super::tests_config();
            config.container_cli = cli.display().to_string();
            config.openbao_addr = Some(openbao().await);
            config.openbao_token = Some("openbao-test-token".to_string());
            config.cli_egress_network = Some("aegis-cli-egress".to_string());
            config.cli_egress_internal_network = Some("aegis-cli-internal".to_string());
            config.cli_egress_proxy_image = Some("example/seal-gateway@sha256:11".to_string());
            let engine = CliEngine::new(
                tools,
                CredentialResolver::new(config.clone()),
                SemanticGate::new(None),
                Arc::new(NoEvents),
                config,
                Arc::new(CredentialKey::generate()),
            );
            Self { dir, engine }
        }

        fn invocation(&self, execution_id: &str, tenant: &str) -> CliInvocation {
            CliInvocation {
                execution_id: execution_id.to_string(),
                security_context: "internal".to_string(),
                cli_egress: Default::default(),
                max_response_size: None,
                tool_name: format!("tool-{tenant}"),
                command: "plan".to_string(),
                args: vec![],
                fsal_mounts: vec![CliFsalMount {
                    volume_id: "vol-1".to_string(),
                    mount_path: "/workspace".to_string(),
                    read_only: false,
                    remote_path: format!("/aegis/volumes/{tenant}/vol-1"),
                }],
                tenant_id: Some(tenant.to_string()),
                zaru_user_token: None,
                allow_human_delegated_credentials: false,
                authenticated_tenant: Some(tenant.to_string()),
                authenticated_identity_kind: IdentityKind::Consumer,
                sealed_credential: None,
            }
        }

        fn read(&self, name: &str) -> String {
            std::fs::read_to_string(self.dir.join(name)).unwrap_or_default()
        }

        fn host_auth(&self) -> String {
            self.dir.join("host-auth.json").display().to_string()
        }

        /// The auth file each `verb` process of the container CLI used.
        fn auth_files(&self, verb: &str) -> Vec<String> {
            let prefix = format!("{verb} ");
            self.read("calls")
                .lines()
                .filter_map(|line| line.strip_prefix(prefix.as_str()))
                .map(ToString::to_string)
                .collect()
        }
    }

    /// Two tenants' calls at once, each to its own registry credential: each
    /// logs in to an auth file of its own, never the host's, its tool's run
    /// sees its own login and not the other's, and both files are gone when
    /// the calls end.
    #[tokio::test]
    async fn concurrent_calls_log_in_to_their_own_auth_files_and_never_the_hosts() {
        let rig = Rig::new().await;
        let (a, b) = tokio::join!(
            rig.engine.invoke(rig.invocation("exec-a", "tenant-a")),
            rig.engine.invoke(rig.invocation("exec-b", "tenant-b")),
        );
        a.expect("tenant A's call runs");
        b.expect("tenant B's call runs");

        let calls = rig.read("calls");
        let logins = rig.auth_files("login");
        assert_eq!(logins.len(), 2, "{calls}");
        assert!(
            logins.iter().all(|file| *file != rig.host_auth()),
            "a call logged in to the host's shared auth file: {calls}"
        );
        assert_ne!(
            logins[0], logins[1],
            "two calls logged in to one auth file: {calls}"
        );
        for run in rig.auth_files("run") {
            assert!(
                logins.contains(&run),
                "a tool ran with an auth file no login of its call wrote: {calls}"
            );
        }

        let seen = rig.read("seen");
        for (execution, own, other) in [("exec-a", "pw-a", "pw-b"), ("exec-b", "pw-b", "pw-a")] {
            let line = seen
                .lines()
                .find(|line| line.starts_with(&format!("aegis-cli-{execution}-")))
                .unwrap_or_else(|| panic!("{execution} did not run: {seen}"));
            assert!(
                line.contains(own) && !line.contains(other),
                "{execution}'s run saw another call's login: {line}"
            );
        }

        for file in &logins {
            let file = Path::new(file);
            assert!(
                !file.exists(),
                "a call's auth file was left behind: {}",
                file.display()
            );
            assert!(
                !file.parent().is_some_and(Path::exists),
                "a call's auth directory was left behind: {}",
                file.display()
            );
        }
    }

    /// A call that fails after its login and before its tool ends (its
    /// egress proxy does not start; it has no mount) leaves its credential
    /// in no auth file.
    #[tokio::test]
    async fn a_call_that_fails_after_its_login_leaves_its_credential_nowhere() {
        for cause in ["the egress proxy does not start", "the call has no mount"] {
            let rig = Rig::new().await;
            let mut invocation = rig.invocation("exec-b", "tenant-b");
            if cause == "the call has no mount" {
                invocation.fsal_mounts.clear();
            } else {
                let mut tool = rig
                    .engine
                    .cli_tools
                    .find_by_name(None, "tool-tenant-b")
                    .await
                    .expect("find")
                    .expect("seeded");
                tool.egress_hosts = vec!["api.example.com".to_string()];
                rig.engine.cli_tools.save(tool).await.expect("save");
                invocation.cli_egress = CliEgress {
                    mode: CliEgressMode::Open,
                };
            }
            rig.engine
                .invoke(invocation)
                .await
                .expect_err("the call fails");

            let calls = rig.read("calls");
            let logins = rig.auth_files("login");
            assert_eq!(logins.len(), 1, "{cause}: {calls}");
            assert!(
                !rig.read("host-auth.json").contains("pw-b"),
                "{cause}: the credential is left in the host's shared auth file: {calls}"
            );
            let file = Path::new(&logins[0]);
            assert!(
                !file.exists(),
                "{cause}: the call's auth file was left behind: {}",
                file.display()
            );
            assert!(
                !file.parent().is_some_and(Path::exists),
                "{cause}: the call's auth directory was left behind: {}",
                file.display()
            );
        }
    }

    /// The call's auth directory is this process's alone (0700, its files
    /// 0600), and dropping it removes it.
    #[test]
    fn a_calls_auth_directory_is_private_and_removed_on_drop() {
        let root = std::env::temp_dir();
        let auth = super::RegistryAuth::create(&root).expect("create");
        let dir = auth.dir.clone();
        let mode =
            |path: &Path| std::fs::metadata(path).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode(&dir), 0o700, "{}", dir.display());
        for name in ["config.json", "auth.json"] {
            assert_eq!(mode(&dir.join(name)), 0o600, "{name}");
        }
        drop(auth);
        assert!(!dir.exists(), "dropping it left {}", dir.display());
    }
}
