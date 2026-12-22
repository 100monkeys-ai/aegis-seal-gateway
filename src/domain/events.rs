use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::domain::{ApiSpecId, WorkflowId};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum GatewayEvent {
    ApiSpecRegistered {
        spec_id: ApiSpecId,
        name: String,
        registered_by: String,
        registered_at: DateTime<Utc>,
    },
    WorkflowRegistered {
        workflow_id: WorkflowId,
        name: String,
        step_count: usize,
        registered_by: String,
        registered_at: DateTime<Utc>,
    },
    CliToolRegistered {
        name: String,
        docker_image: String,
        registered_at: DateTime<Utc>,
    },
    /// A spec's deletion, with the tenant it belonged to (`None`: global).
    /// Deletions are audited as registrations are (DEC-84 clause 5).
    ApiSpecDeleted {
        spec_id: ApiSpecId,
        name: String,
        tenant_id: Option<String>,
        deleted_at: DateTime<Utc>,
    },
    /// A workflow's deletion, over HTTP or gRPC (DEC-84 clause 5).
    WorkflowDeleted {
        workflow_id: WorkflowId,
        name: String,
        tenant_id: Option<String>,
        deleted_at: DateTime<Utc>,
    },
    /// A CLI tool's deletion (DEC-84 clause 5).
    CliToolDeleted {
        name: String,
        tenant_id: Option<String>,
        deleted_at: DateTime<Utc>,
    },
    WorkflowInvocationStarted {
        workflow_id: WorkflowId,
        execution_id: String,
        name: String,
        started_at: DateTime<Utc>,
    },
    WorkflowStepExecuted {
        workflow_id: WorkflowId,
        execution_id: String,
        step_name: String,
        http_status: u16,
        duration_ms: u64,
        executed_at: DateTime<Utc>,
    },
    WorkflowInvocationCompleted {
        workflow_id: WorkflowId,
        execution_id: String,
        total_steps: usize,
        duration_ms: u64,
        completed_at: DateTime<Utc>,
    },
    WorkflowInvocationFailed {
        workflow_id: WorkflowId,
        execution_id: String,
        failed_step: String,
        reason: String,
        failed_at: DateTime<Utc>,
    },
    ExplorerRequestExecuted {
        execution_id: String,
        api_spec_id: ApiSpecId,
        operation_id: String,
        fields_requested: Vec<String>,
        response_bytes_before_slice: usize,
        response_bytes_after_slice: usize,
        executed_at: DateTime<Utc>,
    },
    CliToolInvocationStarted {
        execution_id: String,
        tool_name: String,
        docker_image: String,
        command: String,
        args: Vec<String>,
        tenant_id: Option<String>,
        /// The hosts the tool declares it reaches (ADR-167 D11.3); empty
        /// when it ran with no network.
        #[serde(default)]
        egress_hosts: Vec<String>,
        started_at: DateTime<Utc>,
    },
    CliToolInvocationCompleted {
        execution_id: String,
        tool_name: String,
        exit_code: i32,
        stdout_bytes: usize,
        stderr_bytes: usize,
        duration_ms: u64,
        completed_at: DateTime<Utc>,
    },
    /// The call's egress proxy let the tool reach `host` (ADR-167 D11.8).
    CliToolEgressAllowed {
        execution_id: String,
        tool_name: String,
        host: String,
        port: u16,
        decided_at: DateTime<Utc>,
    },
    /// The call's egress proxy refused the tool `host`, and why.
    CliToolEgressDenied {
        execution_id: String,
        tool_name: String,
        host: String,
        port: u16,
        reason: String,
        decided_at: DateTime<Utc>,
    },
    /// What the call's egress proxy decided in all, including decisions
    /// past its logging cap, which are counted and not logged one by one.
    CliToolEgressSummary {
        execution_id: String,
        tool_name: String,
        allowed: usize,
        denied: usize,
        unlogged: usize,
        recorded_at: DateTime<Utc>,
    },
    CliToolSemanticRejected {
        execution_id: String,
        tool_name: String,
        requested_subcommand: String,
        rejection_reason: String,
        security_context: String,
        rejected_at: DateTime<Utc>,
    },
    CredentialExchangeCompleted {
        execution_id: String,
        resolution_path: String,
        target_service: String,
        completed_at: DateTime<Utc>,
    },
    CredentialExchangeFailed {
        execution_id: String,
        resolution_path: String,
        reason: String,
        failed_at: DateTime<Utc>,
    },
    /// A call to a remote MCP server's tool and how it ended (AEGIS ADR-132
    /// G1). `outcome` is `ok` or the refusal's R5 code. No argument, result or
    /// credential.
    RemoteToolInvoked {
        execution_id: String,
        tool_name: String,
        acting: crate::domain::ActingIdentity,
        outcome: String,
        duration_ms: u64,
        invoked_at: DateTime<Utc>,
    },
    /// An operator-authenticated invocation RPC and who it acts for
    /// (AEGIS ADR-132 G2). Carries no argument and no credential.
    InvocationRequested {
        rpc: String,
        execution_id: String,
        tool_name: String,
        tenant_id: String,
        acting: Option<crate::domain::ActingIdentity>,
        requested_at: DateTime<Utc>,
    },
    ToolCallAuthorized {
        execution_id: String,
        agent_id: String,
        tool_name: String,
        security_context: String,
        tenant_id: String,
        authorized_at: DateTime<Utc>,
    },
}
