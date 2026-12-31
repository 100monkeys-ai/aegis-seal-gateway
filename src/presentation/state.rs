use std::sync::Arc;

use crate::application::api_operations::ApiOperationService;
use crate::application::{ExplorerService, InvocationService};
use crate::domain::{
    ApiSpecRepository, EphemeralCliToolRepository, SealSessionRepository,
    SecurityContextRepository, ToolWorkflowRepository,
};
use crate::infrastructure::config::GatewayConfig;
use crate::infrastructure::persistence::EventStore;

#[derive(Clone)]
pub struct AppState {
    pub config: GatewayConfig,
    pub specs: Arc<dyn ApiSpecRepository>,
    pub workflows: Arc<dyn ToolWorkflowRepository>,
    pub cli_tools: Arc<dyn EphemeralCliToolRepository>,
    pub seal_sessions: Arc<dyn SealSessionRepository>,
    pub security_contexts: Arc<dyn SecurityContextRepository>,
    pub audit_store: Arc<dyn EventStore>,
    pub invocation_service: InvocationService,
    pub explorer_service: ExplorerService,
    pub api_operations: ApiOperationService,
    /// This process's key for CLI tool credentials sealed to it (ADR-167
    /// D11.2), published at `GET /v1/seal/credential-key`.
    pub credential_key: Arc<crate::infrastructure::credential_seal::CredentialKey>,
}
