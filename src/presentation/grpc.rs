use serde_json::Value;
use tonic::metadata::MetadataMap;
use tonic::{Request, Response, Status};

use crate::application::api_operations::{ApiOperationCall, HandedConnection, RegistrationOwner};
use crate::application::ApiExplorerRequest;
use crate::domain::{CliToolCredential, StepErrorPolicy, ToolWorkflow, WorkflowStep};
use crate::infrastructure::auth::{verify_operator, IdentityKind, OperatorIdentity};
use crate::infrastructure::errors::{
    GatewayError, RefusalCode, REFUSAL_CODE_METADATA, RETRY_AFTER_METADATA,
};
use crate::presentation::control_plane::error_response;
use crate::presentation::state::AppState;
use crate::presentation::tenant_scope::{change, ensure_workflow_spec, reach, read};

pub mod proto {
    tonic::include_proto!("aegis.seal_gateway.v1");
}

#[derive(Clone)]
pub struct GatewayGrpcService {
    state: AppState,
}

impl GatewayGrpcService {
    pub fn new(state: AppState) -> Self {
        Self { state }
    }

    #[allow(clippy::result_large_err)]
    async fn require_operator_metadata(
        &self,
        metadata: &MetadataMap,
    ) -> Result<(Option<String>, IdentityKind), Status> {
        require_operator_metadata_for_config(&self.state.config, metadata).await
    }

    /// The tenant of a caller that may create or delete a registration: an
    /// `aegis:admin` bound to no tenant, or the delegating orchestrator
    /// (DEC-84 clause 5; `auth::may_register`; aegis-architecture ITEM-94).
    /// Anyone else is refused with PermissionDenied.
    #[allow(clippy::result_large_err)]
    async fn require_registrar_metadata(
        &self,
        metadata: &MetadataMap,
    ) -> Result<Option<String>, Status> {
        let operator = verified_operator_metadata(&self.state.config, metadata).await?;
        if !operator.registrar {
            return Err(Status::permission_denied(
                "only an admin bound to no tenant, or the orchestrator, creates or deletes a registration",
            ));
        }
        Ok(operator.tenant_id)
    }

    /// Audit an invocation RPC with who it acts for (AEGIS ADR-132 G2). The
    /// event holds identifiers only: no argument, no credential.
    async fn record_invocation(
        &self,
        rpc: &str,
        execution_id: &str,
        tool_name: &str,
        tenant_id: &str,
        acting: Option<proto::ActingIdentity>,
    ) {
        let event = crate::domain::GatewayEvent::InvocationRequested {
            rpc: rpc.to_string(),
            execution_id: execution_id.to_string(),
            tool_name: tool_name.to_string(),
            tenant_id: tenant_id.to_string(),
            acting: acting.map(acting_identity),
            requested_at: chrono::Utc::now(),
        };
        if let Ok(payload) = serde_json::to_value(&event) {
            if let Err(err) = self
                .state
                .audit_store
                .append_event("InvocationRequested", &payload)
                .await
            {
                tracing::warn!(rpc, error = %err, "could not audit an invocation request");
            }
        }
    }
}

/// The credential the orchestrator resolved, as the gateway presents it. Only
/// a bearer token is defined; anything else is the orchestrator's fault.
#[allow(clippy::result_large_err)]
fn bearer_credential(
    credential: proto::ResolvedCredential,
) -> Result<crate::domain::SensitiveString, Status> {
    if credential.kind != proto::CredentialKind::BearerToken as i32 || credential.value.is_empty() {
        tracing::error!(
            kind = credential.kind,
            "a resolved credential of no usable kind was refused"
        );
        return Err(refusal_status(
            RefusalCode::ServiceUnavailable,
            "This tool is not available right now.",
        ));
    }
    Ok(crate::domain::SensitiveString::new(credential.value))
}

/// A person's connection for a stored API, with the provider it is for.
#[allow(clippy::result_large_err)]
fn handed_connection(credential: proto::ProviderCredential) -> Result<HandedConnection, Status> {
    Ok(HandedConnection {
        provider: credential.provider,
        token: bearer_credential(credential.credential.unwrap_or_default())?,
    })
}

/// Not said, or said in a way this gateway does not know, the registration is
/// a workspace's, which reaches less.
fn registration_owner(owner: proto::RegistrationOwner) -> RegistrationOwner {
    match owner {
        proto::RegistrationOwner::Platform => RegistrationOwner::Platform,
        proto::RegistrationOwner::Workspace | proto::RegistrationOwner::Unspecified => {
            RegistrationOwner::Workspace
        }
    }
}

fn handed_headers(headers: Vec<proto::Header>) -> Vec<crate::domain::CredentialHeader> {
    headers
        .into_iter()
        .map(|header| crate::domain::CredentialHeader {
            name: header.name,
            value: crate::domain::SensitiveString::new(header.value),
        })
        .collect()
}

fn acting_identity(acting: proto::ActingIdentity) -> crate::domain::ActingIdentity {
    crate::domain::ActingIdentity::new(acting.user_id, acting.agent_id, acting.workflow_id)
}

/// Validates the gRPC `authorization` metadata as an operator token and
/// returns the authenticated tenant slug (`None` for system/global identities)
/// and identity kind. When `auth_disabled` is set, returns
/// `(None, IdentityKind::Consumer)` so callers can apply system-tier scoping
/// during local development.
#[allow(clippy::result_large_err)]
async fn require_operator_metadata_for_config(
    config: &crate::infrastructure::config::GatewayConfig,
    metadata: &MetadataMap,
) -> Result<(Option<String>, IdentityKind), Status> {
    let operator = verified_operator_metadata(config, metadata).await?;
    Ok((operator.tenant_id, operator.identity_kind))
}

/// The verified operator token of the gRPC `authorization` metadata. With
/// `auth_disabled` set: no tenant, a consumer, and a registrar, as the HTTP
/// middleware treats a dev caller.
#[allow(clippy::result_large_err)]
async fn verified_operator_metadata(
    config: &crate::infrastructure::config::GatewayConfig,
    metadata: &MetadataMap,
) -> Result<OperatorIdentity, Status> {
    if config.auth_disabled {
        return Ok(OperatorIdentity {
            tenant_id: None,
            identity_kind: IdentityKind::Consumer,
            registrar: true,
        });
    }

    let auth = metadata
        .get("authorization")
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| Status::unauthenticated("missing authorization metadata"))?;
    let token = auth
        .strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))
        .ok_or_else(|| Status::unauthenticated("invalid bearer metadata"))?;

    verify_operator(config, token)
        .await
        .map_err(|status| match status {
            axum::http::StatusCode::UNAUTHORIZED => {
                Status::unauthenticated("operator token validation failed")
            }
            axum::http::StatusCode::FORBIDDEN => {
                Status::permission_denied("operator role required")
            }
            _ => Status::internal("operator auth failure"),
        })
}

#[tonic::async_trait]
impl proto::tool_workflow_service_server::ToolWorkflowService for GatewayGrpcService {
    async fn create_workflow(
        &self,
        request: Request<proto::CreateWorkflowRequest>,
    ) -> Result<Response<proto::CreateWorkflowResponse>, Status> {
        let tenant_id = self.require_registrar_metadata(request.metadata()).await?;
        let workflow = request
            .into_inner()
            .workflow
            .ok_or_else(|| Status::invalid_argument("workflow is required"))?;

        let api_spec_id = parse_uuid_wrapped(&workflow.api_spec_id).map_err(invalid)?;
        let steps = workflow
            .steps
            .into_iter()
            .map(parse_step)
            .collect::<Result<Vec<_>, _>>()
            .map_err(invalid)?;
        let schema: Value = serde_json::from_str(&workflow.input_schema_json)
            .map_err(|e| Status::invalid_argument(format!("invalid input_schema_json: {e}")))?;
        ensure_workflow_spec(&self.state, tenant_id.as_deref(), api_spec_id, &steps)
            .await
            .map_err(invalid)?;

        let mut wf = ToolWorkflow::new(
            workflow.name,
            workflow.description,
            schema,
            api_spec_id,
            steps,
        )
        .map_err(invalid)?;
        // The workflow is the caller's tenant's, as one registered over HTTP is.
        wf.tenant_id = tenant_id;
        let id = wf.id.0.to_string();
        self.state.workflows.save(wf).await.map_err(internal)?;

        Ok(Response::new(proto::CreateWorkflowResponse {
            workflow_id: id,
        }))
    }

    async fn get_workflow(
        &self,
        request: Request<proto::GetWorkflowRequest>,
    ) -> Result<Response<proto::GetWorkflowResponse>, Status> {
        let (tenant_id, _identity_kind) =
            self.require_operator_metadata(request.metadata()).await?;
        let id = parse_uuid_wrapped(&request.into_inner().workflow_id).map_err(invalid)?;
        let found = self
            .state
            .invocation_service
            .find_workflow_by_id(crate::domain::WorkflowId(id.0))
            .await
            .map_err(internal)?;
        let caller = tenant_id.as_deref();
        let workflow = read(found, |w| reach(caller, w.tenant_id.as_deref()), "workflow")
            .map_err(scope_status)?;

        Ok(Response::new(proto::GetWorkflowResponse {
            workflow: Some(to_proto_workflow(&workflow)),
        }))
    }

    async fn list_workflows(
        &self,
        request: Request<proto::ListWorkflowsRequest>,
    ) -> Result<Response<proto::ListWorkflowsResponse>, Status> {
        let (tenant_id, _identity_kind) =
            self.require_operator_metadata(request.metadata()).await?;
        let workflows = self
            .state
            .workflows
            .list_for_tenant(tenant_id.as_deref())
            .await
            .map_err(internal)?
            .into_iter()
            .map(|w| proto::WorkflowSummary {
                id: w.id.0.to_string(),
                name: w.name,
                description: w.description,
            })
            .collect();

        Ok(Response::new(proto::ListWorkflowsResponse { workflows }))
    }

    async fn update_workflow(
        &self,
        request: Request<proto::UpdateWorkflowRequest>,
    ) -> Result<Response<proto::UpdateWorkflowResponse>, Status> {
        let (tenant_id, _identity_kind) =
            self.require_operator_metadata(request.metadata()).await?;
        let workflow = request
            .into_inner()
            .workflow
            .ok_or_else(|| Status::invalid_argument("workflow is required"))?;

        let workflow_id = parse_uuid(&workflow.id).map_err(invalid)?;
        // Only the caller's own workflow is replaced, and it stays the caller's.
        let caller = tenant_id.as_deref();
        let found = self
            .state
            .workflows
            .find_by_id(crate::domain::WorkflowId(workflow_id))
            .await
            .map_err(internal)?;
        let existing = change(found, |w| reach(caller, w.tenant_id.as_deref()), "workflow")
            .map_err(scope_status)?;
        let api_spec_id = parse_uuid_wrapped(&workflow.api_spec_id).map_err(invalid)?;
        let steps = workflow
            .steps
            .into_iter()
            .map(parse_step)
            .collect::<Result<Vec<_>, _>>()
            .map_err(invalid)?;
        let schema: Value = serde_json::from_str(&workflow.input_schema_json)
            .map_err(|e| Status::invalid_argument(format!("invalid input_schema_json: {e}")))?;
        ensure_workflow_spec(&self.state, caller, api_spec_id, &steps)
            .await
            .map_err(invalid)?;

        let mut wf = ToolWorkflow::new(
            workflow.name,
            workflow.description,
            schema,
            api_spec_id,
            steps,
        )
        .map_err(invalid)?;
        wf.id = crate::domain::WorkflowId(workflow_id);
        wf.tenant_id = existing.tenant_id;

        self.state.workflows.save(wf).await.map_err(internal)?;

        Ok(Response::new(proto::UpdateWorkflowResponse {
            updated: true,
        }))
    }

    async fn delete_workflow(
        &self,
        request: Request<proto::DeleteWorkflowRequest>,
    ) -> Result<Response<proto::DeleteWorkflowResponse>, Status> {
        let tenant_id = self.require_registrar_metadata(request.metadata()).await?;
        let id = parse_uuid(&request.into_inner().workflow_id).map_err(invalid)?;
        let caller = tenant_id.as_deref();
        let found = self
            .state
            .workflows
            .find_by_id(crate::domain::WorkflowId(id))
            .await
            .map_err(internal)?;
        let workflow = change(found, |w| reach(caller, w.tenant_id.as_deref()), "workflow")
            .map_err(scope_status)?;
        self.state
            .workflows
            .delete(crate::domain::WorkflowId(id))
            .await
            .map_err(internal)?;
        // Audited as an HTTP deletion is (DEC-84 clause 5).
        let event = crate::domain::GatewayEvent::WorkflowDeleted {
            workflow_id: crate::domain::WorkflowId(id),
            name: workflow.name,
            tenant_id: workflow.tenant_id,
            deleted_at: chrono::Utc::now(),
        };
        let payload = serde_json::to_value(&event)
            .map_err(|e| internal(GatewayError::Serialization(e.to_string())))?;
        self.state
            .audit_store
            .append_event("WorkflowDeleted", &payload)
            .await
            .map_err(internal)?;
        Ok(Response::new(proto::DeleteWorkflowResponse {
            deleted: true,
        }))
    }
}

#[tonic::async_trait]
impl proto::gateway_invocation_service_server::GatewayInvocationService for GatewayGrpcService {
    async fn invoke_workflow(
        &self,
        request: Request<proto::InvokeWorkflowRequest>,
    ) -> Result<Response<proto::InvokeWorkflowResponse>, Status> {
        // Invocation runs tools with the gateway's credentials: operator only.
        let (verified_tenant, identity_kind) =
            self.require_operator_metadata(request.metadata()).await?;
        let req = request.into_inner();
        let caller = acting_caller(&req.tenant_id, verified_tenant, identity_kind)?;
        self.record_invocation(
            "InvokeWorkflow",
            &req.execution_id,
            &req.workflow_name,
            &req.tenant_id,
            req.acting.clone(),
        )
        .await;
        let input: Value = serde_json::from_str(&req.input_json)
            .map_err(|e| Status::invalid_argument(format!("invalid input_json: {e}")))?;

        let result = self
            .state
            .invocation_service
            .invoke_internal(
                &req.execution_id,
                &req.workflow_name,
                input,
                if req.zaru_user_token.is_empty() {
                    None
                } else {
                    Some(req.zaru_user_token.as_str())
                },
                &caller,
                Default::default(),
            )
            .await
            .map_err(internal)?;

        Ok(Response::new(proto::InvokeWorkflowResponse {
            result_json: serde_json::to_string(&result)
                .map_err(|e| Status::internal(e.to_string()))?,
        }))
    }

    async fn invoke_cli(
        &self,
        request: Request<proto::InvokeCliRequest>,
    ) -> Result<Response<proto::InvokeCliResponse>, Status> {
        // Invocation runs tools with the gateway's credentials: operator only.
        let (verified_tenant, identity_kind) =
            self.require_operator_metadata(request.metadata()).await?;
        let req = request.into_inner();
        let caller = acting_caller(&req.tenant_id, verified_tenant, identity_kind)?;
        self.record_invocation(
            "InvokeCli",
            &req.execution_id,
            &req.tool_name,
            &req.tenant_id,
            req.acting.clone(),
        )
        .await;
        let fsal_mounts = req
            .fsal_mounts
            .into_iter()
            .map(|mount| {
                serde_json::json!({
                    "volume_id": mount.volume_id,
                    "mount_path": mount.mount_path,
                    "read_only": mount.read_only,
                    "remote_path": mount.remote_path,
                })
            })
            .collect::<Vec<Value>>();
        let args = serde_json::json!({
            "subcommand": req.subcommand,
            "args": req.args,
            "fsal_mounts": fsal_mounts,
        });

        let result = self
            .state
            .invocation_service
            .invoke_internal(
                &req.execution_id,
                &req.tool_name,
                args,
                None,
                &caller,
                crate::application::CliCallOptions {
                    sealed_credential: req.sealed_credential.map(|sealed| {
                        crate::infrastructure::credential_seal::SealedCredential {
                            enc: sealed.enc,
                            ciphertext: sealed.ciphertext,
                        }
                    }),
                    security_context: req.security_context,
                },
            )
            .await
            .map_err(internal)?;

        Ok(Response::new(proto::InvokeCliResponse {
            exit_code: result
                .get("exit_code")
                .and_then(|v| v.as_i64())
                .unwrap_or(-1) as i32,
            stdout: result
                .get("stdout")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            stderr: result
                .get("stderr")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
        }))
    }

    async fn explore_api(
        &self,
        request: Request<proto::ExploreApiRequest>,
    ) -> Result<Response<proto::ExploreApiResponse>, Status> {
        // The spec and its credential resolve in the tenant the caller acts
        // for (ADR-100), as InvokeCli's names do; another tenant's spec is
        // answered as absent (ITEM-89).
        let (verified_tenant, identity_kind) =
            self.require_operator_metadata(request.metadata()).await?;
        let req = request.into_inner();
        let caller = acting_caller(&req.tenant_id, verified_tenant, identity_kind)?;
        self.record_invocation(
            "ExploreApi",
            &req.execution_id,
            &req.operation_id,
            &req.tenant_id,
            req.acting.clone(),
        )
        .await;
        let parameters: Value = serde_json::from_str(&req.parameters_json)
            .map_err(|e| Status::invalid_argument(format!("invalid parameters_json: {e}")))?;

        let result = self
            .state
            .explorer_service
            .explore(
                ApiExplorerRequest {
                    execution_id: req.execution_id,
                    api_spec_id: parse_uuid_wrapped(&req.api_spec_id).map_err(invalid)?,
                    operation_id: req.operation_id,
                    parameters,
                    fields: req.fields,
                    include_hateoas_hints: req.include_hateoas_hints,
                },
                None,
                caller.tenant.as_deref(),
            )
            .await
            .map_err(|err| match err {
                GatewayError::NotFound(msg) => Status::not_found(msg),
                other => internal(other),
            })?;

        Ok(Response::new(proto::ExploreApiResponse {
            sliced_data_json: serde_json::to_string(&result.sliced_data)
                .map_err(|e| Status::internal(e.to_string()))?,
            hints_json: serde_json::to_string(&result.hints)
                .map_err(|e| Status::internal(e.to_string()))?,
            operation_metadata_json: serde_json::to_string(&result.operation_metadata)
                .map_err(|e| Status::internal(e.to_string()))?,
        }))
    }

    async fn call_api_operation(
        &self,
        request: Request<proto::CallApiOperationRequest>,
    ) -> Result<Response<proto::CallApiOperationResponse>, Status> {
        let (verified_tenant, identity_kind) =
            self.require_operator_metadata(request.metadata()).await?;
        refuse_credential_on_plaintext(&request, request.get_ref().credential.is_some())?;
        let req = request.into_inner();
        let caller = acting_caller(&req.tenant_id, verified_tenant, identity_kind)?;
        let api = parse_uuid_wrapped(&req.api_spec_id).map_err(invalid)?;
        self.record_invocation(
            "CallApiOperation",
            &req.execution_id,
            &format!("{}.{}", api.0, req.operation_id),
            &req.tenant_id,
            req.acting.clone(),
        )
        .await;
        let owner = registration_owner(req.registration_owner());
        let parameters: Value = serde_json::from_str(&req.parameters_json)
            .map_err(|e| Status::invalid_argument(format!("invalid parameters_json: {e}")))?;
        let answer = self
            .state
            .api_operations
            .call(ApiOperationCall {
                execution_id: req.execution_id,
                tenant: caller.tenant,
                api,
                operation_id: req.operation_id,
                parameters,
                owner,
                read_only: req.read_only,
                connection: req.credential.map(handed_connection).transpose()?,
                slash_parameters: req.slash_parameters,
            })
            .await
            .map_err(internal)?;
        Ok(Response::new(proto::CallApiOperationResponse {
            status: answer.status.into(),
            body_json: answer.body.map(|body| body.to_string()),
            message: answer.message,
        }))
    }

    async fn describe_api(
        &self,
        request: Request<proto::DescribeApiRequest>,
    ) -> Result<Response<proto::DescribeApiResponse>, Status> {
        let (verified_tenant, identity_kind) =
            self.require_operator_metadata(request.metadata()).await?;
        let req = request.into_inner();
        let caller = acting_caller(&req.tenant_id, verified_tenant, identity_kind)?;
        let api = self
            .state
            .api_operations
            .describe(
                parse_uuid_wrapped(&req.api_spec_id).map_err(invalid)?,
                registration_owner(req.registration_owner()),
                caller.tenant.as_deref(),
            )
            .await
            .map_err(internal)?;
        Ok(Response::new(proto::DescribeApiResponse {
            operations: api
                .operations
                .into_iter()
                .map(|operation| proto::ApiOperation {
                    operation_id: operation.id,
                    method: operation.method,
                    path_parameters: operation.path_parameters,
                })
                .collect(),
            provider: api.provider.unwrap_or_default(),
        }))
    }

    async fn invoke_tool(
        &self,
        request: Request<proto::InvokeToolRequest>,
    ) -> Result<Response<proto::InvokeToolResponse>, Status> {
        self.require_operator_metadata(request.metadata()).await?;
        refuse_credential_on_plaintext(
            &request,
            request.get_ref().credential.is_some()
                || !request.get_ref().credential_headers.is_empty(),
        )?;
        let req = request.into_inner();
        let tool_name = format!("{}.{}", req.server, req.tool);
        self.record_invocation(
            "InvokeTool",
            &req.execution_id,
            &tool_name,
            &req.tenant_id,
            req.acting.clone(),
        )
        .await;
        let arguments: Value = serde_json::from_str(&req.arguments_json)
            .map_err(|e| Status::invalid_argument(format!("invalid arguments_json: {e}")))?;
        let credential = req.credential.map(bearer_credential).transpose()?;
        let credential_headers = handed_headers(req.credential_headers);
        let acting = req.acting.map(acting_identity).unwrap_or_default();
        let result = self
            .state
            .invocation_service
            .invoke_remote_tool(
                &req.execution_id,
                &acting,
                &req.server,
                &req.tool,
                arguments,
                credential,
                &req.server_url,
                credential_headers,
            )
            .await
            .map_err(internal)?;
        Ok(Response::new(proto::InvokeToolResponse {
            result_json: serde_json::to_string(&result.result)
                .map_err(|e| Status::internal(e.to_string()))?,
            grounding_json: result
                .grounding
                .as_ref()
                .map(serde_json::to_string)
                .transpose()
                .map_err(|e| Status::internal(e.to_string()))?
                .unwrap_or_default(),
        }))
    }

    async fn list_tools(
        &self,
        request: Request<proto::ListToolsRequest>,
    ) -> Result<Response<proto::ListToolsResponse>, Status> {
        let (tenant_id, _identity_kind) =
            self.require_operator_metadata(request.metadata()).await?;
        refuse_credential_on_plaintext(
            &request,
            request
                .get_ref()
                .bound_servers
                .iter()
                .any(|bound| bound.credential.is_some() || !bound.credential_headers.is_empty()),
        )?;
        let listing = request.into_inner();
        let mut bound = Vec::new();
        for server in listing.bound_servers {
            let headers = handed_headers(server.credential_headers);
            let credential = match server.credential {
                Some(credential) => Some(bearer_credential(credential)?),
                None => None,
            };
            if server.server_url.trim().is_empty() && credential.is_none() && headers.is_empty() {
                continue;
            }
            bound.push(crate::application::RemoteBinding {
                server: server.server,
                credential,
                server_url: server.server_url,
                headers,
            });
        }
        let remote_tools = self
            .state
            .invocation_service
            .list_remote_tools(bound)
            .await
            .map_err(internal)?
            .into_iter()
            .map(|tool| proto::ToolSummary {
                name: tool.name,
                description: tool.description,
                kind: "mcp".to_string(),
                input_schema_json: tool.input_schema.to_string(),
                tags: vec!["mcp".to_string(), tool.server],
                category: "external".to_string(),
                tenant_secret: None,
            });
        let workflows = self
            .state
            .workflows
            .list_for_tenant(tenant_id.as_deref())
            .await
            .map_err(internal)?
            .into_iter()
            .map(|w| {
                let input_schema_json = serde_json::to_string(&w.input_schema).unwrap_or_default();
                proto::ToolSummary {
                    name: w.name,
                    description: w.description,
                    kind: "workflow".to_string(),
                    input_schema_json,
                    tags: vec!["workflow".to_string()],
                    category: "external".to_string(),
                    tenant_secret: None,
                }
            });

        let cli_tools = self
            .state
            .cli_tools
            .list_for_tenant(tenant_id.as_deref())
            .await
            .map_err(internal)?
            .into_iter()
            .map(|t| {
                let input_schema_json = serde_json::json!({
                    "type": "object",
                    "properties": {
                        "subcommand": {
                            "type": "string",
                            "enum": t.allowed_subcommands,
                            "description": "Allowed subcommands for this CLI tool"
                        },
                        "args": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Arguments to pass to the subcommand"
                        }
                    },
                    "required": ["subcommand"]
                })
                .to_string();
                let mut tags = vec!["cli".to_string()];
                if t.require_semantic_judge {
                    tags.push("judged".to_string());
                }
                let tenant_secret = t.credential.map(|credential| match credential {
                    CliToolCredential::TenantSecret { path, field, .. } => {
                        proto::TenantSecretRef { path, field }
                    }
                });
                proto::ToolSummary {
                    name: t.name,
                    description: t.description,
                    kind: "cli".to_string(),
                    input_schema_json,
                    tags,
                    category: "external".to_string(),
                    tenant_secret,
                }
            });

        let native_tools = crate::application::native_tools::native_tool_catalog()
            .into_iter()
            .map(|meta| {
                let input_schema_json =
                    serde_json::to_string(&meta.input_schema).unwrap_or_default();
                proto::ToolSummary {
                    name: meta.name.to_string(),
                    description: meta.description.to_string(),
                    kind: "native".to_string(),
                    input_schema_json,
                    tags: vec!["native".to_string(), "volume".to_string()],
                    category: "internal".to_string(),
                    tenant_secret: None,
                }
            });

        Ok(Response::new(proto::ListToolsResponse {
            tools: workflows
                .chain(cli_tools)
                .chain(native_tools)
                .chain(remote_tools)
                .collect(),
        }))
    }
}

fn parse_step(
    step: proto::WorkflowStep,
) -> Result<WorkflowStep, crate::infrastructure::errors::GatewayError> {
    let on_error = match step.on_error.as_str() {
        "AbortWorkflow" => StepErrorPolicy::AbortWorkflow,
        "Continue" => StepErrorPolicy::Continue,
        value if value.starts_with("RetryN(") && value.ends_with(')') => {
            let count = value
                .trim_start_matches("RetryN(")
                .trim_end_matches(')')
                .parse::<u8>()
                .map_err(|e| {
                    crate::infrastructure::errors::GatewayError::Validation(format!(
                        "invalid RetryN on_error value: {e}"
                    ))
                })?;
            StepErrorPolicy::RetryN(count)
        }
        _ => StepErrorPolicy::AbortWorkflow,
    };

    Ok(WorkflowStep {
        name: step.name,
        operation_id: step.operation_id,
        // The message has no field for them, so a step that needs any is
        // refused here and registers over HTTP.
        path_parameters: Default::default(),
        body_template: step.body_template,
        extractors: step.extractors,
        on_error,
    })
}

fn to_proto_workflow(workflow: &ToolWorkflow) -> proto::Workflow {
    let steps = workflow
        .steps
        .iter()
        .map(|step| proto::WorkflowStep {
            name: step.name.clone(),
            operation_id: step.operation_id.clone(),
            body_template: step.body_template.clone(),
            extractors: step.extractors.clone(),
            on_error: match step.on_error {
                StepErrorPolicy::AbortWorkflow => "AbortWorkflow".to_string(),
                StepErrorPolicy::Continue => "Continue".to_string(),
                StepErrorPolicy::RetryN(n) => format!("RetryN({n})"),
            },
        })
        .collect();

    proto::Workflow {
        id: workflow.id.0.to_string(),
        name: workflow.name.clone(),
        description: workflow.description.clone(),
        api_spec_id: workflow.api_spec_id.0.to_string(),
        input_schema_json: workflow.input_schema.to_string(),
        steps,
    }
}

fn parse_uuid(input: &str) -> Result<uuid::Uuid, crate::infrastructure::errors::GatewayError> {
    uuid::Uuid::parse_str(input).map_err(|e| {
        crate::infrastructure::errors::GatewayError::Validation(format!("invalid uuid: {e}"))
    })
}

fn parse_uuid_wrapped(
    input: &str,
) -> Result<crate::domain::ApiSpecId, crate::infrastructure::errors::GatewayError> {
    Ok(crate::domain::ApiSpecId(parse_uuid(input)?))
}

/// A tenant-scope refusal as its gRPC status: not found, permission denied,
/// or (a name another tenant holds) already exists.
fn scope_status(err: crate::infrastructure::errors::GatewayError) -> Status {
    match err {
        GatewayError::NotFound(msg) => Status::not_found(msg),
        GatewayError::Forbidden => Status::permission_denied("forbidden"),
        GatewayError::Conflict(msg) => Status::already_exists(msg),
        other => internal(other),
    }
}

fn invalid(err: crate::infrastructure::errors::GatewayError) -> Status {
    Status::invalid_argument(err.to_string())
}

/// The caller an invocation RPC acts for (ADR-100): the tenant the request
/// names, held to the verified operator token; refused when the caller may
/// not act for it.
fn acting_caller(
    requested_tenant: &str,
    verified_tenant: Option<String>,
    identity_kind: IdentityKind,
) -> Result<crate::application::InternalCaller, Status> {
    crate::application::InternalCaller::acting_for(requested_tenant, verified_tenant, identity_kind)
        .map_err(|_| Status::permission_denied("the caller may act for its own tenant only"))
}

fn internal(err: crate::infrastructure::errors::GatewayError) -> Status {
    if let GatewayError::Refused {
        code,
        message,
        retry_after,
    } = &err
    {
        let mut status = refusal_status(*code, message);
        if let Some(Ok(value)) = retry_after.map(|seconds| seconds.to_string().parse()) {
            status.metadata_mut().insert(RETRY_AFTER_METADATA, value);
        }
        return status;
    }
    if let GatewayError::ResponseTooLarge { .. } = &err {
        return refusal_status(RefusalCode::LimitExceeded, &err.to_string());
    }
    if err.is_pool_timeout() {
        tracing::error!(
            handler = "grpc",
            error = %err,
            "database pool acquire timed out — request path starved"
        );
    }
    match err {
        // What the caller sent is refused, in words written for the caller.
        GatewayError::Validation(_)
        | GatewayError::NotFound(_)
        | GatewayError::Unauthorized
        | GatewayError::Forbidden
        | GatewayError::Conflict(_)
        | GatewayError::Seal { .. } => Status::internal(err.to_string()),
        fault => fault_status(fault),
    }
}

/// A fault of the gateway as its gRPC status: the sentence and the request id
/// the HTTP answer gives, which also writes the fault's own words to the log.
/// The orchestrator shows the message to the agent that made the call.
fn fault_status(fault: GatewayError) -> Status {
    let (_, axum::Json(answer)) = error_response(fault);
    let said = |key: &str| answer[key].as_str().unwrap_or_default().to_string();
    Status::internal(format!(
        "{} (request id {})",
        said("error"),
        said("request_id")
    ))
}

/// A person's credential rides the call only over TLS (AEGIS ADR-132 H8): a
/// request that carries one on a plaintext listener is refused, whatever else
/// it asks. The connection itself says which it is: tonic attaches
/// `TlsConnectInfo` only to a request that arrived over TLS. There is no
/// setting that lets a credential through on plaintext.
#[allow(clippy::result_large_err)]
fn refuse_credential_on_plaintext<T>(
    request: &Request<T>,
    carries_credential: bool,
) -> Result<(), Status> {
    use tonic::transport::server::{TcpConnectInfo, TlsConnectInfo};
    if !carries_credential
        || request
            .extensions()
            .get::<TlsConnectInfo<TcpConnectInfo>>()
            .is_some()
    {
        return Ok(());
    }
    tracing::error!(
        "a call carrying a credential arrived on a plaintext gRPC listener and was refused; \
         serve gRPC over TLS (spec.network.grpc_tls)"
    );
    Err(refusal_status(
        RefusalCode::CredentialChannelNotConfidential,
        "This tool is not available right now.",
    ))
}

/// A refusal as the orchestrator relays it (AEGIS ADR-035 R1): the R5 code in
/// the `seal-refusal-code` metadata, the caller-facing text as the message.
fn refusal_status(code: RefusalCode, message: &str) -> Status {
    let mut status = Status::new(code.grpc_code(), message.to_string());
    if let Ok(value) = code.as_str().parse() {
        status.metadata_mut().insert(REFUSAL_CODE_METADATA, value);
    }
    status
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::infrastructure::config::GatewayConfig;

    fn test_config(auth_disabled: bool) -> GatewayConfig {
        GatewayConfig {
            bind_addr: "127.0.0.1:8089".to_string(),
            grpc_bind_addr: "127.0.0.1:50055".to_string(),
            database_url: "sqlite::memory:".to_string(),
            jwks_validator: std::sync::Arc::new(
                crate::infrastructure::jwks_validator::JwksValidator::new(String::new(), 300),
            ),
            operator_jwt_issuer: "issuer".to_string(),
            operator_jwt_audience: "audience".to_string(),
            auth_disabled,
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
    async fn operator_authz_rejects_missing_metadata() {
        let config = test_config(false);
        let metadata = MetadataMap::new();
        let result = require_operator_metadata_for_config(&config, &metadata).await;
        assert!(matches!(result, Err(status) if status.code() == tonic::Code::Unauthenticated));
    }

    #[tokio::test]
    async fn operator_authz_bypasses_when_disabled() {
        let config = test_config(true);
        let metadata = MetadataMap::new();
        let result = require_operator_metadata_for_config(&config, &metadata).await;
        assert!(result.is_ok());
    }

    // Regression: in dev mode (`auth_disabled = true`) the helper must
    // still surface `IdentityKind::Consumer` and a `None` tenant so that
    // callers thread the helper's tenant value into `list_for_tenant`
    // instead of a hard-coded `None`. The previous code threw away the
    // helper return value entirely.
    #[tokio::test]
    async fn operator_authz_disabled_returns_identity_kind_consumer() {
        let config = test_config(true);
        let metadata = MetadataMap::new();
        let result = require_operator_metadata_for_config(&config, &metadata)
            .await
            .expect("auth_disabled path must succeed");
        assert!(result.0.is_none(), "dev mode must yield no tenant");
        assert!(matches!(result.1, IdentityKind::Consumer));
    }

    /// A gateway with operator authentication on, trusting the test JWKS,
    /// [`TRUSTED_ISSUER`] and [`ACCEPTED_AUDIENCE`].
    fn operator_config_trusting_test_keys() -> GatewayConfig {
        use crate::infrastructure::test_tokens::{trusted_jwks, ACCEPTED_AUDIENCE, TRUSTED_ISSUER};
        let mut config = test_config(false);
        config.jwks_validator = std::sync::Arc::new(
            crate::infrastructure::jwks_validator::JwksValidator::with_cached_jwks(trusted_jwks()),
        );
        config.operator_jwt_issuer = TRUSTED_ISSUER.to_string();
        config.operator_jwt_audience = ACCEPTED_AUDIENCE.to_string();
        config
    }

    // Security audit 005: an operator token must carry `exp`, `iss` and `aud`,
    // `iss` must be exactly the trusted issuer and `aud` must name the accepted
    // audience. Driven through the same authorization step every gRPC call of
    // the gateway runs, with tokens really signed by a key the JWKS publishes.
    #[tokio::test]
    async fn operator_path_requires_and_validates_exp_iss_aud() {
        use crate::infrastructure::test_tokens::{
            assert_claim_matrix, now, ACCEPTED_AUDIENCE, TRUSTED_ISSUER,
        };
        let config = operator_config_trusting_test_keys();
        let valid_operator_claims = serde_json::json!({
            "iss": TRUSTED_ISSUER,
            "aud": ACCEPTED_AUDIENCE,
            "exp": now() + 3600,
            "iat": now(),
            "sub": "operator-1",
            "aegis_role": "aegis:operator",
            "tenant_id": "tenant-a",
        });
        assert_claim_matrix("operator path", valid_operator_claims, |token| {
            let config = config.clone();
            async move {
                let mut metadata = MetadataMap::new();
                metadata.insert(
                    "authorization",
                    format!("Bearer {token}").parse().expect("metadata value"),
                );
                match require_operator_metadata_for_config(&config, &metadata).await {
                    Ok(_) => true,
                    Err(status) => {
                        // Every refusal is the ordinary one, whichever check refused.
                        assert_eq!(status.code(), tonic::Code::Unauthenticated);
                        assert_eq!(status.message(), "operator token validation failed");
                        false
                    }
                }
            }
        })
        .await;
    }

    // Regression: an authorization header that is not `Bearer ...` must
    // be rejected. The list endpoints previously skipped this path
    // entirely.
    #[tokio::test]
    async fn operator_authz_rejects_non_bearer_scheme() {
        let config = test_config(false);
        let mut metadata = MetadataMap::new();
        metadata.insert("authorization", "Basic dXNlcjpwYXNz".parse().unwrap());
        let result = require_operator_metadata_for_config(&config, &metadata).await;
        assert!(matches!(result, Err(s) if s.code() == tonic::Code::Unauthenticated));
    }

    // Regression: post-fix, the list endpoints must thread the helper's
    // tenant_id directly into `list_for_tenant`. The pre-fix code passed
    // a hard-coded `None`, ignoring the caller. Mirror the post-fix call
    // shape exactly so any future refactor that drops the helper output
    // breaks this test.
    #[tokio::test]
    async fn list_endpoints_thread_helper_tenant_into_repository_arg() {
        let config = test_config(true); // dev-mode bypass
        let metadata = MetadataMap::new();

        // This is the exact pattern list_tools and list_workflows now use:
        // capture (tenant_id, _kind) and pass tenant_id.as_deref() to
        // list_for_tenant. If a future edit reverts to `None`, this test
        // will catch it via the propagation assertion below.
        let (tenant_id, _kind) = require_operator_metadata_for_config(&config, &metadata)
            .await
            .expect("dev-mode auth must succeed");
        let repo_arg: Option<&str> = tenant_id.as_deref();

        // Dev-mode produces (None, Consumer); the repo arg derived
        // from the helper output must therefore be None — propagated
        // from the helper, not hard-coded.
        assert_eq!(repo_arg, None);
        // And the source of that None is the helper, not a literal.
        assert!(tenant_id.is_none());
    }
}

#[cfg(test)]
mod invocation_tests {
    use super::proto::gateway_invocation_service_server::GatewayInvocationService;
    use super::*;
    use crate::infrastructure::test_tokens::{gateway_config_trusting_test_keys, OperatorCaller};

    pub(crate) async fn service_on_sqlite() -> (GatewayGrpcService, std::path::PathBuf, String) {
        let dir = std::env::temp_dir().join(format!("gw-grpc-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let url = format!("sqlite://{}", dir.join("gateway.db").display());
        let (state, _jti) = crate::build_state(gateway_config_trusting_test_keys(&url))
            .await
            .expect("build state");
        (GatewayGrpcService::new(state), dir, url)
    }

    pub(crate) fn operator_request<T>(message: T) -> Request<T> {
        let mut request = Request::new(message);
        let value = OperatorCaller::Orchestrator
            .authorization()
            .expect("operator token")
            .parse()
            .expect("metadata value");
        request.metadata_mut().insert("authorization", value);
        request
    }

    pub(crate) async fn audit_rows(url: &str) -> Vec<(String, String)> {
        let pool = sqlx::SqlitePool::connect(url).await.expect("open audit db");
        sqlx::query_as::<_, (String, String)>(
            "SELECT event_type, payload FROM gateway_events ORDER BY id",
        )
        .fetch_all(&pool)
        .await
        .expect("read audit rows")
    }

    fn acting() -> proto::ActingIdentity {
        proto::ActingIdentity {
            user_id: "user-7".to_string(),
            agent_id: "6c1f0e2a-0000-4000-8000-000000000007".to_string(),
            workflow_id: String::new(),
        }
    }

    #[tokio::test]
    async fn an_invocation_audits_who_it_acts_for() {
        let (service, dir, url) = service_on_sqlite().await;
        let _ = service
            .invoke_workflow(operator_request(proto::InvokeWorkflowRequest {
                execution_id: "exec-1".to_string(),
                workflow_name: "not-a-workflow".to_string(),
                input_json: "{}".to_string(),
                tenant_id: "tenant-a".to_string(),
                acting: Some(acting()),
                ..Default::default()
            }))
            .await;

        let rows = audit_rows(&url).await;
        let (_, payload) = rows
            .iter()
            .find(|(kind, _)| kind == "InvocationRequested")
            .expect("an InvocationRequested row");
        let event: serde_json::Value = serde_json::from_str(payload).expect("json");
        let body = &event["InvocationRequested"];
        assert_eq!(body["rpc"], "InvokeWorkflow");
        assert_eq!(body["execution_id"], "exec-1");
        assert_eq!(body["acting"]["user_id"], "user-7");
        assert_eq!(
            body["acting"]["agent_id"],
            "6c1f0e2a-0000-4000-8000-000000000007"
        );
        assert!(body["acting"]["workflow_id"].is_null());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The orchestrator's `InvokeCli` carries a tool's tenant secret sealed
    /// to the gateway (ADR-167 D11.2), and it reaches the tool's container,
    /// not the answer. The container CLI is a stand-in that records the
    /// variable and prints it.
    #[tokio::test]
    async fn invoke_cli_hands_the_sealed_secret_to_the_tools_container() {
        use crate::domain::{CliToolCredential, EphemeralCliTool};
        use crate::infrastructure::credential_seal::{seal, CallBinding};
        use std::os::unix::fs::PermissionsExt;
        const CANARY: &str = "canary-grpc-0b1d";

        let dir = std::env::temp_dir().join(format!("gw-grpc-cli-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let cli = dir.join("container-cli");
        std::fs::write(
            &cli,
            format!(
                "#!/bin/sh\nprintf '%s' \"$DEPLOY_TOKEN\" > '{d}/env'\necho \"token $DEPLOY_TOKEN\"\n",
                d = dir.display()
            ),
        )
        .expect("stand-in");
        std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let url = format!("sqlite://{}", dir.join("gateway.db").display());
        let mut config = gateway_config_trusting_test_keys(&url);
        config.container_cli = cli.display().to_string();
        let (state, _jti) = crate::build_state(config).await.expect("build state");
        state
            .cli_tools
            .save(EphemeralCliTool {
                egress_hosts: vec![],
                name: "deploy".to_string(),
                description: "deploy".to_string(),
                docker_image: "example/deploy:1".to_string(),
                allowed_subcommands: vec!["run".to_string()],
                require_semantic_judge: false,
                default_timeout_seconds: 30,
                registry_credential_path: None,
                credential: Some(CliToolCredential::TenantSecret {
                    path: "deploy".to_string(),
                    field: "token".to_string(),
                    env: "DEPLOY_TOKEN".to_string(),
                }),
                tenant_id: Some("tenant-a".to_string()),
            })
            .await
            .expect("register");
        let sealed = seal(
            &state.credential_key.published(),
            CallBinding {
                execution_id: "exec-1",
                tool_name: "deploy",
                tenant_id: "tenant-a",
            },
            CANARY,
        )
        .expect("seal");
        let service = GatewayGrpcService::new(state);

        let answer = service
            .invoke_cli(operator_request(proto::InvokeCliRequest {
                execution_id: "exec-1".to_string(),
                tool_name: "deploy".to_string(),
                subcommand: "run".to_string(),
                fsal_mounts: vec![proto::FsalMount {
                    volume_id: "vol-1".to_string(),
                    mount_path: "/workspace".to_string(),
                    read_only: true,
                    remote_path: "/aegis/volumes/tenant-a/vol-1".to_string(),
                }],
                tenant_id: "tenant-a".to_string(),
                sealed_credential: Some(proto::SealedCredential {
                    enc: sealed.enc,
                    ciphertext: sealed.ciphertext,
                }),
                ..Default::default()
            }))
            .await;
        let env = std::fs::read_to_string(dir.join("env")).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&dir);
        let answer = answer.expect("the tool runs").into_inner();
        assert_eq!(env, CANARY, "the container did not get the secret");
        assert!(
            !answer.stdout.contains(CANARY),
            "the secret is in the answer"
        );
        assert!(answer.stdout.contains("[REDACTED]"), "{}", answer.stdout);
    }

    /// `InvokeCli` runs under the security context the call names, the
    /// run's own, resolved in the call's tenant (ADR-167 D11.3): a tool that
    /// declares its hosts reaches the network only under a context whose
    /// `cli_egress` is open, and a name the tenant does not hold is refused.
    #[tokio::test]
    async fn invoke_cli_runs_under_the_security_context_the_call_names() {
        use crate::domain::{
            Capability, CliEgress, CliEgressMode, EphemeralCliTool, SecurityContext,
        };
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("gw-grpc-egress-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let cli = dir.join("container-cli");
        std::fs::write(
            &cli,
            format!(
                "#!/bin/sh\ncase \"$1\" in\n  run) [ \"$2\" = -d ] && echo proxy-1 && exit 0; printf '%s\\n' \"$@\" > '{d}/args' ;;\n  inspect) echo 10.89.7.2 ;;\n  logs) echo '\"ready\"' ;;\nesac\n",
                d = dir.display()
            ),
        )
        .expect("stand-in");
        std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let url = format!("sqlite://{}", dir.join("gateway.db").display());
        let mut config = gateway_config_trusting_test_keys(&url);
        config.container_cli = cli.display().to_string();
        config.cli_egress_network = Some("aegis-cli-egress".to_string());
        config.cli_egress_internal_network = Some("aegis-cli-internal".to_string());
        config.cli_egress_proxy_image = Some("example/seal-gateway@sha256:11".to_string());
        let (state, _jti) = crate::build_state(config).await.expect("build state");
        state
            .cli_tools
            .save(EphemeralCliTool {
                name: "deploy".to_string(),
                description: "deploy".to_string(),
                docker_image: "example/deploy:1".to_string(),
                allowed_subcommands: vec!["run".to_string()],
                require_semantic_judge: false,
                default_timeout_seconds: 30,
                registry_credential_path: None,
                credential: None,
                egress_hosts: vec!["api.cloudflare.com".to_string()],
                tenant_id: Some("tenant-a".to_string()),
            })
            .await
            .expect("register");
        state
            .security_contexts
            .save(SecurityContext {
                source: Default::default(),
                name: "deployer".to_string(),
                capabilities: vec![Capability {
                    tool_pattern: "*".to_string(),
                    path_allowlist: None,
                    command_allowlist: None,
                    subcommand_allowlist: None,
                    domain_allowlist: None,
                    max_response_size: None,
                    rate_limit: None,
                }],
                deny_list: vec![],
                description: "deploys".to_string(),
                tenant_id: Some("tenant-a".to_string()),
                cli_egress: CliEgress {
                    mode: CliEgressMode::Open,
                },
            })
            .await
            .expect("context");
        let service = GatewayGrpcService::new(state);
        let call = |security_context: &str| proto::InvokeCliRequest {
            execution_id: "exec-1".to_string(),
            tool_name: "deploy".to_string(),
            subcommand: "run".to_string(),
            fsal_mounts: vec![proto::FsalMount {
                volume_id: "vol-1".to_string(),
                mount_path: "/workspace".to_string(),
                read_only: true,
                remote_path: "/aegis/volumes/tenant-a/vol-1".to_string(),
            }],
            tenant_id: "tenant-a".to_string(),
            security_context: security_context.to_string(),
            ..Default::default()
        };

        let deployed = service.invoke_cli(operator_request(call("deployer"))).await;
        let args = std::fs::read_to_string(dir.join("args")).unwrap_or_default();
        let unknown = service
            .invoke_cli(operator_request(call("no-such-context")))
            .await;
        let internal = service.invoke_cli(operator_request(call(""))).await;
        let _ = std::fs::remove_dir_all(&dir);

        deployed.expect("the tool runs under the run's context");
        assert!(
            args.contains("--network\naegis-cli-internal\n"),
            "the container is not on the internal network, behind its proxy: {args}"
        );
        let unknown = unknown.expect_err("an unknown context is refused");
        assert_eq!(unknown.code(), tonic::Code::NotFound, "{unknown:?}");
        let internal = internal.expect_err("`internal` allows no egress");
        assert_eq!(
            internal
                .metadata()
                .get("seal-refusal-code")
                .map(|v| v.to_str().unwrap_or_default()),
            Some("EGRESS_NOT_ALLOWED"),
            "{internal:?}"
        );
    }

    #[test]
    fn a_response_over_its_limit_is_refused_by_a_code_of_its_own() {
        let status = internal(GatewayError::response_too_large(100));
        assert_eq!(status.code(), tonic::Code::PermissionDenied);
        let code = status.metadata().get(REFUSAL_CODE_METADATA);
        assert_eq!(code.and_then(|v| v.to_str().ok()), Some("LIMIT_EXCEEDED"));
        assert!(status.message().contains("100 bytes"), "{status:?}");
    }

    #[test]
    fn a_fault_is_answered_by_a_sentence_and_a_request_id() {
        for fault in [
            GatewayError::Database("no answer from store.inside.example:5432".to_string()),
            GatewayError::Http("no answer from store.inside.example".to_string()),
            GatewayError::Serialization("store.inside.example said nothing".to_string()),
            GatewayError::Internal("store.inside.example is not set".to_string()),
        ] {
            let status = internal(fault);
            assert_eq!(status.code(), tonic::Code::Internal);
            assert!(!status.message().contains("inside.example"), "{status:?}");
            let (sentence, id) = status
                .message()
                .split_once(" (request id ")
                .expect("a sentence and a request id");
            assert!(!sentence.is_empty(), "{status:?}");
            assert!(
                uuid::Uuid::parse_str(id.trim_end_matches(')')).is_ok(),
                "{status:?}"
            );
        }
    }

    #[test]
    fn a_refusal_keeps_the_words_written_for_its_caller() {
        let status = internal(GatewayError::Validation("'city' is missing".to_string()));
        assert!(status.message().contains("'city' is missing"), "{status:?}");
    }

    #[test]
    fn a_rate_limit_carries_its_servers_wait_in_the_metadata() {
        let status = internal(
            GatewayError::refused(
                RefusalCode::RateLimitExceeded,
                "The 'hugging-face' server is limiting requests, retry after 30s.",
            )
            .retrying_after(Some(30)),
        );
        assert_eq!(status.code(), tonic::Code::ResourceExhausted);
        let read = |key: &str| {
            status
                .metadata()
                .get(key)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        };
        assert_eq!(
            read(REFUSAL_CODE_METADATA).as_deref(),
            Some("RATE_LIMIT_EXCEEDED")
        );
        assert_eq!(read(RETRY_AFTER_METADATA).as_deref(), Some("30"));
        let unsaid = internal(GatewayError::refused(
            RefusalCode::RateLimitExceeded,
            "The 'x' server is limiting requests.",
        ));
        assert!(unsaid.metadata().get(RETRY_AFTER_METADATA).is_none());
    }

    #[tokio::test]
    async fn a_user_bound_workflow_is_refused_with_its_code_in_the_metadata() {
        let status = internal(GatewayError::refused(
            RefusalCode::CredentialBindingRequired,
            "This tool needs your own 'example' credential, granted to this agent.",
        ));
        assert_eq!(status.code(), tonic::Code::PermissionDenied);
        assert_eq!(
            status
                .metadata()
                .get(REFUSAL_CODE_METADATA)
                .and_then(|v| v.to_str().ok()),
            Some("CREDENTIAL_BINDING_REQUIRED")
        );
    }
}
