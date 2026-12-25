use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::application::credential_resolver::{CredentialResolver, CredentialScope};
use crate::domain::{ApiSpecId, ApiSpecRepository, GatewayEvent};
use crate::infrastructure::errors::{GatewayError, RefusalCode};
use crate::infrastructure::http_client::HttpClient;
use crate::infrastructure::persistence::EventStore;

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct ApiExplorerRequest {
    pub execution_id: String,
    #[schema(value_type = String, format = "uuid")]
    pub api_spec_id: ApiSpecId,
    pub operation_id: String,
    pub parameters: serde_json::Value,
    pub fields: Vec<String>,
    pub include_hateoas_hints: bool,
}

#[derive(Debug, Serialize)]
pub struct ApiExplorerResponse {
    pub sliced_data: Value,
    pub hints: Option<Value>,
    pub operation_metadata: Value,
}

#[derive(Clone)]
pub struct ExplorerService {
    specs: Arc<dyn ApiSpecRepository>,
    http_client: HttpClient,
    credential_resolver: CredentialResolver,
    event_store: Arc<dyn EventStore>,
}

impl ExplorerService {
    pub fn new(
        specs: Arc<dyn ApiSpecRepository>,
        http_client: HttpClient,
        credential_resolver: CredentialResolver,
        event_store: Arc<dyn EventStore>,
    ) -> Self {
        Self {
            specs,
            http_client,
            credential_resolver,
            event_store,
        }
    }

    /// Explore a spec for a caller acting in `tenant_id` (ITEM-89). The spec
    /// is one the caller reads, as `presentation::tenant_scope::reach`
    /// decides: its tenant's own or a global one; with no tenant, a global
    /// one only. Another tenant's spec is answered as absent, so an id
    /// reveals nothing across tenants. The credential resolves in the same
    /// tenant, a static one in the spec's own.
    pub async fn explore(
        &self,
        req: ApiExplorerRequest,
        zaru_user_token: Option<&str>,
        tenant_id: Option<&str>,
    ) -> Result<ApiExplorerResponse, GatewayError> {
        let spec = self
            .specs
            .find_by_id(req.api_spec_id)
            .await?
            .filter(|spec| spec.tenant_id.is_none() || spec.tenant_id.as_deref() == tenant_id)
            .ok_or_else(|| GatewayError::NotFound("api spec not found".to_string()))?;
        // Before the credential is read: there is nowhere it may be sent.
        if let Some(why) = spec.address_refusal() {
            return Err(GatewayError::refused(RefusalCode::ServiceUnavailable, why));
        }
        let operation = spec
            .operations
            .get(&req.operation_id)
            .ok_or_else(|| GatewayError::NotFound("operation not found".to_string()))?;

        let url = format!("{}{}", spec.base_url.trim_end_matches('/'), operation.path);
        let resolution_path_label = match &spec.credential_path {
            crate::domain::CredentialResolutionPath::SystemJit { .. } => "system_jit",
            crate::domain::CredentialResolutionPath::HumanDelegated { .. } => "human_delegated",
            crate::domain::CredentialResolutionPath::Auto { .. } => "auto",
            crate::domain::CredentialResolutionPath::StaticRef(_) => "static_ref",
            crate::domain::CredentialResolutionPath::UserBound { .. } => "user_bound",
        };
        let target_service = match &spec.credential_path {
            crate::domain::CredentialResolutionPath::HumanDelegated { target_service }
            | crate::domain::CredentialResolutionPath::Auto { target_service, .. } => {
                target_service.clone()
            }
            _ => "unknown".to_string(),
        };

        let headers = match self
            .credential_resolver
            .resolve(
                &spec.credential_path,
                zaru_user_token,
                CredentialScope {
                    tenant: tenant_id,
                    owner: spec.tenant_id.as_deref(),
                    execution_id: None,
                },
            )
            .await
        {
            Ok(headers) => {
                self.event_store
                    .append_event(
                        "CredentialExchangeCompleted",
                        &serde_json::to_value(GatewayEvent::CredentialExchangeCompleted {
                            execution_id: req.execution_id.clone(),
                            resolution_path: resolution_path_label.to_string(),
                            target_service,
                            completed_at: chrono::Utc::now(),
                        })?,
                    )
                    .await?;
                headers
            }
            Err(err) => {
                self.event_store
                    .append_event(
                        "CredentialExchangeFailed",
                        &serde_json::to_value(GatewayEvent::CredentialExchangeFailed {
                            execution_id: req.execution_id.clone(),
                            resolution_path: resolution_path_label.to_string(),
                            reason: err.to_string(),
                            failed_at: chrono::Utc::now(),
                        })?,
                    )
                    .await?;
                return Err(err);
            }
        };
        let (status, response) = self
            .http_client
            // The explorer runs under no security context, so no capability
            // limits what it reads.
            .execute(
                &operation.method,
                &url,
                &headers,
                Some(req.parameters),
                None,
            )
            .await?;

        let before = response.to_string().len();
        let mut sliced = serde_json::Map::new();
        for field in &req.fields {
            let selected = jsonpath_lib::select(&response, field).map_err(|e| {
                GatewayError::Validation(format!("invalid explorer field '{field}': {e}"))
            })?;
            sliced.insert(
                field.clone(),
                Value::Array(selected.into_iter().cloned().collect()),
            );
        }
        let sliced_data = Value::Object(sliced);
        let after = sliced_data.to_string().len();

        self.event_store
            .append_event(
                "ExplorerRequestExecuted",
                &serde_json::to_value(GatewayEvent::ExplorerRequestExecuted {
                    execution_id: req.execution_id,
                    api_spec_id: req.api_spec_id,
                    operation_id: req.operation_id.clone(),
                    fields_requested: req.fields.clone(),
                    response_bytes_before_slice: before,
                    response_bytes_after_slice: after,
                    executed_at: chrono::Utc::now(),
                })?,
            )
            .await?;

        let hints = if req.include_hateoas_hints {
            Some(json!({
                "related_operations": spec.operations.keys().cloned().collect::<Vec<_>>()
            }))
        } else {
            None
        };

        Ok(ApiExplorerResponse {
            sliced_data,
            hints,
            operation_metadata: json!({"status": status}),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use async_trait::async_trait;
    use axum::routing::{get, post};
    use axum::{Json, Router};

    use super::*;
    use crate::domain::{ApiSpec, ApiSpecSummary, CredentialResolutionPath, OperationSpec};
    use crate::infrastructure::test_tokens::gateway_config_trusting_test_keys;

    struct OneSpec(ApiSpec);

    #[async_trait]
    impl ApiSpecRepository for OneSpec {
        async fn save(&self, _: ApiSpec) -> Result<(), GatewayError> {
            unreachable!("the explorer only reads")
        }
        async fn find_by_id(&self, id: ApiSpecId) -> Result<Option<ApiSpec>, GatewayError> {
            Ok((id == self.0.id).then(|| self.0.clone()))
        }
        async fn find_by_source_url(&self, _: &str) -> Result<Option<ApiSpec>, GatewayError> {
            unreachable!("the explorer finds a spec by its id")
        }
        async fn list_for_tenant(
            &self,
            _: Option<&str>,
        ) -> Result<Vec<ApiSpecSummary>, GatewayError> {
            unreachable!("the explorer finds a spec by its id")
        }
        async fn delete(&self, _: ApiSpecId) -> Result<(), GatewayError> {
            unreachable!("the explorer only reads")
        }
    }

    struct NoEvents;

    #[async_trait]
    impl EventStore for NoEvents {
        async fn append_event(&self, _: &str, _: &Value) -> Result<(), GatewayError> {
            Ok(())
        }
    }

    /// DEC-53 clause 4: the API answers three fields and the caller selects
    /// some. It is given those alone, and nothing of the others anywhere in
    /// the answer. A selector that matches nothing is answered empty.
    #[tokio::test]
    async fn an_answer_holds_only_the_fields_the_caller_selected() {
        let api = Router::new()
            .route(
                "/token",
                post(|| async { Json(json!({"access_token": "exchanged-token"})) }),
            )
            .route(
                "/v1/order",
                get(|| async {
                    Json(json!({
                        "status": "shipped",
                        "customer": {"city": "Lyon", "phone": "unselected-phone"},
                        "note": "unselected-note",
                    }))
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let base = format!("http://{}", listener.local_addr().expect("local addr"));
        tokio::spawn(async move {
            let _ = axum::serve(listener, api).await;
        });

        let mut config = gateway_config_trusting_test_keys("sqlite::memory:");
        config.keycloak_token_exchange_url = Some(format!("{base}/token"));
        config.keycloak_client_id = Some("aegis-seal-gateway".to_string());
        config.keycloak_client_secret = Some("client-secret".to_string());
        let spec = ApiSpec::new(
            "orders".to_string(),
            base.replacen("http://", "https://", 1),
            None,
            json!({}),
            HashMap::from([(
                "getOrder".to_string(),
                OperationSpec {
                    operation_id: "getOrder".to_string(),
                    method: "GET".to_string(),
                    path: "/v1/order".to_string(),
                },
            )]),
            CredentialResolutionPath::HumanDelegated {
                target_service: "orders".to_string(),
            },
        )
        .expect("a valid spec");
        let api_spec_id = spec.id;
        let explorer = ExplorerService::new(
            Arc::new(OneSpec(spec)),
            HttpClient::loopback_for_tests().expect("client"),
            CredentialResolver::new(config),
            Arc::new(NoEvents),
        );

        for (fields, expected) in [
            (vec!["$.status"], json!({"$.status": ["shipped"]})),
            (
                vec!["$.status", "$.customer.city"],
                json!({"$.status": ["shipped"], "$.customer.city": ["Lyon"]}),
            ),
            (vec!["$.absent"], json!({"$.absent": []})),
            (vec![], json!({})),
        ] {
            let answer = explorer
                .explore(
                    ApiExplorerRequest {
                        execution_id: "exec-1".to_string(),
                        api_spec_id,
                        operation_id: "getOrder".to_string(),
                        parameters: json!({}),
                        fields: fields.iter().map(|field| field.to_string()).collect(),
                        include_hateoas_hints: true,
                    },
                    Some("user-token"),
                    None,
                )
                .await
                .expect("explored");
            assert_eq!(answer.sliced_data, expected, "{fields:?}");
            let whole = serde_json::to_string(&answer).expect("an answer");
            assert!(!whole.contains("unselected"), "{fields:?}: {whole}");
        }
    }
}
