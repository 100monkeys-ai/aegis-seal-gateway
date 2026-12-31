use std::collections::HashMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::application::credential_resolver::{CredentialResolver, CredentialScope};
use crate::domain::{response_path, ApiSpecId, ApiSpecRepository, GatewayEvent};
use crate::infrastructure::errors::{GatewayError, RefusalCode};
use crate::infrastructure::http_client::{HttpClient, MAX_ANSWER_BYTES};
use crate::infrastructure::persistence::EventStore;

/// The most fields one request may ask for; each reads the whole response.
const MAX_FIELDS: usize = 64;

/// Counts what is written to it down from the bytes that may be, and keeps
/// none of it.
struct BytesLeft(usize);

impl std::io::Write for BytesLeft {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let left = self.0.checked_sub(bytes.len());
        self.0 = left.ok_or_else(|| std::io::Error::other("no bytes left"))?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The values of `response` at each of `fields`, together at most as long as a
/// response the client reads ([`MAX_ANSWER_BYTES`]). The values of a field may
/// lie within each other, so they are counted before they are copied.
fn values_of(
    response: &Value,
    fields: &[String],
) -> Result<serde_json::Map<String, Value>, GatewayError> {
    let mut left = BytesLeft(MAX_ANSWER_BYTES as usize);
    let mut values = serde_json::Map::new();
    for field in fields {
        let selected = response_path::select(response, field).map_err(|e| {
            GatewayError::Validation(format!("invalid explorer field '{field}': {e}"))
        })?;
        serde_json::to_writer(&mut left, &selected).map_err(|_| {
            GatewayError::Validation(format!(
                "the values of the fields are more than {MAX_ANSWER_BYTES} bytes together; ask \
                 for fewer or for smaller ones"
            ))
        })?;
        values.insert(
            field.clone(),
            Value::Array(selected.into_iter().cloned().collect()),
        );
    }
    Ok(values)
}

/// Refuses fields the explorer does not take, before the API is called.
fn check_fields(fields: &[String]) -> Result<(), GatewayError> {
    if fields.len() > MAX_FIELDS {
        return Err(GatewayError::Validation(format!(
            "at most {MAX_FIELDS} fields can be asked for at once"
        )));
    }
    for (index, field) in fields.iter().enumerate() {
        if let Some(why) = response_path::refusal(field) {
            return Err(GatewayError::Validation(format!(
                "invalid explorer field {}: {why}",
                index + 1
            )));
        }
    }
    Ok(())
}

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct ApiExplorerRequest {
    pub execution_id: String,
    #[schema(value_type = String, format = "uuid")]
    pub api_spec_id: ApiSpecId,
    pub operation_id: String,
    /// The call's body; a member named by the operation's path goes there
    /// instead.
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
    /// is its tenant's own; with no tenant, a global one, whose credential is
    /// the platform's. Any other is answered as absent, so an id reveals
    /// nothing across tenants. The credential resolves in the same tenant, a
    /// static one in the spec's own.
    pub async fn explore(
        &self,
        mut req: ApiExplorerRequest,
        zaru_user_token: Option<&str>,
        tenant_id: Option<&str>,
    ) -> Result<ApiExplorerResponse, GatewayError> {
        check_fields(&req.fields)?;
        let spec = self
            .specs
            .find_for_calls(req.api_spec_id)
            .await?
            .filter(|spec| spec.tenant_id.as_deref() == tenant_id)
            .ok_or_else(|| GatewayError::NotFound("api spec not found".to_string()))?;
        // Before the credential is read: there is nowhere it may be sent.
        if let Some(why) = spec.address_refusal() {
            return Err(GatewayError::refused(RefusalCode::ServiceUnavailable, why));
        }
        let operation = spec
            .operations
            .get(&req.operation_id)
            .ok_or_else(|| GatewayError::NotFound("operation not found".to_string()))?;
        let mut path_values = HashMap::new();
        if let Some(parameters) = req.parameters.as_object_mut() {
            for name in operation.path_parameters() {
                let value = match parameters.remove(name) {
                    Some(Value::String(value)) => value,
                    Some(value @ (Value::Number(_) | Value::Bool(_))) => value.to_string(),
                    _ => continue,
                };
                path_values.insert(name.to_string(), value);
            }
        }
        let operation = operation.filled(&path_values)?;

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
            // limits what it reads: the client's own limit alone holds.
            .execute(
                &operation.method,
                &url,
                &headers,
                Some(req.parameters),
                None,
            )
            .await?;

        let before = response.to_string().len();
        let sliced_data = Value::Object(values_of(&response, &req.fields)?);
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
    use crate::domain::{
        ApiSpec, ApiSpecSummary, CredentialResolutionPath, OperationSpec, SpecForCalls,
    };
    use crate::infrastructure::test_tokens::gateway_config_trusting_test_keys;

    struct OneSpec(ApiSpec);

    #[async_trait]
    impl ApiSpecRepository for OneSpec {
        async fn save(&self, _: ApiSpec) -> Result<(), GatewayError> {
            unreachable!("the explorer only reads")
        }
        async fn insert(&self, _: ApiSpec) -> Result<bool, GatewayError> {
            unreachable!("the explorer only reads")
        }
        async fn find_by_id(&self, _: ApiSpecId) -> Result<Option<ApiSpec>, GatewayError> {
            unreachable!("the explorer reads no document")
        }
        async fn find_for_calls(
            &self,
            id: ApiSpecId,
        ) -> Result<Option<SpecForCalls>, GatewayError> {
            let spec = &self.0;
            Ok((id == spec.id).then(|| SpecForCalls {
                id: spec.id,
                name: spec.name.clone(),
                base_url: spec.base_url.clone(),
                operations: spec.operations.clone(),
                credential_path: spec.credential_path.clone(),
                tenant_id: spec.tenant_id.clone(),
            }))
        }
        async fn find_by_source_url(&self, _: &str) -> Result<Option<SpecForCalls>, GatewayError> {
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

    /// An API stored for everybody carries the platform's credential, so a
    /// tenant's caller reaches only an API stored for its own tenant.
    #[tokio::test]
    async fn a_tenants_caller_does_not_reach_an_api_stored_for_everybody() {
        let spec = ApiSpec::new(
            "platform".to_string(),
            "https://api.example.test".to_string(),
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
            CredentialResolver::new(gateway_config_trusting_test_keys("sqlite::memory:")),
            Arc::new(NoEvents),
        );
        let answer = explorer
            .explore(
                ApiExplorerRequest {
                    execution_id: "exec-1".to_string(),
                    api_spec_id,
                    operation_id: "getOrder".to_string(),
                    parameters: json!({}),
                    fields: Vec::new(),
                    include_hateoas_hints: false,
                },
                None,
                Some("tenant-a"),
            )
            .await;
        assert!(
            matches!(answer, Err(GatewayError::NotFound(_))),
            "{:?}",
            answer.err()
        );
    }

    /// The explorer over an API whose operation `getOrder` answers `order`, and
    /// the id of its spec.
    async fn explorer_of(order: Value) -> (ExplorerService, ApiSpecId) {
        let api = Router::new()
            .route(
                "/token",
                post(|| async { Json(json!({"access_token": "exchanged-token"})) }),
            )
            .route(
                "/v1/order",
                get(move || {
                    let order = order.clone();
                    async move { Json(order) }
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
        (explorer, api_spec_id)
    }

    async fn ask(
        (explorer, api_spec_id): &(ExplorerService, ApiSpecId),
        fields: &[&str],
    ) -> Result<ApiExplorerResponse, GatewayError> {
        let request = ApiExplorerRequest {
            execution_id: "exec-1".to_string(),
            api_spec_id: *api_spec_id,
            operation_id: "getOrder".to_string(),
            parameters: json!({}),
            fields: fields.iter().map(|field| field.to_string()).collect(),
            include_hateoas_hints: true,
        };
        explorer.explore(request, Some("user-token"), None).await
    }

    /// The explorer reads a response of at most 8 MiB, and the values of all
    /// fields it answers are together at most as long.
    #[tokio::test]
    async fn a_response_and_the_values_answered_from_it_are_held_to_a_size() {
        let mib = 1024 * 1024;
        let long = explorer_of(json!("x".repeat(8 * mib))).await;
        let refused = ask(&long, &["$.none"]).await.err().expect("refused");
        assert!(refused.to_string().contains("8 MiB"), "{refused}");

        let order = json!({"a": "x".repeat(4 * mib), "b": {"b": "x".repeat(2 * mib)}});
        let explorer = explorer_of(order).await;
        for fields in [vec!["$.a"], vec!["$.a", "$.b"], vec!["$..b"]] {
            assert!(ask(&explorer, &fields).await.is_ok(), "{fields:?}");
        }
        for fields in [vec!["$.a", "$['a']"], vec!["$.a", "$..b"]] {
            let refused = ask(&explorer, &fields).await.err().expect("refused");
            assert!(refused.to_string().contains("together"), "{refused}");
        }
    }

    /// DEC-53 clause 4: the API answers three fields and the caller selects
    /// some. It is given those alone, and nothing of the others anywhere in
    /// the answer. A selector that matches nothing is answered empty.
    #[tokio::test]
    async fn an_answer_holds_only_the_fields_the_caller_selected() {
        let explorer = explorer_of(json!({
            "status": "shipped",
            "customer": {"city": "Lyon", "phone": "unselected-phone"},
            "note": "unselected-note",
        }))
        .await;
        for (fields, expected) in [
            (vec!["$.status"], json!({"$.status": ["shipped"]})),
            (
                vec!["$.status", "$.customer.city"],
                json!({"$.status": ["shipped"], "$.customer.city": ["Lyon"]}),
            ),
            (vec!["$.absent"], json!({"$.absent": []})),
            (vec![], json!({})),
        ] {
            let answer = ask(&explorer, &fields).await.expect("explored");
            assert_eq!(answer.sliced_data, expected, "{fields:?}");
            let whole = serde_json::to_string(&answer).expect("an answer");
            assert!(!whole.contains("unselected"), "{fields:?}: {whole}");
        }
    }
}

#[cfg(test)]
mod field_tests {
    use super::*;

    #[test]
    fn fields_are_held_to_their_number_and_shape() {
        let fields = |n: usize| vec!["$.items[*].id".to_string(); n];
        assert!(check_fields(&fields(MAX_FIELDS)).is_ok());
        assert!(check_fields(&fields(MAX_FIELDS + 1)).is_err());
        let refused = check_fields(&["$.id".to_string(), ".a".repeat(129)])
            .expect_err("a path too long")
            .to_string();
        assert!(refused.contains("field 2"), "{refused}");
    }
}
