use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

use serde_json::{json, Value};

use crate::application::credential_resolver::{CredentialResolver, CredentialScope};
use crate::domain::{
    check_steps, response_path, ApiSpecRepository, CredentialResolutionPath, GatewayEvent,
    StepErrorPolicy, ToolWorkflow, ToolWorkflowRepository, WorkflowId,
};
use crate::infrastructure::errors::{GatewayError, RefusalCode};
use crate::infrastructure::http_client::HttpClient;
use crate::infrastructure::persistence::EventStore;
use crate::infrastructure::template_rendering::{self, NotRendered};

#[derive(Clone)]
pub struct WorkflowEngine {
    workflows: Arc<dyn ToolWorkflowRepository>,
    specs: Arc<dyn ApiSpecRepository>,
    http_client: HttpClient,
    credential_resolver: CredentialResolver,
    event_store: Arc<dyn EventStore>,
}

impl WorkflowEngine {
    pub fn new(
        workflows: Arc<dyn ToolWorkflowRepository>,
        specs: Arc<dyn ApiSpecRepository>,
        http_client: HttpClient,
        credential_resolver: CredentialResolver,
        event_store: Arc<dyn EventStore>,
    ) -> Self {
        Self {
            workflows,
            specs,
            http_client,
            credential_resolver,
            event_store,
        }
    }

    /// `max_response_size` is the most bytes each API response may have, from
    /// the capability the call runs under; `None` leaves the client's own.
    #[allow(clippy::too_many_arguments)]
    pub async fn invoke_by_name(
        &self,
        execution_id: &str,
        name: &str,
        input: Value,
        zaru_user_token: Option<&str>,
        allow_human_delegated_credentials: bool,
        tenant_id: Option<&str>,
        max_response_size: Option<u64>,
    ) -> Result<Value, GatewayError> {
        // The name resolves in the caller's tenant: its own workflow, else a
        // global one; with no tenant, a global one only.
        let workflow = self
            .workflows
            .find_by_name(tenant_id, name)
            .await?
            .ok_or_else(|| GatewayError::NotFound(format!("workflow '{name}' not found")))?;
        self.invoke(
            execution_id,
            &workflow,
            input,
            zaru_user_token,
            allow_human_delegated_credentials,
            tenant_id,
            max_response_size,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn invoke(
        &self,
        execution_id: &str,
        workflow: &ToolWorkflow,
        input: Value,
        zaru_user_token: Option<&str>,
        allow_human_delegated_credentials: bool,
        tenant_id: Option<&str>,
        max_response_size: Option<u64>,
    ) -> Result<Value, GatewayError> {
        // A workflow stored before its shape was checked is checked here.
        check_steps(&workflow.steps)?;
        let started = Instant::now();
        self.event_store
            .append_event(
                "WorkflowInvocationStarted",
                &serde_json::to_value(GatewayEvent::WorkflowInvocationStarted {
                    workflow_id: workflow.id,
                    execution_id: execution_id.to_string(),
                    name: workflow.name.clone(),
                    started_at: chrono::Utc::now(),
                })?,
            )
            .await?;

        let spec = self
            .specs
            .find_for_calls(workflow.api_spec_id)
            .await?
            .ok_or_else(|| GatewayError::NotFound("api spec not found for workflow".to_string()))?;
        // Before the first call: a workflow may predate this check.
        for step in &workflow.steps {
            if let Some(op) = spec.operations.get(&step.operation_id) {
                op.check_path_parameters(&step.path_parameters)?;
            }
        }
        // Before the credential is read, and whatever a step's `on_error` says.
        if let Some(why) = spec.address_refusal() {
            return Err(GatewayError::refused(RefusalCode::ServiceUnavailable, why));
        }

        let resolved_credential_path = resolve_credential_path_for_session(
            &spec.credential_path,
            zaru_user_token,
            allow_human_delegated_credentials,
        )?;
        let resolution_path_label = match &resolved_credential_path {
            CredentialResolutionPath::SystemJit { .. } => "system_jit",
            CredentialResolutionPath::HumanDelegated { .. } => "human_delegated",
            CredentialResolutionPath::Auto { .. } => "auto",
            CredentialResolutionPath::StaticRef(_) => "static_ref",
            CredentialResolutionPath::UserBound { .. } => "user_bound",
        };
        let target_service = target_service_from_credential_path(&resolved_credential_path);
        let credential_headers = match self
            .credential_resolver
            .resolve(
                &resolved_credential_path,
                zaru_user_token,
                CredentialScope {
                    tenant: tenant_id,
                    owner: spec.tenant_id.as_deref(),
                    execution_id: Some(execution_id),
                },
            )
            .await
        {
            Ok(headers) => {
                self.event_store
                    .append_event(
                        "CredentialExchangeCompleted",
                        &serde_json::to_value(GatewayEvent::CredentialExchangeCompleted {
                            execution_id: execution_id.to_string(),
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
                            execution_id: execution_id.to_string(),
                            resolution_path: resolution_path_label.to_string(),
                            reason: err.to_string(),
                            failed_at: chrono::Utc::now(),
                        })?,
                    )
                    .await?;
                return Err(err);
            }
        };

        let mut state = HashMap::<String, Value>::new();
        state.insert("input".to_string(), input);

        let mut last_response = json!({});

        for step in &workflow.steps {
            let op = spec.operations.get(&step.operation_id).ok_or_else(|| {
                GatewayError::Validation(format!(
                    "operation '{}' not found in api spec",
                    step.operation_id
                ))
            })?;

            let step_start = Instant::now();

            let body_context = json!({ "state": state, "input": state.get("input").cloned().unwrap_or(json!({})) });
            let mut path_values = HashMap::new();
            for (name, template) in &step.path_parameters {
                // A path's values are encoded for a URL, not escaped for HTML.
                let value = template_rendering::render_unescaped(template, &body_context)
                    .map_err(|e| not_rendered(&step.name, e))?;
                path_values.insert(name.clone(), value);
            }
            let op = op.filled(&path_values)?;
            let rendered_body = template_rendering::render(&step.body_template, &body_context)
                .map_err(|e| not_rendered(&step.name, e))?;
            let body_value: Value = serde_json::from_str(&rendered_body).map_err(|e| {
                GatewayError::Validation(format!(
                    "step '{}' template did not render valid JSON: {e}",
                    step.name
                ))
            })?;

            let url = format!("{}{}", spec.base_url.trim_end_matches('/'), op.path);
            let mut tries_left = match step.on_error {
                StepErrorPolicy::RetryN(retries) => retries,
                StepErrorPolicy::AbortWorkflow | StepErrorPolicy::Continue => 0,
            };
            let (http_status, outcome) = loop {
                let answer = self
                    .http_client
                    .execute_for_result(
                        &op.method,
                        &url,
                        &credential_headers,
                        Some(body_value.clone()),
                        max_response_size,
                    )
                    .await;
                let (http_status, outcome, may_pass) = match answer {
                    Ok((status, Some(response))) => (Some(status), Ok(response), false),
                    Ok((status, None)) => {
                        let refused = GatewayError::refused(
                            RefusalCode::RemoteToolError,
                            format!("The API answered {status} to the step '{}'.", step.name),
                        );
                        (Some(status), Err(refused), may_pass_by_itself(status))
                    }
                    // A call that got no answer may work next time. One whose
                    // answer is too large or cannot be read was carried out: a
                    // further call would run the operation again.
                    Err(err) => {
                        let may_pass = matches!(err, GatewayError::Http(_));
                        (None, Err(err), may_pass)
                    }
                };
                if !may_pass || tries_left == 0 {
                    break (http_status, outcome);
                }
                tries_left -= 1;
            };

            if let Some(http_status) = http_status {
                self.event_store
                    .append_event(
                        "WorkflowStepExecuted",
                        &serde_json::to_value(GatewayEvent::WorkflowStepExecuted {
                            workflow_id: workflow.id,
                            execution_id: execution_id.to_string(),
                            step_name: step.name.clone(),
                            http_status,
                            duration_ms: step_start.elapsed().as_millis() as u64,
                            executed_at: chrono::Utc::now(),
                        })?,
                    )
                    .await?;
            }

            match outcome {
                Ok(response) => {
                    self.extract_state(
                        step.name.as_str(),
                        &response,
                        &step.extractors,
                        &mut state,
                    )?;
                    last_response = response;
                }
                // Where the policy refuses the response, the workflow does not
                // go on without it.
                Err(err)
                    if matches!(step.on_error, StepErrorPolicy::Continue)
                        && !matches!(err, GatewayError::ResponseTooLarge { .. }) => {}
                Err(err) => {
                    self.event_store
                        .append_event(
                            "WorkflowInvocationFailed",
                            &serde_json::to_value(GatewayEvent::WorkflowInvocationFailed {
                                workflow_id: workflow.id,
                                execution_id: execution_id.to_string(),
                                failed_step: step.name.clone(),
                                reason: err.to_string(),
                                failed_at: chrono::Utc::now(),
                            })?,
                        )
                        .await?;
                    return Err(err);
                }
            }
        }

        self.event_store
            .append_event(
                "WorkflowInvocationCompleted",
                &serde_json::to_value(GatewayEvent::WorkflowInvocationCompleted {
                    workflow_id: workflow.id,
                    execution_id: execution_id.to_string(),
                    total_steps: workflow.steps.len(),
                    duration_ms: started.elapsed().as_millis() as u64,
                    completed_at: chrono::Utc::now(),
                })?,
            )
            .await?;

        Ok(json!({
            "workflow_id": workflow.id.0,
            "execution_id": execution_id,
            "result": last_response,
            "state": state
        }))
    }

    fn extract_state(
        &self,
        step_name: &str,
        response: &Value,
        extractors: &HashMap<String, String>,
        state: &mut HashMap<String, Value>,
    ) -> Result<(), GatewayError> {
        for (key, path) in extractors {
            let values = response_path::select(response, path).map_err(|e| {
                GatewayError::Validation(format!("invalid extractor '{path}': {e}"))
            })?;
            if let Some(first) = values.first() {
                state.insert(format!("{step_name}.{key}"), (*first).clone());
            }
        }
        Ok(())
    }

    pub async fn find_workflow_by_id(
        &self,
        id: WorkflowId,
    ) -> Result<Option<ToolWorkflow>, GatewayError> {
        self.workflows.find_by_id(id).await
    }
}

/// Why a template of the step `step` gave no text.
fn not_rendered(step: &str, why: NotRendered) -> GatewayError {
    match why {
        NotRendered::Refused(why) => GatewayError::Validation(format!("step '{step}': {why}")),
        NotRendered::Failed(e) => e.into(),
    }
}

/// Whether an API's refusal may pass by itself, so that asking again can help:
/// it was too slow, too busy or broken. Any other says what is wrong with the
/// request, which stays the same.
fn may_pass_by_itself(status: u16) -> bool {
    matches!(status, 408 | 429 | 500..=599)
}

fn resolve_credential_path_for_session(
    path: &CredentialResolutionPath,
    zaru_user_token: Option<&str>,
    allow_human_delegated_credentials: bool,
) -> Result<CredentialResolutionPath, GatewayError> {
    match path {
        CredentialResolutionPath::HumanDelegated { .. } => {
            if zaru_user_token.is_none() {
                return Err(GatewayError::Unauthorized);
            }
            if !allow_human_delegated_credentials {
                return Err(GatewayError::Forbidden);
            }
            Ok(path.clone())
        }
        CredentialResolutionPath::Auto {
            system_jit_openbao_engine_path,
            system_jit_role,
            target_service,
        } => {
            if zaru_user_token.is_some() {
                if !allow_human_delegated_credentials {
                    return Err(GatewayError::Forbidden);
                }
                Ok(CredentialResolutionPath::HumanDelegated {
                    target_service: target_service.clone(),
                })
            } else {
                Ok(CredentialResolutionPath::SystemJit {
                    openbao_engine_path: system_jit_openbao_engine_path.clone(),
                    role: system_jit_role.clone(),
                })
            }
        }
        _ => Ok(path.clone()),
    }
}

fn target_service_from_credential_path(path: &CredentialResolutionPath) -> String {
    match path {
        CredentialResolutionPath::HumanDelegated { target_service }
        | CredentialResolutionPath::Auto { target_service, .. } => target_service.clone(),
        CredentialResolutionPath::UserBound { provider } => provider.clone(),
        _ => "unknown".to_string(),
    }
}

#[cfg(test)]
mod response_size_tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use axum::response::IntoResponse;

    use super::*;
    use crate::domain::{ApiSpec, CredentialRef, OperationSpec, WorkflowStep};
    use crate::infrastructure::test_tokens::gateway_config_trusting_test_keys;

    const ANSWER_BYTES: u64 = 200;

    /// An OpenBao and an API in one, whose every operation answers a JSON body
    /// of `ANSWER_BYTES`, and the count of calls the API got. While the flag is
    /// set, the next call takes it down and is answered 503. The number is the
    /// bytes of a JSON body from then on.
    async fn upstream() -> (String, Arc<AtomicUsize>, Arc<AtomicBool>, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = calls.clone();
        let busy_next = Arc::new(AtomicBool::new(false));
        let busy = busy_next.clone();
        let answer_bytes = Arc::new(AtomicUsize::new(ANSWER_BYTES as usize));
        let bytes = answer_bytes.clone();
        let app = axum::Router::new()
            .route(
                "/api/items",
                axum::routing::post(move || async move {
                    counted.fetch_add(1, Ordering::SeqCst);
                    if busy.swap(false, Ordering::SeqCst) {
                        return axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response();
                    }
                    let bytes = bytes.load(Ordering::SeqCst);
                    let padding = "a".repeat(bytes - r#"{"a":""}"#.len());
                    axum::Json(json!({ "a": padding })).into_response()
                }),
            )
            .fallback(|| async { axum::Json(json!({"data": {"data": {"token": "t"}}})) });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("addr");
        tokio::spawn(async move { axum::serve(listener, app).await });
        let url = format!("http://{address}");
        (url, calls, busy_next, answer_bytes)
    }

    /// A response over the limit refuses the call, whatever the step's
    /// `on_error` says, and the operation is not called again.
    #[tokio::test]
    async fn a_step_whose_response_is_over_the_limit_ends_the_workflow() {
        let dir = std::env::temp_dir().join(format!("gw-response-size-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let database = format!("sqlite://{}", dir.join("gateway.db").display());
        let (url, calls, busy_next, answer_bytes) = upstream().await;
        let mut config = gateway_config_trusting_test_keys(&database);
        config.openbao_addr = Some(url.clone());
        config.openbao_token = Some("openbao-test-token".to_string());
        let (state, _jti) = crate::build_state(config.clone())
            .await
            .expect("build state");
        let engine = WorkflowEngine::new(
            state.workflows.clone(),
            state.specs.clone(),
            HttpClient::loopback_for_tests().expect("client"),
            CredentialResolver::new(config),
            state.audit_store.clone(),
        );
        let operation = OperationSpec {
            operation_id: "items".to_string(),
            method: "POST".to_string(),
            path: "/api/items".to_string(),
        };
        let spec = ApiSpec::new(
            "items".to_string(),
            url.replacen("http://", "https://", 1),
            None,
            json!({}),
            HashMap::from([("items".to_string(), operation)]),
            CredentialResolutionPath::StaticRef(CredentialRef {
                key: "items".to_string(),
            }),
        )
        .expect("spec");
        let spec_id = spec.id;
        state.specs.save(spec).await.expect("save spec");

        let run = |on_error: StepErrorPolicy, max: Option<u64>| {
            let workflow = ToolWorkflow::new(
                "items".to_string(),
                String::new(),
                json!({"type": "object"}),
                spec_id,
                vec![WorkflowStep {
                    name: "items".to_string(),
                    operation_id: "items".to_string(),
                    path_parameters: HashMap::new(),
                    body_template: "{}".to_string(),
                    extractors: HashMap::new(),
                    on_error,
                }],
            )
            .expect("workflow");
            let engine = engine.clone();
            async move {
                engine
                    .invoke("exec-1", &workflow, json!({}), None, false, None, max)
                    .await
            }
        };

        for max in [None, Some(ANSWER_BYTES)] {
            let answer = run(StepErrorPolicy::AbortWorkflow, max).await;
            assert!(answer.is_ok(), "{max:?}: {answer:?}");
        }
        for on_error in [
            StepErrorPolicy::AbortWorkflow,
            StepErrorPolicy::Continue,
            StepErrorPolicy::RetryN(3),
        ] {
            let case = format!("{on_error:?}");
            let before = calls.load(Ordering::SeqCst);
            let answer = run(on_error, Some(ANSWER_BYTES - 1)).await;
            assert!(
                matches!(answer, Err(GatewayError::ResponseTooLarge { .. })),
                "{case}: {answer:?}"
            );
            assert_eq!(calls.load(Ordering::SeqCst), before + 1, "{case}");
        }

        // The same holds for the answer to a retry.
        busy_next.store(true, Ordering::SeqCst);
        let before = calls.load(Ordering::SeqCst);
        let answer = run(StepErrorPolicy::RetryN(3), Some(ANSWER_BYTES - 1)).await;
        assert!(
            matches!(answer, Err(GatewayError::ResponseTooLarge { .. })),
            "{answer:?}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), before + 2);

        // An answer over the client's own limit is not asked for again. It is
        // the API's failure, so a step that goes on after one goes on.
        answer_bytes.store(8 * 1024 * 1024 + 1, Ordering::SeqCst);
        for busy_first in [false, true] {
            busy_next.store(busy_first, Ordering::SeqCst);
            let before = calls.load(Ordering::SeqCst);
            let answer = run(StepErrorPolicy::RetryN(3), None).await;
            assert!(
                matches!(answer, Err(GatewayError::Refused { .. })),
                "{answer:?}"
            );
            let asked = calls.load(Ordering::SeqCst) - before;
            assert_eq!(asked, 1 + usize::from(busy_first));
        }
        let answer = run(StepErrorPolicy::AbortWorkflow, None).await;
        assert!(
            matches!(answer, Err(GatewayError::Refused { .. })),
            "{answer:?}"
        );
        let answer = run(StepErrorPolicy::Continue, None).await;
        assert!(answer.is_ok(), "{answer:?}");
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{ApiSpec, CredentialRef, OperationSpec, WorkflowStep};
    use crate::infrastructure::persistence::sqlite::SqliteStore;
    use crate::infrastructure::test_tokens::gateway_config_trusting_test_keys;
    use axum::http::{StatusCode, Uri};
    use axum::routing::get;
    use axum::{Json, Router};
    use std::sync::Mutex;

    #[test]
    fn human_delegated_requires_security_context_capability() {
        let path = CredentialResolutionPath::HumanDelegated {
            target_service: "github".to_string(),
        };
        let result = resolve_credential_path_for_session(&path, Some("token"), false);
        assert!(matches!(result, Err(GatewayError::Forbidden)));
    }

    #[test]
    fn auto_uses_system_jit_without_user_token() {
        let path = CredentialResolutionPath::Auto {
            system_jit_openbao_engine_path: "aws".to_string(),
            system_jit_role: "reader".to_string(),
            target_service: "ghcr.io".to_string(),
        };
        let resolved = resolve_credential_path_for_session(&path, None, true).unwrap();
        match resolved {
            CredentialResolutionPath::SystemJit {
                openbao_engine_path,
                role,
            } => {
                assert_eq!(openbao_engine_path, "aws");
                assert_eq!(role, "reader");
            }
            _ => panic!("expected SystemJit"),
        }
    }

    #[test]
    fn auto_uses_human_delegated_with_user_token() {
        let path = CredentialResolutionPath::Auto {
            system_jit_openbao_engine_path: "aws".to_string(),
            system_jit_role: "reader".to_string(),
            target_service: "github".to_string(),
        };
        let resolved = resolve_credential_path_for_session(&path, Some("token"), true).unwrap();
        match resolved {
            CredentialResolutionPath::HumanDelegated { target_service } => {
                assert_eq!(target_service, "github");
            }
            _ => panic!("expected HumanDelegated"),
        }
    }

    #[test]
    fn user_bound_passes_through_unchanged() {
        let path = CredentialResolutionPath::UserBound {
            provider: "github".to_string(),
        };
        // UserBound is opaque to resolve_credential_path_for_session — it is
        // handled entirely inside CredentialResolver::resolve_user_bound.
        let resolved = resolve_credential_path_for_session(&path, Some("token"), true).unwrap();
        assert!(
            matches!(resolved, CredentialResolutionPath::UserBound { provider } if provider == "github")
        );
    }

    #[test]
    fn user_bound_target_service_is_provider() {
        let path = CredentialResolutionPath::UserBound {
            provider: "openai".to_string(),
        };
        let label = target_service_from_credential_path(&path);
        assert_eq!(label, "openai");
    }

    /// The upstream API of the workflow tests: `answers` in order for each
    /// path, then 200 `{}`; and every call it was sent.
    struct Upstream {
        engine: WorkflowEngine,
        workflow: ToolWorkflow,
        calls: Arc<Mutex<Vec<(String, Value)>>>,
        events: Arc<Events>,
    }

    #[derive(Default)]
    struct Events(Mutex<Vec<(String, Value)>>);

    #[async_trait::async_trait]
    impl EventStore for Events {
        async fn append_event(
            &self,
            event_type: &str,
            payload: &Value,
        ) -> Result<(), GatewayError> {
            let event = (event_type.to_string(), payload.clone());
            self.0.lock().unwrap().push(event);
            Ok(())
        }
    }

    impl Upstream {
        /// A workflow of two steps: `create` under `on_error`, which keeps the
        /// `id` it is answered, then `use`, whose body carries that id.
        async fn answering(on_error: StepErrorPolicy, create: &[(u16, Value)]) -> Self {
            let calls = Arc::new(Mutex::new(Vec::new()));
            let answers = Arc::new(Mutex::new(create.to_vec()));
            let seen = calls.clone();
            let router = Router::new()
                .route(
                    "/v1/secret/data/team/api",
                    get(|| async { Json(json!({"data": {"data": {"token": "t"}}})) }),
                )
                .fallback(move |uri: Uri, Json(body): Json<Value>| {
                    seen.lock().unwrap().push((uri.path().to_string(), body));
                    let mut answers = answers.lock().unwrap();
                    let (status, answer) = if uri.path() == "/create" && !answers.is_empty() {
                        answers.remove(0)
                    } else {
                        (200, json!({}))
                    };
                    std::future::ready((StatusCode::from_u16(status).unwrap(), Json(answer)))
                });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move { axum::serve(listener, router).await });

            let operation = |id: &str| {
                let operation = OperationSpec {
                    operation_id: id.to_string(),
                    method: "POST".to_string(),
                    path: format!("/{id}"),
                };
                (id.to_string(), operation)
            };
            let spec = ApiSpec::new(
                "api".to_string(),
                base.replacen("http://", "https://", 1),
                None,
                json!({}),
                HashMap::from([operation("create"), operation("use")]),
                CredentialResolutionPath::StaticRef(CredentialRef {
                    key: "team/api".to_string(),
                }),
            )
            .unwrap();
            let workflow = ToolWorkflow::new(
                "create-and-use".to_string(),
                String::new(),
                json!({"type": "object"}),
                spec.id,
                vec![
                    Self::step(
                        "create",
                        "{}",
                        HashMap::from([("id".to_string(), "$.id".to_string())]),
                        on_error,
                    ),
                    Self::step(
                        "use",
                        r#"{"id": "{{state.[create.id]}}"}"#,
                        HashMap::new(),
                        StepErrorPolicy::AbortWorkflow,
                    ),
                ],
            )
            .unwrap();

            let file = format!("gateway-steps-{}.db", uuid::Uuid::new_v4());
            let db = format!("sqlite://{}", std::env::temp_dir().join(file).display());
            let store = Arc::new(SqliteStore::new(&db).await.unwrap());
            ApiSpecRepository::save(store.as_ref(), spec).await.unwrap();
            let mut config = gateway_config_trusting_test_keys("sqlite::memory:");
            config.openbao_addr = Some(base);
            config.openbao_token = Some("openbao-test-token".to_string());
            let events = Arc::new(Events::default());
            let engine = WorkflowEngine::new(
                store.clone(),
                store,
                HttpClient::loopback_for_tests().unwrap(),
                CredentialResolver::new(config),
                events.clone(),
            );
            Self {
                engine,
                workflow,
                calls,
                events,
            }
        }

        /// A step read from its stored form, so that a field a step gains
        /// with a default needs no line here.
        fn step(
            id: &str,
            body: &str,
            extractors: HashMap<String, String>,
            on_error: StepErrorPolicy,
        ) -> WorkflowStep {
            let stored = json!({
                "name": id,
                "operation_id": id,
                "body_template": body,
                "extractors": extractors,
                "on_error": on_error,
            });
            serde_json::from_value(stored).unwrap()
        }

        async fn invoke(&self) -> Result<Value, GatewayError> {
            self.engine
                .invoke("exec-1", &self.workflow, json!({}), None, false, None, None)
                .await
        }

        fn calls_of(&self, path: &str) -> Vec<Value> {
            let calls = self.calls.lock().unwrap();
            let of_path = calls.iter().filter(|(called, _)| called == path);
            of_path.map(|(_, body)| body.clone()).collect()
        }

        /// Each step recorded, with the status its API answered.
        fn steps_recorded(&self) -> Vec<(String, u64)> {
            let events = self.events.0.lock().unwrap();
            let steps = events.iter().filter(|(t, _)| t == "WorkflowStepExecuted");
            steps
                .map(|(_, event)| {
                    let step = &event["WorkflowStepExecuted"];
                    (
                        step["step_name"].as_str().unwrap().to_string(),
                        step["http_status"].as_u64().unwrap(),
                    )
                })
                .collect()
        }
    }

    #[tokio::test]
    async fn a_step_answered_503_is_tried_again_and_its_result_reaches_the_next_step() {
        let api = Upstream::answering(
            StepErrorPolicy::RetryN(1),
            &[(503, json!({})), (200, json!({"id": "item-1"}))],
        )
        .await;
        api.invoke().await.expect("the second try succeeded");
        assert_eq!(api.calls_of("/create").len(), 2);
        assert_eq!(api.calls_of("/use"), [json!({"id": "item-1"})]);
        assert_eq!(
            api.steps_recorded(),
            [("create".to_string(), 200), ("use".to_string(), 200)]
        );
    }

    #[tokio::test]
    async fn a_step_its_api_refuses_ends_the_workflow() {
        let api = Upstream::answering(
            StepErrorPolicy::AbortWorkflow,
            &[(422, json!({"id": "not-a-result"}))],
        )
        .await;
        let err = api.invoke().await.expect_err("422 is no success");
        assert!(err.to_string().contains("422"), "{err}");
        assert!(api.calls_of("/use").is_empty(), "the next step ran");
        assert_eq!(api.steps_recorded(), [("create".to_string(), 422)]);
    }

    #[tokio::test]
    async fn only_a_passing_failure_is_tried_again() {
        for (status, tries) in [(400, 1), (404, 1), (408, 3), (429, 3), (500, 3)] {
            let answers = [0; 3].map(|_| (status, json!({})));
            let api = Upstream::answering(StepErrorPolicy::RetryN(2), &answers).await;
            assert!(api.invoke().await.is_err(), "{status} is no success");
            assert_eq!(api.calls_of("/create").len(), tries, "tries after {status}");
        }
    }

    #[tokio::test]
    async fn a_step_that_may_fail_leaves_no_result_behind() {
        let api = Upstream::answering(
            StepErrorPolicy::Continue,
            &[(500, json!({"id": "not-a-result"}))],
        )
        .await;
        let answer = api.invoke().await.expect("the workflow went on");
        assert_eq!(api.calls_of("/use"), [json!({"id": ""})]);
        assert_eq!(answer["state"].get("create.id"), None);
    }
}
