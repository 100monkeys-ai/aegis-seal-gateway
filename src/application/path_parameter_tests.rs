//! A step's and the explorer's call goes to its operation's path with every
//! `{name}` in it filled in (aegis-architecture ITEM-360).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::http::Uri;
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{json, Value};

use crate::application::{ApiExplorerRequest, CredentialResolver, ExplorerService, WorkflowEngine};
use crate::domain::{
    ApiSpec, ApiSpecRepository, CredentialRef, CredentialResolutionPath, OperationSpec,
    ToolWorkflow,
};
use crate::infrastructure::errors::GatewayError;
use crate::infrastructure::http_client::HttpClient;
use crate::infrastructure::persistence::sqlite::SqliteStore;
use crate::infrastructure::test_tokens::gateway_config_trusting_test_keys;

/// An API of two operations, `POST /runs` and `GET /runs/{run_id}/plan`, and
/// every call it was sent.
struct Api {
    engine: WorkflowEngine,
    explorer: ExplorerService,
    spec: ApiSpec,
    calls: Arc<Mutex<Vec<(String, Value)>>>,
}

impl Api {
    /// The API answers `run_id` as the id of a run it creates.
    async fn creating(run_id: &str) -> Self {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let seen = calls.clone();
        let created = json!({"data": {"id": run_id}});
        let router = Router::new()
            .route(
                "/v1/secret/data/team/api",
                get(|| async { Json(json!({"data": {"data": {"token": "t"}}})) }),
            )
            .fallback(move |uri: Uri, body: String| {
                // A GET has no body; what it asks for stands in the address.
                let body = serde_json::from_str(&body).unwrap_or(Value::Null);
                seen.lock().unwrap().push((uri.to_string(), body));
                std::future::ready(Json(created.clone()))
            });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await });

        let operation = |id: &str, method: &str, path: &str| {
            let operation = OperationSpec {
                operation_id: id.to_string(),
                method: method.to_string(),
                path: path.to_string(),
            };
            (id.to_string(), operation)
        };
        let spec = ApiSpec::new(
            "api".to_string(),
            base.replacen("http://", "https://", 1),
            None,
            json!({}),
            HashMap::from([
                operation("create_run", "POST", "/runs"),
                operation("get_plan", "GET", "/runs/{run_id}/plan"),
            ]),
            CredentialResolutionPath::StaticRef(CredentialRef {
                key: "team/api".to_string(),
            }),
        )
        .unwrap();
        let file = format!("gateway-paths-{}.db", uuid::Uuid::new_v4());
        let db = format!("sqlite://{}", std::env::temp_dir().join(file).display());
        let store = Arc::new(SqliteStore::new(&db).await.unwrap());
        ApiSpecRepository::save(store.as_ref(), spec.clone())
            .await
            .unwrap();
        let mut config = gateway_config_trusting_test_keys("sqlite::memory:");
        config.openbao_addr = Some(base);
        config.openbao_token = Some("openbao-test-token".to_string());
        let http_client = HttpClient::loopback_for_tests().unwrap();
        let resolver = CredentialResolver::new(config);
        Self {
            engine: WorkflowEngine::new(
                store.clone(),
                store.clone(),
                http_client.clone(),
                resolver.clone(),
                store.clone(),
            ),
            explorer: ExplorerService::new(store.clone(), http_client, resolver, store),
            spec,
            calls,
        }
    }

    /// Create a run, then get its plan, with the `path_parameters` given.
    async fn run(&self, path_parameters: Value) -> Result<Value, GatewayError> {
        let steps = json!([
            {
                "name": "create_run",
                "operation_id": "create_run",
                "body_template": "{}",
                "extractors": {"run_id": "$.data.id"},
                "on_error": "AbortWorkflow",
            },
            {
                "name": "get_plan",
                "operation_id": "get_plan",
                "path_parameters": path_parameters,
                "body_template": "{}",
                "extractors": {},
                "on_error": "AbortWorkflow",
            },
        ]);
        let workflow = ToolWorkflow::new(
            "plan".to_string(),
            String::new(),
            json!({"type": "object"}),
            self.spec.id,
            serde_json::from_value(steps).unwrap(),
        )
        .unwrap();
        self.engine
            .invoke("exec-1", &workflow, json!({}), None, false, None, None)
            .await
    }

    async fn explore(&self, parameters: Value) -> Result<(), GatewayError> {
        let request = ApiExplorerRequest {
            execution_id: "exec-1".to_string(),
            api_spec_id: self.spec.id,
            operation_id: "get_plan".to_string(),
            parameters,
            fields: vec![],
            include_hateoas_hints: false,
        };
        self.explorer.explore(request, None, None).await.map(|_| ())
    }

    fn paths(&self) -> Vec<String> {
        let calls = self.calls.lock().unwrap();
        calls.iter().map(|(path, _)| path.clone()).collect()
    }
}

fn from_the_first_step() -> Value {
    json!({"run_id": "{{state.[create_run.run_id]}}"})
}

/// Red first: on trunk the second call goes to `/runs/{run_id}/plan` itself.
#[tokio::test]
async fn a_step_calls_the_path_its_values_name() {
    let api = Api::creating("run-7").await;
    api.run(from_the_first_step())
        .await
        .expect("the workflow runs");
    assert_eq!(api.paths(), ["/runs", "/runs/run-7/plan"]);
}

/// A value names one segment, whatever an API or a caller puts in it.
#[tokio::test]
async fn a_value_stays_in_its_place_in_the_path() {
    let api = Api::creating("a/../b?c=1&d").await;
    api.run(from_the_first_step())
        .await
        .expect("the workflow runs");
    assert_eq!(api.paths(), ["/runs", "/runs/a%2F..%2Fb%3Fc%3D1%26d/plan"]);

    for climbing in ["..", "."] {
        let api = Api::creating(climbing).await;
        let answer = api.run(from_the_first_step()).await;
        assert!(
            matches!(answer, Err(GatewayError::Validation(_))),
            "{climbing}: {answer:?}"
        );
        assert_eq!(api.paths(), ["/runs"], "{climbing}");
    }
}

/// An earlier step that answered no id leaves nothing to call.
#[tokio::test]
async fn an_empty_value_is_not_called() {
    let api = Api::creating("").await;
    let answer = api.run(from_the_first_step()).await;
    assert!(
        matches!(&answer, Err(GatewayError::Validation(message)) if message.contains("run_id")),
        "{answer:?}"
    );
    assert_eq!(api.paths(), ["/runs"]);
}

/// A workflow registered before this rule is refused before its first call,
/// not after it has created something.
#[tokio::test]
async fn a_stored_workflow_without_a_value_calls_nothing() {
    let api = Api::creating("run-7").await;
    let answer = api.run(json!({})).await;
    assert!(
        matches!(&answer, Err(GatewayError::Validation(message)) if message.contains("run_id")),
        "{answer:?}"
    );
    assert!(api.paths().is_empty(), "{:?}", api.paths());
}

#[tokio::test]
async fn the_explorer_fills_the_path_from_its_parameters() {
    let api = Api::creating("run-7").await;
    api.explore(json!({"run_id": 7, "page": 2}))
        .await
        .expect("the call is made");
    let calls = api.calls.lock().unwrap().clone();
    assert_eq!(
        calls,
        [("/runs/7/plan?page=2".to_string(), Value::Null)],
        "a value of the path stands nowhere else"
    );

    let api = Api::creating("run-7").await;
    let answer = api.explore(json!({"page": 2})).await;
    assert!(
        matches!(&answer, Err(GatewayError::Validation(message)) if message.contains("run_id")),
        "{answer:?}"
    );
    assert!(api.paths().is_empty());
}

/// A workflow stored before its templates had limits is refused before its
/// first call, and the answer names the step.
#[tokio::test]
async fn a_stored_workflow_with_a_refused_template_calls_nothing() {
    let api = Api::creating("run-7").await;
    let steps = json!([{
        "name": "create_run",
        "operation_id": "create_run",
        "body_template": "{}",
        "extractors": {},
        "on_error": "AbortWorkflow",
    }]);
    let mut workflow = ToolWorkflow::new(
        "plan".to_string(),
        String::new(),
        json!({"type": "object"}),
        api.spec.id,
        serde_json::from_value(steps).unwrap(),
    )
    .unwrap();
    workflow.steps[0].body_template = "{{> part}}".to_string();
    let answer = api
        .engine
        .invoke("exec-1", &workflow, json!({}), None, false, None, None)
        .await;
    assert!(
        matches!(&answer, Err(GatewayError::Validation(message)) if message.contains("create_run")),
        "{answer:?}"
    );
    assert!(api.paths().is_empty(), "{:?}", api.paths());
}
