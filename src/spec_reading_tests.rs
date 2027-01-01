//! What is read of a stored spec: its document only for the view of the spec,
//! and for a call, a check or a deletion the rest of it.

use axum::extract::{Extension, Path, State};
use axum::Json;
use serde_json::json;

use crate::application::{ApiExplorerRequest, InternalCaller};
use crate::domain::{
    ApiSpecId, CredentialRef, CredentialResolutionPath, StepErrorPolicy, WorkflowStep,
};
use crate::infrastructure::auth::{IdentityKind, TenantContext};
use crate::infrastructure::errors::GatewayError;
use crate::infrastructure::test_tokens::gateway_config_trusting_test_keys;
use crate::presentation::control_plane::{
    delete_spec, get_spec, register_spec, register_workflow, RegisterSpecRequest,
    RegisterWorkflowRequest,
};

/// The address of an OpenBao that holds a token at every path.
async fn openbao() -> String {
    let app =
        axum::Router::new().fallback(|| async { Json(json!({"data": {"data": {"token": "t"}}})) });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await });
    format!("http://{address}")
}

/// An API no call reaches: a private address is refused before the dial.
fn items_spec() -> Json<RegisterSpecRequest> {
    Json(RegisterSpecRequest {
        name: "items".to_string(),
        base_url: "https://127.0.0.1:1".to_string(),
        source_url: Some("https://example.com/openapi.json".to_string()),
        inline_json: Some(json!({"paths": {"/items": {"post": {"operationId": "items"}}}})),
        source_fetch_url: None,
        credential_path: CredentialResolutionPath::StaticRef(CredentialRef {
            key: "items".to_string(),
        }),
    })
}

#[tokio::test]
async fn only_the_view_of_a_spec_reads_its_document() {
    let dir = std::env::temp_dir().join(format!("gw-spec-reading-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let database = format!("sqlite://{}", dir.join("gateway.db").display());
    let mut config = gateway_config_trusting_test_keys(&database);
    config.openbao_addr = Some(openbao().await);
    config.openbao_token = Some("openbao-test-token".to_string());
    let (state, _jti) = crate::build_state(config).await.expect("build state");
    let registrar = || Extension(TenantContext::new(None, true));

    let Json(made) = register_spec(State(state.clone()), registrar(), items_spec())
        .await
        .expect("the spec is registered");
    let id = made["id"].as_str().expect("id").to_string();

    // From here on, whatever reads the document fails.
    let pool = sqlx::SqlitePool::connect(&database).await.expect("pool");
    sqlx::query("UPDATE api_specs SET raw_spec = 'no JSON'")
        .execute(&pool)
        .await
        .expect("replaced");
    pool.close().await;
    let view = get_spec(State(state.clone()), registrar(), Path(id.clone())).await;
    assert!(view.is_err(), "{view:?}");

    let workflow = RegisterWorkflowRequest {
        name: "make-item".to_string(),
        description: String::new(),
        input_schema: json!({"type": "object"}),
        api_spec_id: id.clone(),
        steps: vec![WorkflowStep {
            name: "items".to_string(),
            operation_id: "items".to_string(),
            path_parameters: Default::default(),
            body_template: "{}".to_string(),
            extractors: Default::default(),
            on_error: StepErrorPolicy::AbortWorkflow,
        }],
    };
    let Json(registered) = register_workflow(State(state.clone()), registrar(), Json(workflow))
        .await
        .expect("the workflow is registered");
    assert!(registered["id"].is_string(), "{registered}");

    // Both come as far as the dial.
    let caller = InternalCaller::acting_for("", None, IdentityKind::ServiceAccount)
        .expect("the system's caller");
    let invoked = state
        .invocation_service
        .invoke_internal(
            "exec-1",
            "make-item",
            json!({}),
            None,
            &caller,
            Default::default(),
        )
        .await;
    let request = ApiExplorerRequest {
        execution_id: "exec-2".to_string(),
        api_spec_id: ApiSpecId(uuid::Uuid::parse_str(&id).expect("uuid")),
        operation_id: "items".to_string(),
        parameters: json!({}),
        fields: Vec::new(),
        include_hateoas_hints: false,
    };
    let explored = state.explorer_service.explore(request, None, None).await;
    for call in [invoked.map(|_| ()), explored.map(|_| ())] {
        assert!(
            matches!(&call, Err(GatewayError::Validation(why)) if why.contains("private address")),
            "{call:?}"
        );
    }

    let Json(again) = register_spec(State(state.clone()), registrar(), items_spec())
        .await
        .expect("the source is known");
    assert_eq!(again["id"], made["id"]);
    let Json(deleted) = delete_spec(State(state), registrar(), Path(id))
        .await
        .expect("the spec is deleted");
    assert_eq!(deleted, json!({"deleted": true}));
    let _ = std::fs::remove_dir_all(dir);
}
