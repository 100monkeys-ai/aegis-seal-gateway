//! An operator bound to one tenant reaches, by id or by name, only what its
//! lists show: its own tenant's registrations and the global ones. Another
//! tenant's registration answers 404, as one that does not exist would, and
//! stays as it was. A global registration (no tenant) it may read but not
//! change: only an operator bound to no tenant writes those (403). Names are
//! per tenant (`tenant_name_namespace_tests`): registering a name another
//! tenant holds creates the caller's own and leaves theirs as it was. A SEAL
//! session's execution id another tenant holds is refused as taken (409).
//! The gRPC workflow service keeps the same rules, and stamps a workflow it
//! creates with its caller's tenant.

use super::*;
use crate::domain::SealSessionStatus;
use crate::infrastructure::test_tokens::{
    gateway_config_trusting_test_keys, now, sign_rs256, trusted_key, ACCEPTED_AUDIENCE,
    TRUSTED_ISSUER,
};
use crate::presentation::grpc::proto;
use crate::presentation::grpc::proto::tool_workflow_service_server::ToolWorkflowService;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use serde_json::{json, Value};
use tower::ServiceExt;

const A: Option<&str> = Some("tenant-a");
const B: Option<&str> = Some("tenant-b");
const SYSTEM: Option<&str> = None;

/// The orchestrator's operator token, bound to `tenant` when one is given.
fn bearer(tenant: Option<&str>) -> String {
    let mut claims = json!({
        "iss": TRUSTED_ISSUER,
        "aud": ACCEPTED_AUDIENCE,
        "exp": now() + 3600,
        "iat": now(),
        "sub": "service-account-user-id",
        "azp": "aegis-orchestrator",
        "preferred_username": "service-account-aegis-orchestrator",
        "aegis_role": "aegis:operator",
    });
    if let Some(tenant) = tenant {
        claims["tenant_id"] = json!(tenant);
    }
    format!("Bearer {}", sign_rs256(trusted_key(), &claims))
}

struct Gateway {
    app: Router,
    state: AppState,
    dir: std::path::PathBuf,
}

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Gateway {
    async fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("gw-tenant-scope-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let url = format!("sqlite://{}", dir.join("gateway.db").display());
        let (state, _jti) = build_state(gateway_config_trusting_test_keys(&url))
            .await
            .expect("build state");
        Self {
            app: build_http_router(state.clone()),
            state,
            dir,
        }
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        tenant: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", bearer(tenant))
            .header("content-type", "application/json")
            .body(match body {
                Some(body) => Body::from(body.to_string()),
                None => Body::empty(),
            })
            .expect("request");
        let response = self.app.clone().oneshot(request).await.expect("oneshot");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn ok(
        &self,
        method: Method,
        path: &str,
        tenant: Option<&str>,
        body: Option<Value>,
    ) -> Value {
        let (status, value) = self.call(method, path, tenant, body).await;
        assert_eq!(status, StatusCode::OK, "{path} as {tenant:?}: {value}");
        value
    }

    fn grpc(&self) -> crate::presentation::grpc::GatewayGrpcService {
        crate::presentation::grpc::GatewayGrpcService::new(self.state.clone())
    }

    /// A spec registered by `tenant`; its id.
    async fn spec(&self, name: &str, tenant: Option<&str>) -> String {
        let body = self
            .ok(Method::POST, "/v1/specs", tenant, Some(spec_body(name)))
            .await;
        body["id"].as_str().expect("spec id").to_string()
    }

    /// A workflow registered by `tenant` over `spec_id`; its id.
    async fn workflow(&self, name: &str, spec_id: &str, tenant: Option<&str>) -> String {
        let body = self
            .ok(
                Method::POST,
                "/v1/workflows",
                tenant,
                Some(workflow_body(name, spec_id)),
            )
            .await;
        body["id"].as_str().expect("workflow id").to_string()
    }

    async fn workflow_names(&self, tenant: Option<&str>) -> Vec<String> {
        names(&self.ok(Method::GET, "/v1/workflows", tenant, None).await)
    }
}

fn names(list: &Value) -> Vec<String> {
    list.as_array()
        .expect("a list")
        .iter()
        .filter_map(|item| item["name"].as_str().map(str::to_string))
        .collect()
}

fn spec_body(name: &str) -> Value {
    json!({
        "name": name,
        "base_url": format!("https://{name}.example.test"),
        "source_url": format!("https://{name}.example.test/openapi.json"),
        "inline_json": {"paths": {"/x": {"get": {"operationId": "getX"}}}},
        "credential_path": {"HumanDelegated": {"target_service": name}},
    })
}

fn workflow_body(name: &str, spec_id: &str) -> Value {
    json!({
        "name": name,
        "description": format!("{name} description"),
        "input_schema": {"type": "object"},
        "api_spec_id": spec_id,
        "steps": [{
            "name": "only",
            "operation_id": "getX",
            "body_template": "",
            "extractors": {},
            "on_error": "AbortWorkflow",
        }],
    })
}

fn cli_tool_body(name: &str, image: &str) -> Value {
    json!({
        "name": name,
        "description": format!("{name} description"),
        "docker_image": image,
        "allowed_subcommands": ["run"],
        "require_semantic_judge": false,
        "default_timeout_seconds": 30,
        "registry_credential_path": null,
    })
}

fn context_body(name: &str, description: &str) -> Value {
    json!({"name": name, "capabilities": [], "description": description})
}

fn grpc_request<T>(message: T, tenant: Option<&str>) -> tonic::Request<T> {
    let mut request = tonic::Request::new(message);
    request
        .metadata_mut()
        .insert("authorization", bearer(tenant).parse().expect("metadata"));
    request
}

fn proto_workflow(id: &str, name: &str, spec_id: &str) -> proto::Workflow {
    proto::Workflow {
        id: id.to_string(),
        name: name.to_string(),
        description: format!("{name} description"),
        api_spec_id: spec_id.to_string(),
        input_schema_json: r#"{"type":"object"}"#.to_string(),
        steps: vec![proto::WorkflowStep {
            name: "only".to_string(),
            operation_id: "getX".to_string(),
            body_template: String::new(),
            extractors: Default::default(),
            on_error: "AbortWorkflow".to_string(),
        }],
    }
}

#[tokio::test]
async fn another_tenants_spec_is_not_found_by_id_and_stays() {
    let gw = Gateway::new().await;
    let spec = gw.spec("spec-a", A).await;
    let path = format!("/v1/specs/{spec}");

    for method in [Method::GET, Method::DELETE] {
        let (status, body) = gw.call(method.clone(), &path, B, None).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "{method} {path} as tenant-b: {body}"
        );
    }
    let kept = gw.ok(Method::GET, &path, A, None).await;
    assert_eq!(
        kept["name"], "spec-a",
        "tenant-a's spec is unchanged: {kept}"
    );
}

#[tokio::test]
async fn a_spec_is_not_deduplicated_onto_another_tenants() {
    let gw = Gateway::new().await;
    let spec = gw.spec("spec-a", A).await;
    let mut body = spec_body("spec-b");
    body["source_url"] = json!("https://spec-a.example.test/openapi.json");
    let (_, answer) = gw.call(Method::POST, "/v1/specs", B, Some(body)).await;
    assert_ne!(
        answer["id"].as_str(),
        Some(spec.as_str()),
        "tenant-b registering tenant-a's source URL was handed tenant-a's spec: {answer}"
    );
}

#[tokio::test]
async fn another_tenants_workflow_is_not_found_by_id_and_stays() {
    let gw = Gateway::new().await;
    let spec_a = gw.spec("spec-a", A).await;
    let spec_b = gw.spec("spec-b", B).await;
    let wf = gw.workflow("wf-a", &spec_a, A).await;
    let path = format!("/v1/workflows/{wf}");

    let (status, body) = gw.call(Method::GET, &path, B, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "GET as tenant-b: {body}");
    let (status, body) = gw
        .call(
            Method::PUT,
            &path,
            B,
            Some(workflow_body("wf-b-took-it", &spec_b)),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "PUT as tenant-b: {body}");
    let (status, body) = gw.call(Method::DELETE, &path, B, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "DELETE as tenant-b: {body}");

    let kept = gw.ok(Method::GET, &path, A, None).await;
    assert_eq!(
        kept["name"], "wf-a",
        "tenant-a's workflow is unchanged: {kept}"
    );
    assert!(
        !gw.workflow_names(B)
            .await
            .contains(&"wf-b-took-it".to_string()),
        "tenant-b's PUT left a workflow behind"
    );
}

#[tokio::test]
async fn an_owners_workflow_update_keeps_it_the_owners() {
    let gw = Gateway::new().await;
    let spec = gw.spec("spec-a", A).await;
    let wf = gw.workflow("wf-a", &spec, A).await;
    gw.ok(
        Method::PUT,
        &format!("/v1/workflows/{wf}"),
        A,
        Some(workflow_body("wf-a-renamed", &spec)),
    )
    .await;
    assert!(
        !gw.workflow_names(B)
            .await
            .contains(&"wf-a-renamed".to_string()),
        "tenant-a's update made its workflow global: tenant-b lists it"
    );
}

#[tokio::test]
async fn a_workflow_cannot_be_built_on_another_tenants_spec() {
    let gw = Gateway::new().await;
    let spec_a = gw.spec("spec-a", A).await;
    let (status, body) = gw
        .call(
            Method::POST,
            "/v1/workflows",
            B,
            Some(workflow_body("wf-b", &spec_a)),
        )
        .await;
    assert_ne!(
        status,
        StatusCode::OK,
        "tenant-b built a workflow on tenant-a's spec: {body}"
    );
    assert!(
        !gw.workflow_names(B).await.contains(&"wf-b".to_string()),
        "the refused workflow was stored"
    );
}

#[tokio::test]
async fn another_tenants_cli_tool_is_neither_deleted_nor_overwritten() {
    let gw = Gateway::new().await;
    gw.ok(
        Method::POST,
        "/v1/cli-tools",
        A,
        Some(cli_tool_body("cli-a", "alpine:a")),
    )
    .await;

    let (status, body) = gw
        .call(Method::DELETE, "/v1/cli-tools/cli-a", B, None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "DELETE as tenant-b: {body}");
    let (status, body) = gw
        .call(
            Method::POST,
            "/v1/cli-tools",
            B,
            Some(cli_tool_body("cli-a", "alpine:b")),
        )
        .await;
    // Names are per tenant: tenant-b registers its own 'cli-a', beside
    // tenant-a's, and learns nothing of it.
    assert_eq!(
        status,
        StatusCode::OK,
        "tenant-b registering its own 'cli-a': {body}"
    );

    let tool = gw
        .state
        .cli_tools
        .find_by_name(A, "cli-a")
        .await
        .expect("find")
        .expect("tenant-a's tool is still there");
    assert_eq!(
        tool.docker_image, "alpine:a",
        "tenant-a's tool was overwritten"
    );
    assert_eq!(
        tool.tenant_id.as_deref(),
        A,
        "tenant-a's tool changed hands"
    );
}

#[tokio::test]
async fn another_tenants_security_context_is_not_found_and_not_overwritten() {
    let gw = Gateway::new().await;
    gw.ok(
        Method::POST,
        "/v1/security-contexts",
        A,
        Some(context_body("ctx-a", "a's")),
    )
    .await;

    let (status, body) = gw
        .call(Method::GET, "/v1/security-contexts/ctx-a", B, None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "GET as tenant-b: {body}");
    let (status, body) = gw
        .call(
            Method::POST,
            "/v1/security-contexts",
            B,
            Some(context_body("ctx-a", "b's")),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "tenant-b registering its own 'ctx-a': {body}"
    );

    let context = gw
        .state
        .security_contexts
        .find_by_name(A, "ctx-a")
        .await
        .expect("find")
        .expect("tenant-a's context is still there");
    assert_eq!(
        context.description, "a's",
        "tenant-a's context was overwritten"
    );
    assert_eq!(
        context.tenant_id.as_deref(),
        A,
        "tenant-a's context changed hands"
    );
}

#[tokio::test]
async fn another_tenants_session_is_not_taken_over_by_registering_its_id() {
    let gw = Gateway::new().await;
    let session = |agent: &str| {
        json!({
            "execution_id": "exec-a",
            "agent_id": agent,
            "security_context": "aegis-system-default",
            "public_key_b64": "AAAA",
            "security_token": format!("token-{agent}"),
        })
    };
    gw.ok(
        Method::POST,
        "/v1/seal/sessions",
        A,
        Some(session("agent-a")),
    )
    .await;
    let (status, body) = gw
        .call(
            Method::POST,
            "/v1/seal/sessions",
            B,
            Some(session("agent-b")),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "re-registering tenant-a's session as tenant-b: {body}"
    );

    let kept = gw
        .state
        .seal_sessions
        .find_by_execution_id("exec-a")
        .await
        .expect("find")
        .expect("tenant-a's session is still there");
    assert_eq!(
        kept.agent_id, "agent-a",
        "tenant-a's session was overwritten"
    );
    assert_eq!(
        kept.tenant_id.as_deref(),
        A,
        "tenant-a's session changed hands"
    );
    assert_eq!(kept.session_status, SealSessionStatus::Active);
}

/// The seeded `aegis-system-default` context and a global CLI tool: a tenant
/// reads them, but only the system operator changes them.
#[tokio::test]
async fn a_tenant_neither_overwrites_nor_deletes_a_global_registration() {
    let gw = Gateway::new().await;
    let seeded = gw
        .state
        .security_contexts
        .find_by_name(SYSTEM, "aegis-system-default")
        .await
        .expect("find")
        .expect("the seeded system context");
    assert_eq!(seeded.tenant_id, None, "the seeded context is global");

    gw.ok(
        Method::GET,
        "/v1/security-contexts/aegis-system-default",
        A,
        None,
    )
    .await;
    let (status, body) = gw
        .call(
            Method::POST,
            "/v1/security-contexts",
            A,
            Some(context_body("aegis-system-default", "tenant-a's now")),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "tenant-a overwriting a global context: {body}"
    );
    let after = gw
        .state
        .security_contexts
        .find_by_name(SYSTEM, "aegis-system-default")
        .await
        .expect("find")
        .expect("still there");
    assert_eq!(
        after.description, seeded.description,
        "the global context was overwritten"
    );
    assert_eq!(after.tenant_id, None, "the global context changed hands");

    gw.ok(
        Method::POST,
        "/v1/cli-tools",
        SYSTEM,
        Some(cli_tool_body("cli-global", "alpine:sys")),
    )
    .await;
    let (status, body) = gw
        .call(Method::DELETE, "/v1/cli-tools/cli-global", A, None)
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "tenant-a deleting a global tool: {body}"
    );
    let (status, body) = gw
        .call(
            Method::POST,
            "/v1/cli-tools",
            A,
            Some(cli_tool_body("cli-global", "alpine:a")),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "tenant-a overwriting a global tool: {body}"
    );
    let tool = gw
        .state
        .cli_tools
        .find_by_name(SYSTEM, "cli-global")
        .await
        .expect("find")
        .expect("the global tool is still there");
    assert_eq!(
        tool.docker_image, "alpine:sys",
        "the global tool was overwritten"
    );
    assert_eq!(tool.tenant_id, None, "the global tool changed hands");

    gw.ok(Method::DELETE, "/v1/cli-tools/cli-global", SYSTEM, None)
        .await;
}

#[tokio::test]
async fn the_grpc_workflow_service_keeps_tenants_apart() {
    let gw = Gateway::new().await;
    let grpc = gw.grpc();
    let spec_a = gw.spec("spec-a", A).await;
    let spec_b = gw.spec("spec-b", B).await;
    let wf = gw.workflow("wf-a", &spec_a, A).await;

    let status = grpc
        .get_workflow(grpc_request(
            proto::GetWorkflowRequest {
                workflow_id: wf.clone(),
            },
            B,
        ))
        .await
        .expect_err("tenant-b reads tenant-a's workflow");
    assert_eq!(
        status.code(),
        tonic::Code::NotFound,
        "GetWorkflow as tenant-b: {status}"
    );

    let status = grpc
        .update_workflow(grpc_request(
            proto::UpdateWorkflowRequest {
                workflow: Some(proto_workflow(&wf, "wf-b-took-it", &spec_b)),
            },
            B,
        ))
        .await
        .expect_err("tenant-b replaces tenant-a's workflow");
    assert_eq!(
        status.code(),
        tonic::Code::NotFound,
        "UpdateWorkflow as tenant-b: {status}"
    );

    let status = grpc
        .delete_workflow(grpc_request(
            proto::DeleteWorkflowRequest {
                workflow_id: wf.clone(),
            },
            B,
        ))
        .await
        .expect_err("tenant-b deletes tenant-a's workflow");
    assert_eq!(
        status.code(),
        tonic::Code::NotFound,
        "DeleteWorkflow as tenant-b: {status}"
    );

    let kept = gw
        .ok(Method::GET, &format!("/v1/workflows/{wf}"), A, None)
        .await;
    assert_eq!(
        kept["name"], "wf-a",
        "tenant-a's workflow is unchanged: {kept}"
    );

    let created = grpc
        .create_workflow(grpc_request(
            proto::CreateWorkflowRequest {
                workflow: Some(proto_workflow("", "wf-b-grpc", &spec_b)),
            },
            B,
        ))
        .await
        .expect("tenant-b creates a workflow on its own spec");
    let created_id = created.into_inner().workflow_id;
    assert!(
        gw.workflow_names(B)
            .await
            .contains(&"wf-b-grpc".to_string()),
        "tenant-b lists the workflow it created"
    );
    assert!(
        !gw.workflow_names(A)
            .await
            .contains(&"wf-b-grpc".to_string()),
        "a workflow tenant-b created over gRPC is global: tenant-a lists it ({created_id})"
    );

    let status = grpc
        .create_workflow(grpc_request(
            proto::CreateWorkflowRequest {
                workflow: Some(proto_workflow("", "wf-b-on-a", &spec_a)),
            },
            B,
        ))
        .await
        .expect_err("tenant-b builds a workflow on tenant-a's spec");
    assert_ne!(status.code(), tonic::Code::Ok);
}
