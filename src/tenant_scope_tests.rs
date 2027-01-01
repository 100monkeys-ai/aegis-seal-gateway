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
        Self::with(|_| {}).await
    }

    /// A gateway that reads credentials from the OpenBao at `addr`.
    async fn with_openbao(addr: String) -> Self {
        Self::with(|config| {
            config.openbao_addr = Some(addr);
            config.openbao_token = Some("openbao-test-token".to_string());
        })
        .await
    }

    async fn with(
        configure: impl FnOnce(&mut crate::infrastructure::config::GatewayConfig),
    ) -> Self {
        let dir = std::env::temp_dir().join(format!("gw-tenant-scope-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let url = format!("sqlite://{}", dir.join("gateway.db").display());
        let mut config = gateway_config_trusting_test_keys(&url);
        configure(&mut config);
        let (state, _jti) = build_state(config).await.expect("build state");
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
        "credential_path": {"StaticRef": {"key": name}},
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

/// A workflow names a value for every parameter in its operations' paths, and
/// for nothing else, or it does not register (aegis-architecture ITEM-360).
#[tokio::test]
async fn a_workflow_without_its_path_values_does_not_register() {
    let gw = Gateway::new().await;
    let mut body = spec_body("runs");
    body["inline_json"] = json!({"paths": {"/runs/{run_id}": {"get": {"operationId": "getX"}}}});
    let spec = gw.ok(Method::POST, "/v1/specs", A, Some(body)).await;
    let spec = spec["id"].as_str().expect("spec id");

    for (name, values) in [
        ("none", json!({})),
        ("another", json!({"runId": "{{input.run}}"})),
        ("one-more", json!({"run_id": "{{input.run}}", "page": "2"})),
    ] {
        let mut workflow = workflow_body(name, spec);
        workflow["steps"][0]["path_parameters"] = values;
        let (status, answer) = gw
            .call(Method::POST, "/v1/workflows", A, Some(workflow))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}: {answer}");
    }

    let mut workflow = workflow_body("filled", spec);
    workflow["steps"][0]["path_parameters"] = json!({"run_id": "{{input.run}}"});
    gw.ok(Method::POST, "/v1/workflows", A, Some(workflow))
        .await;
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

/// An operator token as a consumer holds it: bound to `tenant`, and no
/// service account, so it may act for its own tenant only (ADR-100).
fn consumer_bearer(tenant: &str) -> String {
    let claims = json!({
        "iss": TRUSTED_ISSUER,
        "aud": ACCEPTED_AUDIENCE,
        "exp": now() + 3600,
        "iat": now(),
        "sub": "consumer-user-id",
        "azp": "zaru-client",
        "preferred_username": "consumer-user",
        "aegis_role": "aegis:operator",
        "tenant_id": tenant,
    });
    format!("Bearer {}", sign_rs256(trusted_key(), &claims))
}

fn explore_request(
    spec_id: &str,
    tenant_id: &str,
    authorization: String,
) -> tonic::Request<proto::ExploreApiRequest> {
    let mut request = tonic::Request::new(proto::ExploreApiRequest {
        execution_id: "exec-item-89".to_string(),
        api_spec_id: spec_id.to_string(),
        operation_id: "getX".to_string(),
        parameters_json: "{}".to_string(),
        tenant_id: tenant_id.to_string(),
        ..Default::default()
    });
    request
        .metadata_mut()
        .insert("authorization", authorization.parse().expect("metadata"));
    request
}

/// ITEM-89: gRPC `ExploreApi` reads a spec, and resolves its credential,
/// only in the tenant its caller acts for. Another tenant's spec is answered
/// as absent, never called with that tenant's credentials; a consumer naming
/// another tenant is refused as `InvokeCli` refuses it. The spec's owner
/// passes the scope (and stops at its stored credential, which this gateway
/// has no OpenBao to read from).
#[tokio::test]
async fn grpc_explore_api_reaches_only_the_callers_tenants_spec() {
    use crate::presentation::grpc::proto::gateway_invocation_service_server::GatewayInvocationService;
    let gw = Gateway::new().await;
    let grpc = gw.grpc();
    let spec_a = gw.spec("spec-a", A).await;

    for (who, tenant_id, authorization) in [
        ("a tenant-b consumer", "", consumer_bearer("tenant-b")),
        (
            "a tenant-b consumer naming tenant-b",
            "tenant-b",
            consumer_bearer("tenant-b"),
        ),
        (
            "the orchestrator acting for tenant-b",
            "tenant-b",
            bearer(SYSTEM),
        ),
        ("an operator bound to tenant-b", "", bearer(B)),
    ] {
        let status = grpc
            .explore_api(explore_request(&spec_a, tenant_id, authorization))
            .await
            .expect_err("tenant-a's spec explored from tenant-b");
        assert_eq!(
            status.code(),
            tonic::Code::NotFound,
            "ExploreApi on tenant-a's spec as {who}: {status}"
        );
    }

    let status = grpc
        .explore_api(explore_request(
            &spec_a,
            "tenant-a",
            consumer_bearer("tenant-b"),
        ))
        .await
        .expect_err("a tenant-b consumer acts for tenant-a");
    assert_eq!(
        status.code(),
        tonic::Code::PermissionDenied,
        "ExploreApi as a tenant-b consumer naming tenant-a: {status}"
    );

    for (who, tenant_id, authorization) in [
        ("a tenant-a consumer", "", consumer_bearer("tenant-a")),
        (
            "the orchestrator acting for tenant-a",
            "tenant-a",
            bearer(SYSTEM),
        ),
    ] {
        let status = grpc
            .explore_api(explore_request(&spec_a, tenant_id, authorization))
            .await
            .expect_err("no OpenBao for the stored credential");
        assert_ne!(
            status.code(),
            tonic::Code::NotFound,
            "ExploreApi on tenant-a's spec as {who} must reach it: {status}"
        );
        assert_ne!(
            status.code(),
            tonic::Code::PermissionDenied,
            "ExploreApi on tenant-a's spec as {who} must reach it: {status}"
        );
    }
}

/// ITEM-89: `POST /v1/explorer` reads a spec only in its caller's tenant:
/// another tenant's spec answers 404, as one that does not exist would.
#[tokio::test]
async fn http_explorer_reaches_only_the_callers_tenants_spec() {
    let gw = Gateway::new().await;
    let spec_a = gw.spec("spec-a", A).await;
    let body = json!({
        "execution_id": "exec-item-89",
        "api_spec_id": spec_a,
        "operation_id": "getX",
        "parameters": {},
        "fields": [],
        "include_hateoas_hints": false,
    });

    let (status, value) = gw
        .call(Method::POST, "/v1/explorer", B, Some(body.clone()))
        .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "POST /v1/explorer on tenant-a's spec as tenant-b: {value}"
    );

    let (status, value) = gw.call(Method::POST, "/v1/explorer", A, Some(body)).await;
    assert_ne!(
        status,
        StatusCode::NOT_FOUND,
        "POST /v1/explorer on its own spec as tenant-a must reach it: {value}"
    );
}

/// A stand-in OpenBao that records the path of each request and answers a
/// child token and a credential to any; its base URL and the paths.
async fn recording_openbao() -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    let paths = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = paths.clone();
    let router = Router::new().fallback(move |uri: axum::http::Uri| {
        let seen = seen.clone();
        async move {
            seen.lock().expect("paths").push(uri.path().to_string());
            axum::Json(json!({
                "auth": {"client_token": "child-token"},
                "data": {"data": {"token": "a-token"}},
            }))
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (format!("http://{addr}"), paths)
}

fn explorer_body(spec_id: &str) -> Value {
    json!({
        "execution_id": "exec-item-1526",
        "api_spec_id": spec_id,
        "operation_id": "getX",
        "parameters": {},
        "fields": [],
        "include_hateoas_hints": false,
    })
}

/// zaru ITEM-1526: a static credential is read under the prefix of the tenant
/// that registered it, whatever its key names, and a global registration's
/// under its own key. Each is called by its owner: the explorer reaches no
/// other's.
#[tokio::test]
async fn a_tenants_static_credential_is_read_under_its_own_prefix() {
    let (openbao, paths) = recording_openbao().await;
    let gw = Gateway::with_openbao(openbao).await;
    for (owner, key, read) in [
        (A, "team/api", "/v1/secret/data/tenant-tenant-a/team/api"),
        (
            A,
            "tenant-tenant-b/api",
            "/v1/secret/data/tenant-tenant-a/tenant-tenant-b/api",
        ),
        (SYSTEM, "shared/api", "/v1/secret/data/shared/api"),
    ] {
        let mut spec = spec_body(&format!("static-{}", key.replace('/', "-")));
        spec["credential_path"] = json!({"StaticRef": {"key": key}});
        let registered = gw.ok(Method::POST, "/v1/specs", owner, Some(spec)).await;
        let id = registered["id"].as_str().expect("spec id");
        paths.lock().expect("paths").clear();
        // The API itself is not there to answer; the credential is read first.
        let _ = gw
            .call(Method::POST, "/v1/explorer", owner, Some(explorer_body(id)))
            .await;
        assert_eq!(*paths.lock().expect("paths"), [read], "{owner:?} {key}");
    }
}

/// A global API carries the platform's credential, so a tenant's call to it
/// answers 404 and OpenBao is asked for nothing.
#[tokio::test]
async fn a_tenants_call_reads_no_credential_of_a_global_api() {
    let (openbao, paths) = recording_openbao().await;
    let gw = Gateway::with_openbao(openbao).await;
    let id = gw.spec("shared", SYSTEM).await;
    let (status, value) = gw
        .call(Method::POST, "/v1/explorer", A, Some(explorer_body(&id)))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{value}");
    let asked = paths.lock().expect("paths").clone();
    assert!(asked.is_empty(), "{asked:?}");
}

/// A workspace's own API never acts with a person's credential (AEGIS
/// ADR-157, Update of 2026-12-30, R4), so one stored that way is refused. One
/// stored for everybody is reached with its caller's.
#[tokio::test]
async fn a_tenants_api_does_not_register_with_a_persons_credential() {
    let gw = Gateway::new().await;
    for path in [
        json!({"UserBound": {"provider": "forge"}}),
        json!({"HumanDelegated": {"target_service": "forge"}}),
        json!({"Auto": {
            "system_jit_openbao_engine_path": "aws",
            "system_jit_role": "r",
            "target_service": "forge",
        }}),
    ] {
        let mut spec = spec_body("personal");
        spec["credential_path"] = path.clone();
        let (status, value) = gw.call(Method::POST, "/v1/specs", A, Some(spec)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {value}");
    }
    let listed = gw.ok(Method::GET, "/v1/specs", A, None).await;
    assert!(names(&listed).is_empty(), "{listed}");

    let mut spec = spec_body("shared");
    spec["credential_path"] = json!({"UserBound": {"provider": "forge"}});
    gw.ok(Method::POST, "/v1/specs", SYSTEM, Some(spec)).await;
}

/// Not said whose registration a call serves, it is a workspace's; and a
/// person's connection rides no plaintext channel.
#[tokio::test]
async fn a_grpc_api_call_is_a_workspaces_unless_it_says_otherwise() {
    use crate::presentation::grpc::proto::gateway_invocation_service_server::GatewayInvocationService;
    let gw = Gateway::new().await;
    let mut spec = spec_body("shared");
    spec["credential_path"] = json!({"UserBound": {"provider": "forge"}});
    let registered = gw.ok(Method::POST, "/v1/specs", SYSTEM, Some(spec)).await;
    let request = |owner: proto::RegistrationOwner| proto::CallApiOperationRequest {
        execution_id: "exec-item-522".to_string(),
        tenant_id: "tenant-a".to_string(),
        api_spec_id: registered["id"].as_str().expect("spec id").to_string(),
        operation_id: "getX".to_string(),
        parameters_json: "{}".to_string(),
        registration_owner: owner as i32,
        ..Default::default()
    };
    let code_of = |status: &tonic::Status| {
        let code = status
            .metadata()
            .get(crate::infrastructure::errors::REFUSAL_CODE_METADATA);
        code.expect("a code").to_str().expect("text").to_string()
    };
    for (owner, code) in [
        (proto::RegistrationOwner::Unspecified, "NOT_FOUND"),
        (proto::RegistrationOwner::Workspace, "NOT_FOUND"),
        (
            proto::RegistrationOwner::Platform,
            "CREDENTIAL_BINDING_REQUIRED",
        ),
    ] {
        let status = gw
            .grpc()
            .call_api_operation(grpc_request(request(owner), SYSTEM))
            .await
            .expect_err("no connection is handed");
        assert_eq!(code_of(&status), code, "{owner:?}");
    }

    let mut handed = request(proto::RegistrationOwner::Platform);
    handed.credential = Some(proto::ProviderCredential {
        provider: "forge".to_string(),
        credential: Some(proto::ResolvedCredential {
            kind: proto::CredentialKind::BearerToken as i32,
            value: "made-for-this-test".to_string(),
        }),
    });
    let status = gw
        .grpc()
        .call_api_operation(grpc_request(handed, SYSTEM))
        .await
        .expect_err("this call did not arrive over TLS");
    assert_eq!(code_of(&status), "CREDENTIAL_CHANNEL_NOT_CONFIDENTIAL");
}

/// Credential paths that leave the place they are read from, or carry what a
/// URL reads as its own syntax.
fn climbing_credential_paths() -> Vec<Value> {
    let mut paths = Vec::new();
    for path in [
        "../tenant-tenant-b/api",
        "team/../../tenant-tenant-b/api",
        "team/..",
        "./team",
        "team//api",
        "%2e%2e/tenant-tenant-b/api",
        "team/api?version=1",
        "team/api#x",
        "team\\..\\api",
        "",
    ] {
        paths.push(json!({"StaticRef": {"key": path}}));
        paths.push(json!({"SystemJit": {"openbao_engine_path": path, "role": "r"}}));
        paths.push(json!({"SystemJit": {"openbao_engine_path": "aws", "role": path}}));
        paths.push(json!({"Auto": {
            "system_jit_openbao_engine_path": path,
            "system_jit_role": "r",
            "target_service": "t",
        }}));
    }
    paths
}

/// zaru ITEM-1526: a credential path that climbs does not register, on a spec
/// or on a CLI tool.
#[tokio::test]
async fn a_climbing_credential_path_does_not_register() {
    let gw = Gateway::new().await;
    for path in climbing_credential_paths() {
        let mut spec = spec_body("climbing");
        spec["credential_path"] = path.clone();
        let (status, value) = gw.call(Method::POST, "/v1/specs", A, Some(spec)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "spec {path}: {value}");

        let mut tool = cli_tool_body("climbing", "example/tool:1");
        tool["registry_credential_path"] = path.clone();
        let (status, value) = gw.call(Method::POST, "/v1/cli-tools", A, Some(tool)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "cli tool {path}: {value}");
    }
}

/// zaru ITEM-1526: one stored before it was checked is refused when it is
/// used, and OpenBao is asked for nothing.
#[tokio::test]
async fn a_stored_climbing_credential_path_is_refused_before_openbao_is_asked() {
    let (openbao, paths) = recording_openbao().await;
    let gw = Gateway::with_openbao(openbao).await;
    let id = gw.spec("stored", A).await;
    let stored = gw
        .state
        .specs
        .find_by_id(crate::domain::ApiSpecId(id.parse().expect("uuid")))
        .await
        .expect("read")
        .expect("registered");
    for path in climbing_credential_paths() {
        let mut spec = stored.clone();
        spec.credential_path = serde_json::from_value(path.clone()).expect("credential path");
        gw.state.specs.save(spec).await.expect("stored");
        let (status, value) = gw
            .call(Method::POST, "/v1/explorer", A, Some(explorer_body(&id)))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {value}");
        let asked = paths.lock().expect("paths").clone();
        assert!(asked.is_empty(), "{path}: {asked:?}");
    }
}

/// An API is registered with an https address only (seal ADR-0002 D4). The
/// refusal says so and does not repeat the address.
#[tokio::test]
async fn an_api_whose_address_is_not_https_does_not_register() {
    let gw = Gateway::new().await;
    for address in [
        "http://plain.example.test/v1?key=in-the-query",
        "ftp://plain.example.test/v1?key=in-the-query",
        "plain.example.test/v1?key=in-the-query",
    ] {
        let mut spec = spec_body("plain");
        spec["base_url"] = json!(address);
        let (status, value) = gw.call(Method::POST, "/v1/specs", A, Some(spec)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{address}: {value}");
        let said = value["error"].as_str().expect("a sentence");
        assert!(said.contains("https"), "{said}");
        assert!(!said.contains("in-the-query"), "{said}");
    }
    let listed = gw.ok(Method::GET, "/v1/specs", A, None).await;
    assert!(names(&listed).is_empty(), "{listed}");
}

/// One stored before that rule is refused at its next use, by the explorer and
/// by a tool built on it, before its credential is read. The person reads which
/// API it is and what to change. Registering it again while it is still there
/// is refused too, instead of answering the old registration as the new one.
#[tokio::test]
async fn a_stored_api_that_is_not_https_is_refused_before_its_credential_is_read() {
    use crate::presentation::grpc::proto::gateway_invocation_service_server::GatewayInvocationService;
    let (openbao, paths) = recording_openbao().await;
    let gw = Gateway::with_openbao(openbao).await;
    let mut body = spec_body("weather");
    body["credential_path"] = json!({"StaticRef": {"key": "team/api"}});
    let registered = gw
        .ok(Method::POST, "/v1/specs", A, Some(body.clone()))
        .await;
    let id = registered["id"].as_str().expect("spec id").to_string();
    gw.workflow("weather-today", &id, A).await;
    let mut stored = gw
        .state
        .specs
        .find_by_id(crate::domain::ApiSpecId(id.parse().expect("uuid")))
        .await
        .expect("read")
        .expect("registered");
    stored.base_url = "http://plain.example.test/v1?key=in-the-query".to_string();
    gw.state.specs.save(stored).await.expect("stored");

    let (explored, value) = gw
        .call(Method::POST, "/v1/explorer", A, Some(explorer_body(&id)))
        .await;
    let invoked = gw
        .grpc()
        .invoke_workflow(grpc_request(
            proto::InvokeWorkflowRequest {
                execution_id: "exec-plain".to_string(),
                workflow_name: "weather-today".to_string(),
                input_json: "{}".to_string(),
                tenant_id: "tenant-a".to_string(),
                ..Default::default()
            },
            SYSTEM,
        ))
        .await
        .expect_err("the tool's API has no https address");
    let (again, conflict) = gw.call(Method::POST, "/v1/specs", A, Some(body)).await;

    assert_eq!(explored, StatusCode::SERVICE_UNAVAILABLE, "{value}");
    assert_eq!(invoked.code(), tonic::Code::Unavailable, "{invoked}");
    assert_eq!(
        invoked
            .metadata()
            .get(crate::infrastructure::errors::REFUSAL_CODE_METADATA)
            .and_then(|code| code.to_str().ok()),
        Some("SERVICE_UNAVAILABLE"),
        "the orchestrator relays the sentence only with its code"
    );
    assert_eq!(again, StatusCode::CONFLICT, "{conflict}");
    for said in [
        value["error"].as_str().expect("a sentence"),
        invoked.message(),
        conflict["error"].as_str().expect("a sentence"),
    ] {
        assert!(said.contains("'weather'"), "{said}");
        assert!(said.contains("https"), "{said}");
        assert!(!said.contains("in-the-query"), "{said}");
    }
    let asked = paths.lock().expect("paths").clone();
    assert!(asked.is_empty(), "the credential was read: {asked:?}");
}

/// Every deletion of a registration is audited, as its registration is,
/// with the name it had and the tenant it belonged to, over HTTP and over
/// gRPC (DEC-84 clause 5: "only admins create or delete them directly,
/// with deletions audited"; aegis-architecture ITEM-94).
/// A person's operator token with `role`, bound to `tenant` when one is
/// given: no service account, so it delegates nothing.
fn person_bearer(role: &str, tenant: Option<&str>) -> String {
    let mut claims = json!({
        "iss": TRUSTED_ISSUER,
        "aud": ACCEPTED_AUDIENCE,
        "exp": now() + 3600,
        "iat": now(),
        "sub": "person-user-id",
        "preferred_username": "a-person",
        "aegis_role": role,
    });
    if let Some(tenant) = tenant {
        claims["tenant_id"] = json!(tenant);
    }
    format!("Bearer {}", sign_rs256(trusted_key(), &claims))
}

/// The status of one request made with `authorization`.
async fn status_as(
    gw: &Gateway,
    authorization: &str,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> StatusCode {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", authorization)
        .header("content-type", "application/json")
        .body(match body {
            Some(body) => Body::from(body.to_string()),
            None => Body::empty(),
        })
        .expect("request");
    gw.app
        .clone()
        .oneshot(request)
        .await
        .expect("oneshot")
        .status()
}

/// aegis-architecture ITEM-94 (DEC-84 clause 5, "only admins create or
/// delete them directly"; the coordinator's W73b ruling by the ITEM-56
/// precedent, `operator_delegating_clients`). Only an `aegis:admin` bound to
/// no tenant, or the delegating orchestrator service account, creates or
/// deletes a registration. Everyone else gets 403 and changes nothing: a
/// tenant's own operator or admin token, or a person's operator token.
/// Red first: on trunk every operator role creates and deletes.
#[tokio::test]
async fn only_an_unbound_admin_or_the_orchestrator_creates_or_deletes_a_registration() {
    let gw = Gateway::new().await;
    let kept = gw.spec("kept-spec", A).await;
    for (who, authorization) in [
        ("a tenant-a operator", person_bearer("aegis:operator", A)),
        ("a tenant-a admin", person_bearer("aegis:admin", A)),
        (
            "an unbound person operator",
            person_bearer("aegis:operator", SYSTEM),
        ),
    ] {
        assert_eq!(
            status_as(
                &gw,
                &authorization,
                Method::POST,
                "/v1/specs",
                Some(spec_body("refused-spec"))
            )
            .await,
            StatusCode::FORBIDDEN,
            "{who} registered a spec"
        );
        assert_eq!(
            status_as(
                &gw,
                &authorization,
                Method::POST,
                "/v1/cli-tools",
                Some(cli_tool_body("refused-tool", "example/refused:1")),
            )
            .await,
            StatusCode::FORBIDDEN,
            "{who} registered a CLI tool"
        );
        assert_eq!(
            status_as(
                &gw,
                &authorization,
                Method::DELETE,
                &format!("/v1/specs/{kept}"),
                None
            )
            .await,
            StatusCode::FORBIDDEN,
            "{who} deleted a spec"
        );
    }
    assert_eq!(
        status_as(
            &gw,
            &person_bearer("aegis:admin", SYSTEM),
            Method::POST,
            "/v1/specs",
            Some(spec_body("admin-spec")),
        )
        .await,
        StatusCode::OK,
        "an admin bound to no tenant registers"
    );
    assert!(
        !gw.spec("orchestrator-spec", A).await.is_empty(),
        "the delegating orchestrator registers for its tenant"
    );
}

/// aegis-architecture ITEM-94, the rest of the registrar rule (DEC-84 clause
/// 5; W73b ruling 4, the ITEM-56 precedent): a workflow's registration and
/// deletion, over HTTP and over gRPC, and a CLI tool's deletion are refused
/// to every caller but an `aegis:admin` bound to no tenant and the delegating
/// orchestrator (403, or PermissionDenied), and change nothing. Red first: on
/// trunk every operator role does all of them.
#[tokio::test]
async fn the_registrar_rule_covers_workflows_and_tool_deletion_over_http_and_grpc() {
    let gw = Gateway::new().await;
    let spec = gw.spec("rule-spec", A).await;
    let wf = gw.workflow("rule-wf", &spec, A).await;
    gw.ok(
        Method::POST,
        "/v1/cli-tools",
        A,
        Some(cli_tool_body("rule-tool", "example/rule:1")),
    )
    .await;
    let grpc = gw.grpc();
    for (who, authorization) in [
        ("a tenant-a operator", person_bearer("aegis:operator", A)),
        ("a tenant-a admin", person_bearer("aegis:admin", A)),
        (
            "an unbound person operator",
            person_bearer("aegis:operator", SYSTEM),
        ),
    ] {
        assert_eq!(
            status_as(
                &gw,
                &authorization,
                Method::POST,
                "/v1/workflows",
                Some(workflow_body("refused-wf", &spec)),
            )
            .await,
            StatusCode::FORBIDDEN,
            "{who} registered a workflow"
        );
        assert_eq!(
            status_as(
                &gw,
                &authorization,
                Method::DELETE,
                &format!("/v1/workflows/{wf}"),
                None,
            )
            .await,
            StatusCode::FORBIDDEN,
            "{who} deleted a workflow"
        );
        assert_eq!(
            status_as(
                &gw,
                &authorization,
                Method::DELETE,
                "/v1/cli-tools/rule-tool",
                None,
            )
            .await,
            StatusCode::FORBIDDEN,
            "{who} deleted a CLI tool"
        );

        let mut create = tonic::Request::new(proto::CreateWorkflowRequest {
            workflow: Some(proto_workflow("", "refused-grpc-wf", &spec)),
        });
        create
            .metadata_mut()
            .insert("authorization", authorization.parse().expect("metadata"));
        let status = grpc
            .create_workflow(create)
            .await
            .expect_err("a workflow created over gRPC by a non-registrar");
        assert_eq!(
            status.code(),
            tonic::Code::PermissionDenied,
            "{who} created a workflow over gRPC: {status}"
        );

        let mut delete = tonic::Request::new(proto::DeleteWorkflowRequest {
            workflow_id: wf.clone(),
        });
        delete
            .metadata_mut()
            .insert("authorization", authorization.parse().expect("metadata"));
        let status = grpc
            .delete_workflow(delete)
            .await
            .expect_err("a workflow deleted over gRPC by a non-registrar");
        assert_eq!(
            status.code(),
            tonic::Code::PermissionDenied,
            "{who} deleted a workflow over gRPC: {status}"
        );
    }

    let names = gw.workflow_names(A).await;
    assert!(
        names.contains(&"rule-wf".to_string()),
        "the workflow was kept: {names:?}"
    );
    assert!(
        !names
            .iter()
            .any(|name| name == "refused-wf" || name == "refused-grpc-wf"),
        "a refused registration was stored: {names:?}"
    );
    gw.ok(Method::DELETE, "/v1/cli-tools/rule-tool", A, None)
        .await;
}

#[tokio::test]
async fn every_deletion_is_audited() {
    let gw = Gateway::new().await;
    let spec = gw.spec("spec-gone", A).await;
    let wf = gw.workflow("wf-gone", &spec, A).await;
    let wf_grpc = gw.workflow("wf-gone-grpc", &spec, A).await;
    gw.ok(
        Method::POST,
        "/v1/cli-tools",
        A,
        Some(cli_tool_body("cli-gone", "alpine:a")),
    )
    .await;

    gw.ok(Method::DELETE, &format!("/v1/workflows/{wf}"), A, None)
        .await;
    gw.grpc()
        .delete_workflow(grpc_request(
            proto::DeleteWorkflowRequest {
                workflow_id: wf_grpc.clone(),
            },
            A,
        ))
        .await
        .expect("tenant-a deletes its workflow over gRPC");
    gw.ok(Method::DELETE, "/v1/cli-tools/cli-gone", A, None)
        .await;
    gw.ok(Method::DELETE, &format!("/v1/specs/{spec}"), A, None)
        .await;

    let url = format!("sqlite://{}", gw.dir.join("gateway.db").display());
    let pool = sqlx::SqlitePool::connect(&url)
        .await
        .expect("open audit db");
    let rows = sqlx::query_as::<_, (String, String)>(
        "SELECT event_type, payload FROM gateway_events ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .expect("read audit rows");
    let audited = |event_type: &str, name: &str| {
        rows.iter().any(|(kind, payload)| {
            let payload: Value = serde_json::from_str(payload).unwrap_or(Value::Null);
            let event = &payload[event_type];
            kind == event_type && event["name"] == name && event["tenant_id"] == "tenant-a"
        })
    };
    for (event_type, name) in [
        ("WorkflowDeleted", "wf-gone"),
        ("WorkflowDeleted", "wf-gone-grpc"),
        ("CliToolDeleted", "cli-gone"),
        ("ApiSpecDeleted", "spec-gone"),
    ] {
        assert!(
            audited(event_type, name),
            "the deletion of {name} wrote no {event_type} event: {rows:?}"
        );
    }
}
