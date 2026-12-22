//! Every tenant names its registrations in its own namespace.
//!
//! A spec, workflow, CLI tool or security context name is unique within one
//! tenant, and among the global registrations (no tenant): never across
//! tenants. So a name another tenant holds is free to take, and registering
//! it reveals nothing about the other tenant (no 409) and changes nothing of
//! theirs.
//!
//! A name resolves, for a caller acting for a tenant, to that tenant's own
//! registration, else to the global one; for the system (no tenant), to the
//! global one only. A tenant cannot register a name a global registration
//! holds (403, the tenant-scope rule), so a tenant's own row stands beside a
//! global of the same name only when the system operator registered the
//! global after the tenant took the name: that tenant keeps resolving to its
//! own.

use super::*;
use crate::infrastructure::errors::GatewayError;
use crate::infrastructure::test_tokens::{
    gateway_config_trusting_test_keys, now, sign_rs256, trusted_key, ACCEPTED_AUDIENCE,
    TRUSTED_ISSUER,
};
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
        let dir = std::env::temp_dir().join(format!("gw-name-ns-{}", uuid::Uuid::new_v4()));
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

    /// The entries of `path`'s list, as `tenant` sees it, whose name is `name`.
    async fn listed(&self, path: &str, tenant: Option<&str>, name: &str) -> Vec<Value> {
        let list = self.ok(Method::GET, path, tenant, None).await;
        list.as_array()
            .expect("a list")
            .iter()
            .filter(|item| item["name"] == name)
            .cloned()
            .collect()
    }
}

fn spec_body(name: &str, host: &str) -> Value {
    json!({
        "name": name,
        "base_url": format!("https://{host}.example.test"),
        "source_url": format!("https://{host}.example.test/openapi.json"),
        "inline_json": {"paths": {"/x": {"get": {"operationId": "getX"}}}},
        "credential_path": {"HumanDelegated": {"target_service": host}},
    })
}

fn workflow_body(name: &str, spec_id: &str, description: &str) -> Value {
    json!({
        "name": name,
        "description": description,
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

#[tokio::test]
async fn two_tenants_each_hold_a_cli_tool_of_the_same_name() {
    let gw = Gateway::new().await;
    gw.ok(
        Method::POST,
        "/v1/cli-tools",
        A,
        Some(cli_tool_body("deploy", "alpine:a")),
    )
    .await;
    let (status, body) = gw
        .call(
            Method::POST,
            "/v1/cli-tools",
            B,
            Some(cli_tool_body("deploy", "alpine:b")),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "tenant-b registering a name tenant-a also uses: {body}"
    );

    let a = gw.listed("/v1/cli-tools", A, "deploy").await;
    let b = gw.listed("/v1/cli-tools", B, "deploy").await;
    assert_eq!(a.len(), 1, "tenant-a sees one 'deploy': {a:?}");
    assert_eq!(b.len(), 1, "tenant-b sees one 'deploy': {b:?}");
    assert_eq!(a[0]["docker_image"], "alpine:a");
    assert_eq!(b[0]["docker_image"], "alpine:b");

    gw.ok(Method::DELETE, "/v1/cli-tools/deploy", B, None).await;
    assert!(
        gw.listed("/v1/cli-tools", B, "deploy").await.is_empty(),
        "tenant-b's tool is gone"
    );
    let a = gw.listed("/v1/cli-tools", A, "deploy").await;
    assert_eq!(a.len(), 1, "tenant-b's delete left tenant-a's tool: {a:?}");
    assert_eq!(a[0]["docker_image"], "alpine:a");
}

#[tokio::test]
async fn two_tenants_each_hold_a_security_context_of_the_same_name() {
    let gw = Gateway::new().await;
    gw.ok(
        Method::POST,
        "/v1/security-contexts",
        A,
        Some(context_body("ci", "a's")),
    )
    .await;
    gw.ok(
        Method::POST,
        "/v1/security-contexts",
        B,
        Some(context_body("ci", "b's")),
    )
    .await;

    let a = gw
        .ok(Method::GET, "/v1/security-contexts/ci", A, None)
        .await;
    let b = gw
        .ok(Method::GET, "/v1/security-contexts/ci", B, None)
        .await;
    assert_eq!(a["description"], "a's", "tenant-a reads its own: {a}");
    assert_eq!(b["description"], "b's", "tenant-b reads its own: {b}");
    assert_eq!(gw.listed("/v1/security-contexts", A, "ci").await.len(), 1);
    assert_eq!(gw.listed("/v1/security-contexts", B, "ci").await.len(), 1);
}

#[tokio::test]
async fn two_tenants_each_hold_a_spec_and_a_workflow_of_the_same_name() {
    let gw = Gateway::new().await;
    let spec_a = gw
        .ok(
            Method::POST,
            "/v1/specs",
            A,
            Some(spec_body("billing", "a")),
        )
        .await["id"]
        .as_str()
        .expect("id")
        .to_string();
    let (status, body) = gw
        .call(
            Method::POST,
            "/v1/specs",
            B,
            Some(spec_body("billing", "b")),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "tenant-b's spec 'billing': {body}");
    let spec_b = body["id"].as_str().expect("id").to_string();
    assert_ne!(spec_a, spec_b);

    gw.ok(
        Method::POST,
        "/v1/workflows",
        A,
        Some(workflow_body("charge", &spec_a, "a's")),
    )
    .await;
    let (status, body) = gw
        .call(
            Method::POST,
            "/v1/workflows",
            B,
            Some(workflow_body("charge", &spec_b, "b's")),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "tenant-b's workflow 'charge': {body}"
    );

    for (tenant, description) in [(A, "a's"), (B, "b's")] {
        let specs = gw.listed("/v1/specs", tenant, "billing").await;
        assert_eq!(specs.len(), 1, "{tenant:?} sees one 'billing': {specs:?}");
        let workflows = gw.listed("/v1/workflows", tenant, "charge").await;
        assert_eq!(
            workflows.len(),
            1,
            "{tenant:?} sees one 'charge': {workflows:?}"
        );
        assert_eq!(workflows[0]["description"], description);
    }
}

/// Within one namespace a name is still unique, and a second registration
/// under it is answered as taken (409), never as a database failure.
#[tokio::test]
async fn a_name_is_unique_within_its_own_tenant() {
    let gw = Gateway::new().await;
    let spec = gw
        .ok(
            Method::POST,
            "/v1/specs",
            A,
            Some(spec_body("billing", "a1")),
        )
        .await["id"]
        .as_str()
        .expect("id")
        .to_string();
    let (status, body) = gw
        .call(
            Method::POST,
            "/v1/specs",
            A,
            Some(spec_body("billing", "a2")),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "a second spec 'billing' in tenant-a: {body}"
    );

    gw.ok(
        Method::POST,
        "/v1/workflows",
        A,
        Some(workflow_body("charge", &spec, "first")),
    )
    .await;
    let (status, body) = gw
        .call(
            Method::POST,
            "/v1/workflows",
            A,
            Some(workflow_body("charge", &spec, "second")),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "a second workflow 'charge' in tenant-a: {body}"
    );
}

/// The system operator's namespace is never blocked by a tenant's: a global
/// registration may take a name a tenant already uses, and that tenant keeps
/// its own, in its list and by name.
#[tokio::test]
async fn a_global_may_take_a_name_a_tenant_uses_and_the_tenant_keeps_its_own() {
    let gw = Gateway::new().await;
    gw.ok(
        Method::POST,
        "/v1/cli-tools",
        A,
        Some(cli_tool_body("lint", "alpine:a")),
    )
    .await;
    let (status, body) = gw
        .call(
            Method::POST,
            "/v1/cli-tools",
            SYSTEM,
            Some(cli_tool_body("lint", "alpine:sys")),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "a global 'lint' beside tenant-a's: {body}"
    );

    let a = gw.listed("/v1/cli-tools", A, "lint").await;
    assert_eq!(a.len(), 1, "tenant-a sees its own 'lint' only: {a:?}");
    assert_eq!(a[0]["docker_image"], "alpine:a");
    let b = gw.listed("/v1/cli-tools", B, "lint").await;
    assert_eq!(b.len(), 1, "tenant-b sees the global 'lint': {b:?}");
    assert_eq!(b[0]["docker_image"], "alpine:sys");
    let system = gw.listed("/v1/cli-tools", SYSTEM, "lint").await;
    assert_eq!(system.len(), 1, "the system sees the global: {system:?}");
    assert_eq!(system[0]["docker_image"], "alpine:sys");

    gw.ok(
        Method::POST,
        "/v1/security-contexts",
        A,
        Some(context_body("audit", "a's")),
    )
    .await;
    gw.ok(
        Method::POST,
        "/v1/security-contexts",
        SYSTEM,
        Some(context_body("audit", "global")),
    )
    .await;
    let a = gw
        .ok(Method::GET, "/v1/security-contexts/audit", A, None)
        .await;
    assert_eq!(a["description"], "a's", "tenant-a resolves its own: {a}");
    let b = gw
        .ok(Method::GET, "/v1/security-contexts/audit", B, None)
        .await;
    assert_eq!(
        b["description"], "global",
        "tenant-b resolves the global: {b}"
    );
}

/// A system-internal invocation resolves names among the global
/// registrations only: a tenant's workflow is never reached from it.
#[tokio::test]
async fn an_internal_invocation_does_not_reach_a_tenants_workflow() {
    let gw = Gateway::new().await;
    let spec = gw
        .ok(Method::POST, "/v1/specs", A, Some(spec_body("svc", "a")))
        .await["id"]
        .as_str()
        .expect("id")
        .to_string();
    gw.ok(
        Method::POST,
        "/v1/workflows",
        A,
        Some(workflow_body("wf-a", &spec, "a's")),
    )
    .await;

    let result = gw
        .state
        .invocation_service
        .invoke_internal(
            "exec-internal",
            "wf-a",
            json!({}),
            None,
            &crate::application::InternalCaller {
                tenant: None,
                verified_tenant: None,
                identity_kind: crate::infrastructure::auth::IdentityKind::ServiceAccount,
            },
            Default::default(),
        )
        .await;
    assert!(
        matches!(result, Err(GatewayError::NotFound(_))),
        "the internal path reached tenant-a's workflow: {result:?}"
    );
}

/// An operator token as the orchestrator's service account holds it: it may
/// act for the tenant a request names (ADR-100 delegation).
fn grpc_request<T>(message: T, authorization: &str) -> tonic::Request<T> {
    let mut request = tonic::Request::new(message);
    request
        .metadata_mut()
        .insert("authorization", authorization.parse().expect("metadata"));
    request
}

/// An operator token held by a person, not a service account, bound to
/// `tenant`: it acts for its own tenant only.
fn consumer_bearer(tenant: &str) -> String {
    let claims = json!({
        "iss": TRUSTED_ISSUER,
        "aud": ACCEPTED_AUDIENCE,
        "exp": now() + 3600,
        "iat": now(),
        "sub": "person-user-id",
        "preferred_username": "a-person",
        "aegis_role": "aegis:operator",
        "tenant_id": tenant,
    });
    format!("Bearer {}", sign_rs256(trusted_key(), &claims))
}

fn invoke_cli_request(tenant: &str) -> presentation::grpc::proto::InvokeCliRequest {
    presentation::grpc::proto::InvokeCliRequest {
        execution_id: "exec-grpc".to_string(),
        tool_name: "tool-a".to_string(),
        // Not an allowed subcommand: a call that reaches the tool is refused
        // by its gate before anything runs.
        subcommand: "not-allowed".to_string(),
        tenant_id: tenant.to_string(),
        ..Default::default()
    }
}

fn invoke_workflow_request(tenant: &str) -> presentation::grpc::proto::InvokeWorkflowRequest {
    presentation::grpc::proto::InvokeWorkflowRequest {
        execution_id: "exec-grpc".to_string(),
        workflow_name: "wf-a".to_string(),
        input_json: "{}".to_string(),
        tenant_id: tenant.to_string(),
        ..Default::default()
    }
}

fn is_not_found(status: &tonic::Status) -> bool {
    status.code() == tonic::Code::NotFound || status.message().to_lowercase().contains("not found")
}

#[tokio::test]
async fn a_grpc_cli_invocation_for_a_tenant_reaches_that_tenants_own_tool_only() {
    use presentation::grpc::proto::gateway_invocation_service_server::GatewayInvocationService;
    let gw = Gateway::new().await;
    gw.ok(
        Method::POST,
        "/v1/cli-tools",
        A,
        Some(cli_tool_body("tool-a", "example/a:1")),
    )
    .await;
    let service = presentation::grpc::GatewayGrpcService::new(gw.state.clone());

    let own = service
        .invoke_cli(grpc_request(
            invoke_cli_request("tenant-a"),
            &bearer(SYSTEM),
        ))
        .await
        .expect_err("the gate refuses the subcommand");
    assert!(
        !is_not_found(&own),
        "tenant-a's own CLI tool was not found over gRPC: {own:?}"
    );

    let other = service
        .invoke_cli(grpc_request(
            invoke_cli_request("tenant-b"),
            &bearer(SYSTEM),
        ))
        .await
        .expect_err("tenant-b holds no such tool");
    assert!(
        is_not_found(&other),
        "tenant-b reached tenant-a's CLI tool over gRPC: {other:?}"
    );
}

#[tokio::test]
async fn a_grpc_workflow_invocation_for_a_tenant_reaches_that_tenants_own_workflow_only() {
    use presentation::grpc::proto::gateway_invocation_service_server::GatewayInvocationService;
    let gw = Gateway::new().await;
    let spec = gw
        .ok(Method::POST, "/v1/specs", A, Some(spec_body("svc", "a")))
        .await["id"]
        .as_str()
        .expect("id")
        .to_string();
    gw.ok(
        Method::POST,
        "/v1/workflows",
        A,
        Some(workflow_body("wf-a", &spec, "a's")),
    )
    .await;
    let service = presentation::grpc::GatewayGrpcService::new(gw.state.clone());

    let own = service
        .invoke_workflow(grpc_request(
            invoke_workflow_request("tenant-a"),
            &bearer(SYSTEM),
        ))
        .await;
    if let Err(status) = &own {
        assert!(
            !is_not_found(status),
            "tenant-a's own workflow was not found over gRPC: {status:?}"
        );
    }

    let other = service
        .invoke_workflow(grpc_request(
            invoke_workflow_request("tenant-b"),
            &bearer(SYSTEM),
        ))
        .await
        .expect_err("tenant-b holds no such workflow");
    assert!(
        is_not_found(&other),
        "tenant-b reached tenant-a's workflow over gRPC: {other:?}"
    );
}

#[tokio::test]
async fn a_grpc_caller_bound_to_one_tenant_cannot_invoke_for_another() {
    use presentation::grpc::proto::gateway_invocation_service_server::GatewayInvocationService;
    let gw = Gateway::new().await;
    gw.ok(
        Method::POST,
        "/v1/cli-tools",
        A,
        Some(cli_tool_body("tool-a", "example/a:1")),
    )
    .await;
    let service = presentation::grpc::GatewayGrpcService::new(gw.state.clone());

    let cli = service
        .invoke_cli(grpc_request(
            invoke_cli_request("tenant-a"),
            &consumer_bearer("tenant-b"),
        ))
        .await
        .expect_err("a tenant-b caller may not act for tenant-a");
    assert_eq!(cli.code(), tonic::Code::PermissionDenied, "{cli:?}");

    let workflow = service
        .invoke_workflow(grpc_request(
            invoke_workflow_request("tenant-a"),
            &consumer_bearer("tenant-b"),
        ))
        .await
        .expect_err("a tenant-b caller may not act for tenant-a");
    assert_eq!(
        workflow.code(),
        tonic::Code::PermissionDenied,
        "{workflow:?}"
    );

    // Naming no tenant, the caller acts for its own: tenant-a's tool stays
    // out of reach.
    let own = service
        .invoke_cli(grpc_request(
            invoke_cli_request(""),
            &consumer_bearer("tenant-b"),
        ))
        .await
        .expect_err("tenant-b holds no such tool");
    assert!(is_not_found(&own), "{own:?}");
}

/// An operator token a service account other than the orchestrator's holds:
/// a client-credentials token of the realm's client `client`, bound to
/// `tenant` when one is given.
fn other_service_account_bearer(client: &str, tenant: Option<&str>) -> String {
    let mut claims = json!({
        "iss": TRUSTED_ISSUER,
        "aud": ACCEPTED_AUDIENCE,
        "exp": now() + 3600,
        "iat": now(),
        "sub": "another-service-account-user-id",
        "azp": client,
        "preferred_username": format!("service-account-{client}"),
        "aegis_role": "aegis:operator",
    });
    if let Some(tenant) = tenant {
        claims["tenant_id"] = json!(tenant);
    }
    format!("Bearer {}", sign_rs256(trusted_key(), &claims))
}

/// Only the orchestrator's client may act for the tenant a request names
/// (aegis-architecture ITEM-56, the interim before ADR-167 D3's act token):
/// any other service account the realm issues acts for its own tenant only,
/// whether its token names a tenant or none.
#[tokio::test]
async fn a_service_account_other_than_the_orchestrators_cannot_invoke_for_another_tenant() {
    use presentation::grpc::proto::gateway_invocation_service_server::GatewayInvocationService;
    let gw = Gateway::new().await;
    gw.ok(
        Method::POST,
        "/v1/cli-tools",
        A,
        Some(cli_tool_body("tool-a", "example/a:1")),
    )
    .await;
    let service = presentation::grpc::GatewayGrpcService::new(gw.state.clone());

    for own_tenant in [SYSTEM, B] {
        let token = other_service_account_bearer("some-other-client", own_tenant);
        let cli = service
            .invoke_cli(grpc_request(invoke_cli_request("tenant-a"), &token))
            .await
            .expect_err("another service account may not act for tenant-a");
        assert_eq!(
            cli.code(),
            tonic::Code::PermissionDenied,
            "a service account of tenant {own_tenant:?} invoked tenant-a's CLI tool: {cli:?}"
        );

        let workflow = service
            .invoke_workflow(grpc_request(invoke_workflow_request("tenant-a"), &token))
            .await
            .expect_err("another service account may not act for tenant-a");
        assert_eq!(
            workflow.code(),
            tonic::Code::PermissionDenied,
            "a service account of tenant {own_tenant:?} invoked as tenant-a: {workflow:?}"
        );
    }

    // The orchestrator's client still reaches the named tenant's own tool.
    let orchestrator = service
        .invoke_cli(grpc_request(
            invoke_cli_request("tenant-a"),
            &bearer(SYSTEM),
        ))
        .await
        .expect_err("the gate refuses the subcommand");
    assert!(
        !is_not_found(&orchestrator) && orchestrator.code() != tonic::Code::PermissionDenied,
        "the orchestrator could not reach tenant-a's CLI tool: {orchestrator:?}"
    );
}

/// A tenant registers its CLI tool with the secret it runs with, named by
/// where it is in the tenant's vault (ADR-167 D11.2).
#[tokio::test]
async fn a_cli_tool_registers_with_its_tenant_secret_named_by_path() {
    let gw = Gateway::new().await;
    let mut body = cli_tool_body("wrangler-pages-deploy", "example/wrangler@sha256:00");
    body["credential"] = json!({"TenantSecret": {
        "path": "cloudflare/pages-deploy", "field": "token", "env": "CLOUDFLARE_API_TOKEN"
    }});
    gw.ok(Method::POST, "/v1/cli-tools", A, Some(body.clone()))
        .await;
    let tool = gw
        .state
        .cli_tools
        .find_by_name(A, "wrangler-pages-deploy")
        .await
        .expect("read")
        .expect("registered");
    assert_eq!(
        tool.credential,
        Some(crate::domain::CliToolCredential::TenantSecret {
            path: "cloudflare/pages-deploy".to_string(),
            field: "token".to_string(),
            env: "CLOUDFLARE_API_TOKEN".to_string(),
        })
    );

    // The operator listing shows the registration's credential as registered.
    let listed = gw.listed("/v1/cli-tools", A, "wrangler-pages-deploy").await;
    assert_eq!(
        listed[0]["credential"],
        json!({"TenantSecret": {
            "path": "cloudflare/pages-deploy", "field": "token", "env": "CLOUDFLARE_API_TOKEN"
        }}),
        "the listing leaves out the tool's credential: {listed:?}"
    );

    body["name"] = json!("climbs-out");
    body["credential"]["TenantSecret"]["path"] = json!("../tenant-b/cloudflare");
    let (status, _) = gw.call(Method::POST, "/v1/cli-tools", A, Some(body)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// The key a CLI tool's secret is sealed to is published to operators, and
/// what is sealed to it opens in this gateway (ADR-167 D11.2).
#[tokio::test]
async fn the_credential_key_is_published_and_opens_what_is_sealed_to_it() {
    use crate::infrastructure::credential_seal::{seal, CallBinding, PublishedCredentialKey};
    let gw = Gateway::new().await;
    let published: PublishedCredentialKey = serde_json::from_value(
        gw.ok(Method::GET, "/v1/seal/credential-key", SYSTEM, None)
            .await,
    )
    .expect("a published key");
    let call = CallBinding {
        execution_id: "exec-1",
        tool_name: "wrangler-pages-deploy",
        tenant_id: "tenant-a",
    };
    let sealed = seal(&published, call, "value").expect("seal");
    assert_eq!(
        gw.state
            .credential_key
            .open(&sealed, call)
            .expect("open")
            .as_str(),
        "value"
    );
}

/// A CLI tool declares the hosts it reaches, and a security context says
/// whether its calls' tools may reach the network; both are kept and read
/// back, and a context says `none` unless told otherwise (ADR-167 D11.3).
#[tokio::test]
async fn a_tool_declares_its_egress_hosts_and_a_context_its_cli_egress() {
    let gw = Gateway::new().await;
    let mut body = cli_tool_body("wrangler-pages-deploy", "example/wrangler@sha256:00");
    body["egress_hosts"] = json!(["api.cloudflare.com"]);
    gw.ok(Method::POST, "/v1/cli-tools", A, Some(body.clone()))
        .await;
    let listed = gw.listed("/v1/cli-tools", A, "wrangler-pages-deploy").await;
    assert_eq!(listed[0]["egress_hosts"], json!(["api.cloudflare.com"]));

    let mut deployer = context_body("deployer", "deploys sites");
    deployer["cli_egress"] = json!({"mode": "open"});
    gw.ok(Method::POST, "/v1/security-contexts", A, Some(deployer))
        .await;
    gw.ok(
        Method::POST,
        "/v1/security-contexts",
        A,
        Some(context_body("plain", "no egress")),
    )
    .await;
    let read = gw
        .ok(Method::GET, "/v1/security-contexts/deployer", A, None)
        .await;
    assert_eq!(read["cli_egress"], json!({"mode": "open"}), "{read}");
    let read = gw
        .ok(Method::GET, "/v1/security-contexts/plain", A, None)
        .await;
    assert_eq!(read["cli_egress"], json!({"mode": "none"}), "{read}");

    for host in [
        "https://api.cloudflare.com",
        "api.cloudflare.com:443",
        "",
        "a b",
    ] {
        body["name"] = json!("not-a-host");
        body["egress_hosts"] = json!([host]);
        let (status, _) = gw
            .call(Method::POST, "/v1/cli-tools", A, Some(body.clone()))
            .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{host:?} was taken as a host"
        );
    }
}

/// A security context the gateway's configuration declares is the
/// configuration's: the management API can neither change it nor shadow it
/// with a tenant's own of that name.
#[tokio::test]
async fn the_api_cannot_change_or_shadow_a_context_the_configuration_declares() {
    let gw = Gateway::new().await;
    let declared = crate::infrastructure::security_contexts::declared_security_contexts(&[
        serde_json::from_value(json!({
            "name": "pages-deploy",
            "description": "declared",
            "capabilities": [{"tool_pattern": "wrangler-pages-deploy"}],
            "cli_egress": {"mode": "open"}
        }))
        .expect("a declaration"),
    ])
    .expect("declared");
    crate::infrastructure::security_contexts::sync_declared_security_contexts(
        gw.state.security_contexts.as_ref(),
        &declared,
    )
    .await
    .expect("synced");

    for tenant in [SYSTEM, A] {
        let (status, body) = gw
            .call(
                Method::POST,
                "/v1/security-contexts",
                tenant,
                Some(context_body("pages-deploy", "changed through the API")),
            )
            .await;
        assert_eq!(status, StatusCode::CONFLICT, "{tenant:?}: {body}");
        assert!(
            body.to_string().contains("spec.security_contexts"),
            "the refusal says where to change it: {body}"
        );
    }
    let read = gw
        .ok(Method::GET, "/v1/security-contexts/pages-deploy", A, None)
        .await;
    assert_eq!(read["description"], "declared", "{read}");
    assert_eq!(read["source"], "config", "{read}");
}
