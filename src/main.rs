mod application;
mod domain;
mod infrastructure;
mod presentation;
#[cfg(test)]
mod request_body_tests;
#[cfg(test)]
mod seal_refusal_tests;
#[cfg(test)]
mod seal_replay_tests;
#[cfg(test)]
mod security_context_export_tests;
#[cfg(test)]
mod session_volume_tests;
#[cfg(test)]
mod spec_reading_tests;
#[cfg(test)]
mod tenant_name_namespace_tests;
#[cfg(test)]
mod tenant_scope_tests;

use chrono::{Duration, Utc};
use std::sync::Arc;

use axum::middleware;
use axum::{
    routing::{delete, get, post},
    Router,
};
use tracing_subscriber::EnvFilter;

use application::{
    CliEngine, CredentialResolver, ExplorerService, InvocationService, NativeToolEngine,
    SemanticGate, WorkflowEngine,
};
use domain::{
    ApiSpecRepository, EphemeralCliToolRepository, JtiRepository, SealSessionRecord,
    SealSessionRepository, SecurityContextRepository, ToolWorkflowRepository,
};
use infrastructure::auth::require_operator;
use infrastructure::config::GatewayConfig;
use infrastructure::http_client::HttpClient;
use infrastructure::metrics::{init_metrics, spawn_session_gauge_task, spawn_session_purge_task};
use infrastructure::persistence::postgres::PostgresStore;
use infrastructure::persistence::sqlite::SqliteStore;
use infrastructure::persistence::EventStore;
use infrastructure::security_contexts::default_security_contexts;
use presentation::body_places::{hold_large_bodies, BodyPlaces};
use presentation::control_plane::*;
use presentation::grpc::proto::gateway_invocation_service_server::GatewayInvocationServiceServer;
use presentation::grpc::proto::tool_workflow_service_server::ToolWorkflowServiceServer;
use presentation::grpc::GatewayGrpcService;
use presentation::invocation::*;
use presentation::metrics_middleware::{http_metrics_middleware, GrpcMetricsLayer};
use presentation::openapi::openapi_spec;
use presentation::state::AppState;
use presentation::ui;
use utoipa_swagger_ui::SwaggerUi;

type RepositoryBundle = (
    Arc<dyn ApiSpecRepository>,
    Arc<dyn ToolWorkflowRepository>,
    Arc<dyn EphemeralCliToolRepository>,
    Arc<dyn SealSessionRepository>,
    Arc<dyn SecurityContextRepository>,
    Arc<dyn JtiRepository>,
    Arc<dyn EventStore>,
);

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // The per-call CLI egress proxy (ADR-167 D11.8) runs from this image
    // as `aegis-seal-gateway egress-proxy`: no configuration, no store, no
    // credential, only the hosts it admits and the call's token.
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() == Some("egress-proxy") {
        return infrastructure::egress_proxy::run_from_args(args.collect()).await;
    }

    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    // Install the Prometheus exporter before any metric is emitted (ADR-058).
    init_metrics()?;

    let config = GatewayConfig::load_or_default()?;
    let (state, jti_repo) = build_state(config.clone()).await?;
    let seal_sessions = state.seal_sessions.clone();

    if std::env::var("SEAL_GATEWAY_BOOTSTRAP_SESSION").is_ok() {
        seal_sessions
            .save(SealSessionRecord {
                execution_id: "dev-execution".to_string(),
                agent_id: "dev-agent".to_string(),
                security_context: "aegis-system-default".to_string(),
                public_key_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
                security_token: "dev".to_string(),
                session_status: domain::SealSessionStatus::Active,
                expires_at: Utc::now() + Duration::hours(1),
                allowed_tool_patterns: vec!["*".to_string()],
                tenant_id: None,
                volumes: None,
            })
            .await?;
    }

    // Periodic refresh of the active SEAL session gauge.
    spawn_session_gauge_task(seal_sessions.clone());
    // Periodic purge of sessions long expired.
    spawn_session_purge_task(seal_sessions.clone());

    // Periodic JTI cleanup — purge expired entries every 30 seconds.
    {
        let jti_cleanup = jti_repo.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(30));
            loop {
                interval.tick().await;
                if let Err(e) = jti_cleanup.cleanup_expired().await {
                    tracing::warn!("JTI cleanup failed: {e}");
                }
            }
        });
    }

    let app = build_http_router(state.clone());

    let listener = tokio::net::TcpListener::bind(&config.bind_addr).await?;
    tracing::info!("aegis-seal-gateway listening on {}", config.bind_addr);

    let grpc_listener = tokio::net::TcpListener::bind(&config.grpc_bind_addr).await?;
    let grpc_service = GatewayGrpcService::new(state);
    let grpc_server = grpc_server_builder(config.grpc_tls.as_ref())?;
    tracing::info!(
        tls = config.grpc_tls.is_some(),
        "aegis-seal-gateway gRPC listening on {}",
        config.grpc_bind_addr
    );

    serve_until(
        listener,
        app,
        grpc_listener,
        grpc_server,
        grpc_service,
        shutdown_signal()?,
    )
    .await?;
    tracing::info!("aegis-seal-gateway stopped");

    Ok(())
}

/// Resolves on the first SIGTERM or SIGINT. The handlers are installed when
/// this is called, not when the future is first polled, so a signal that
/// arrives in between is not lost.
fn shutdown_signal() -> std::io::Result<impl std::future::Future<Output = ()> + Send + 'static> {
    use tokio::signal::unix::{signal, SignalKind};
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    Ok(async move {
        tokio::select! {
            _ = terminate.recv() => tracing::info!("SIGTERM received; shutting down"),
            _ = interrupt.recv() => tracing::info!("SIGINT received; shutting down"),
        }
    })
}

/// Serve the HTTP router on `listener` and the gRPC services on
/// `grpc_listener` until `shutdown` resolves; then both stop accepting,
/// finish the requests in flight, and this returns.
async fn serve_until(
    listener: tokio::net::TcpListener,
    app: axum::Router,
    grpc_listener: tokio::net::TcpListener,
    grpc_server: tonic::transport::Server,
    grpc_service: GatewayGrpcService,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let (stop, stopped) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        shutdown.await;
        let _ = stop.send(true);
    });
    let stopping = |mut stopped: tokio::sync::watch::Receiver<bool>| async move {
        // An Err means the sender is gone without a send: the shutdown future
        // was dropped, which no caller does; stop rather than serve forever.
        let _ = stopped.wait_for(|stop| *stop).await;
    };
    // The limits on request bodies count by the peer's address.
    let app = app.into_make_service_with_connect_info::<std::net::SocketAddr>();
    let (http_result, grpc_result) = tokio::join!(
        axum::serve(listener, app).with_graceful_shutdown(stopping(stopped.clone())),
        grpc_server
            .layer(GrpcMetricsLayer)
            .add_service(ToolWorkflowServiceServer::new(grpc_service.clone()))
            .add_service(GatewayInvocationServiceServer::new(grpc_service))
            .serve_with_incoming_shutdown(
                tonic::transport::server::TcpIncoming::from(grpc_listener),
                stopping(stopped),
            ),
    );
    http_result?;
    grpc_result?;
    Ok(())
}

/// The gRPC server, over TLS when `tls` names a certificate and key (AEGIS
/// ADR-132 H8). A file that cannot be read stops the gateway at start rather
/// than serving plaintext in its place.
fn grpc_server_builder(
    tls: Option<&domain::GatewayGrpcTlsConfig>,
) -> anyhow::Result<tonic::transport::Server> {
    let builder = tonic::transport::Server::builder();
    let Some(tls) = tls else {
        return Ok(builder);
    };
    let cert = std::fs::read(&tls.cert_path)
        .map_err(|e| anyhow::anyhow!("spec.network.grpc_tls.cert_path {}: {e}", tls.cert_path))?;
    let key = std::fs::read(&tls.key_path)
        .map_err(|e| anyhow::anyhow!("spec.network.grpc_tls.key_path {}: {e}", tls.key_path))?;
    let identity = tonic::transport::Identity::from_pem(cert, key);
    Ok(builder.tls_config(tonic::transport::ServerTlsConfig::new().identity(identity))?)
}

/// Build every repository, engine and service the gateway serves from, as
/// `config` describes them. Returns the application state and the JTI
/// repository, whose cleanup task `main` owns.
async fn build_state(config: GatewayConfig) -> anyhow::Result<(AppState, Arc<dyn JtiRepository>)> {
    build_state_dialling(
        config,
        application::remote_mcp::transport::AddressPolicy::PublicOnly,
    )
    .await
}

/// [`build_state`], with the address rule the remote MCP client dials under
/// (production: public addresses only; the tests: their loopback server).
async fn build_state_dialling(
    config: GatewayConfig,
    address_policy: application::remote_mcp::transport::AddressPolicy,
) -> anyhow::Result<(AppState, Arc<dyn JtiRepository>)> {
    let (specs, workflows, cli_tools, seal_sessions, security_contexts, jti_repo, event_store): RepositoryBundle =
        if config.database_url.starts_with("postgres://")
            || config.database_url.starts_with("postgresql://")
        {
            let store = PostgresStore::new(&config.database_url).await?;
            (
                Arc::new(store.clone()),
                Arc::new(store.clone()),
                Arc::new(store.clone()),
                Arc::new(store.clone()),
                Arc::new(store.clone()),
                Arc::new(store.clone()),
                Arc::new(store),
            )
        } else {
            let store = SqliteStore::new(&config.database_url).await?;
            (
                Arc::new(store.clone()),
                Arc::new(store.clone()),
                Arc::new(store.clone()),
                Arc::new(store.clone()),
                Arc::new(store.clone()),
                Arc::new(store.clone()),
                Arc::new(store),
            )
        };

    if security_contexts.list_for_tenant(None).await?.is_empty() {
        for context in default_security_contexts() {
            security_contexts.save(context).await?;
        }
    }
    infrastructure::security_contexts::sync_declared_security_contexts(
        security_contexts.as_ref(),
        &config.security_contexts,
    )
    .await?;
    let refused = infrastructure::declared_apis::sync_declared_apis(
        specs.as_ref(),
        event_store.as_ref(),
        &config.apis,
    )
    .await;
    for why in refused {
        tracing::error!("{why}");
    }

    // Made per process and never stored: a value sealed to an earlier
    // process's key is refused CREDENTIAL_KEY_STALE, and the sealer fetches
    // the key again (ADR-167 D11.2).
    let credential_key = Arc::new(infrastructure::credential_seal::CredentialKey::generate());
    let http_client = HttpClient::new()?;
    let credential_resolver = CredentialResolver::new(config.clone());
    let semantic_gate = SemanticGate::new(config.semantic_judge_url.clone());

    let workflow_engine = WorkflowEngine::new(
        workflows.clone(),
        specs.clone(),
        http_client.clone(),
        credential_resolver.clone(),
        event_store.clone(),
    );
    let cli_engine = CliEngine::new(
        cli_tools.clone(),
        credential_resolver.clone(),
        semantic_gate,
        event_store.clone(),
        config.clone(),
        credential_key.clone(),
    );
    let native_tool_engine = config
        .orchestrator_url
        .as_deref()
        .map(|url| NativeToolEngine::new(http_client.clone(), url.to_string()));
    let api_operations = application::api_operations::ApiOperationService::new(
        specs.clone(),
        http_client.clone(),
        credential_resolver.clone(),
    );
    let explorer = ExplorerService::new(
        specs.clone(),
        http_client,
        credential_resolver,
        event_store.clone(),
    );
    let mut remote_mcp = application::RemoteMcpEngine::new(
        config.mcp_servers.clone(),
        application::remote_mcp::transport::McpHttpClient::new(address_policy)?,
    );
    if let Some(private) = &config.private_mcp_server {
        remote_mcp = remote_mcp.with_private_server(
            private.server.clone(),
            application::remote_mcp::transport::McpHttpClient::for_private_server(private)?,
        );
    }
    let remote_mcp = Arc::new(remote_mcp);
    let invocation = InvocationService::new(
        workflow_engine,
        cli_engine,
        native_tool_engine,
        remote_mcp,
        cli_tools.clone(),
        seal_sessions.clone(),
        security_contexts.clone(),
        jti_repo.clone(),
        event_store.clone(),
        config.clone(),
    );

    let state = AppState {
        config,
        specs,
        workflows,
        cli_tools,
        seal_sessions,
        security_contexts,
        audit_store: event_store,
        invocation_service: invocation,
        explorer_service: explorer,
        api_operations,
        credential_key,
    };
    Ok((state, jti_repo))
}

/// The HTTP surface. Every route requires an operator token except the paths
/// `infrastructure::auth::is_public_path` names; a route added here is behind
/// the operator check unless it is added to that list as well.
fn build_http_router(state: AppState) -> Router {
    // The envelope is the credential: its token and signature are verified
    // by the handler, and the caller's tenant and kind are read from the
    // verified token only. The body is read up to the configured limit.
    let seal_invoke_routes = Router::new()
        .route("/v1/invoke", post(invoke_seal))
        .route("/v1/seal/invoke", post(invoke_seal))
        .layer(axum::extract::DefaultBodyLimit::max(
            state.config.seal_body_limit_bytes,
        ));

    let mut app = Router::new()
        .merge(SwaggerUi::new("/api-docs").url("/openapi.json", openapi_spec()))
        .route("/v1/specs", post(register_spec).get(list_specs))
        .route("/v1/specs/{id}", get(get_spec).delete(delete_spec))
        .route("/v1/workflows", post(register_workflow).get(list_workflows))
        .route(
            "/v1/workflows/{id}",
            get(get_workflow)
                .put(update_workflow)
                .delete(delete_workflow),
        )
        .route("/v1/cli-tools", post(register_cli_tool).get(list_cli_tools))
        .route("/v1/cli-tools/{name}", delete(delete_cli_tool))
        .route("/v1/seal/credential-key", get(get_credential_key))
        .route(
            "/v1/seal/sessions",
            post(upsert_seal_session).get(list_seal_sessions),
        )
        .route(
            "/v1/seal/sessions/{execution_id}",
            get(get_seal_session).delete(delete_seal_session),
        )
        .route(
            "/v1/security-contexts",
            post(upsert_security_context).get(list_security_contexts),
        )
        .route("/v1/security-contexts/{name}", get(get_security_context))
        // DEC-168 C6 / C7 step 4: kept for one release, then removed (C7.7).
        .route(
            "/v1/security-context-export",
            get(export_tenant_security_contexts),
        )
        .route("/v1/tools", get(list_tools))
        .route("/v1/explorer", post(explore_api))
        .merge(seal_invoke_routes)
        .route("/health", get(|| async { "ok" }));
    if state.config.ui_enabled {
        app = app
            .route("/", get(ui::index))
            .route("/ui/app.js", get(ui::app_js))
            .route("/ui/styles.css", get(ui::styles_css));
    }

    let body_places = Arc::new(BodyPlaces::new(
        state.config.request_bodies.clone(),
        state.config.trusted_proxies.clone(),
    ));

    // Default deny: the operator check wraps every route above, and the
    // fallback, and lets through only the public paths.
    let app = app
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_operator,
        ))
        .with_state(state);

    // Outside the operator check: the SEAL routes read a body before they
    // know its sender, and a refused body is answered here, whatever its
    // handler made of it.
    let app = app.layer(middleware::from_fn_with_state(
        body_places,
        hold_large_bodies,
    ));

    // HTTP metrics middleware is applied last so `MatchedPath` is populated
    // for every route by the time the middleware runs (ADR-058 §HTTP labels).
    app.layer(middleware::from_fn(http_metrics_middleware))
}

#[utoipa::path(
    put,
    path = "/v1/workflows/{id}",
    tag = "Workflows",
    params(("id" = String, Path, description = "Workflow UUID")),
    request_body = RegisterWorkflowRequest,
    responses(
        (status = 200, description = "Workflow updated"),
        (status = 400, description = "Validation error"),
        (status = 403, description = "A global workflow, to a tenant's operator"),
        (status = 404, description = "Not found, or another tenant's"),
        (status = 401, description = "Unauthorized"),
    ),
    security(("bearer_jwt" = [])),
)]
async fn update_workflow(
    axum::extract::State(state): axum::extract::State<AppState>,
    axum::Extension(tenant): axum::Extension<infrastructure::auth::TenantContext>,
    axum::extract::Path(id): axum::extract::Path<String>,
    axum::Json(req): axum::Json<RegisterWorkflowRequest>,
) -> Result<axum::Json<serde_json::Value>, (axum::http::StatusCode, axum::Json<serde_json::Value>)>
{
    use presentation::tenant_scope::{change, ensure_workflow_spec, reach};

    let workflow_id = uuid::Uuid::parse_str(&id)
        .map(crate::domain::WorkflowId)
        .map_err(|e| {
            error_response(crate::infrastructure::errors::GatewayError::Validation(
                format!("invalid workflow id: {e}"),
            ))
        })?;

    // Only the caller's own workflow is replaced, and it stays the caller's:
    // another tenant's answers 404, a global one to a tenant 403.
    let caller = tenant.tenant_id.as_deref();
    let found = state
        .workflows
        .find_by_id(workflow_id)
        .await
        .map_err(error_response)?;
    let existing = change(found, |w| reach(caller, w.tenant_id.as_deref()), "workflow")
        .map_err(error_response)?;

    let api_spec_id = uuid::Uuid::parse_str(&req.api_spec_id)
        .map(crate::domain::ApiSpecId)
        .map_err(|e| {
            error_response(crate::infrastructure::errors::GatewayError::Validation(
                format!("invalid api spec id: {e}"),
            ))
        })?;
    ensure_workflow_spec(&state, caller, api_spec_id, &req.steps)
        .await
        .map_err(error_response)?;

    let mut workflow = crate::domain::ToolWorkflow::new(
        req.name,
        req.description,
        req.input_schema,
        api_spec_id,
        req.steps,
    )
    .map_err(error_response)?;
    workflow.id = workflow_id;
    workflow.tenant_id = existing.tenant_id;

    state
        .workflows
        .save(workflow)
        .await
        .map_err(error_response)?;
    Ok(axum::Json(serde_json::json!({"updated": true})))
}

#[cfg(test)]
mod operator_plane_tests {
    //! The operator plane refuses every caller but an operator, on every route
    //! and every RPC. Routes are enumerated from the OpenAPI document the
    //! router serves, RPCs from the service definition the gRPC server is
    //! generated from, so a new one is covered the moment it exists.

    use super::*;
    use crate::infrastructure::test_tokens::{gateway_config_trusting_test_keys, OperatorCaller};
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};
    use tower::ServiceExt;

    async fn test_state() -> (AppState, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("gw-op-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let url = format!("sqlite://{}", dir.join("gateway.db").display());
        let (state, _jti) = build_state(gateway_config_trusting_test_keys(&url))
            .await
            .expect("build state");
        (state, dir)
    }

    /// Every (method, path) the OpenAPI document declares, with path
    /// parameters filled in.
    fn documented_operations() -> Vec<(Method, String)> {
        let spec = openapi_spec();
        let mut operations = Vec::new();
        for (path, item) in &spec.paths.paths {
            let concrete = path
                .split('/')
                .map(|segment| {
                    if segment.starts_with('{') {
                        uuid::Uuid::new_v4().to_string()
                    } else {
                        segment.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join("/");
            for (method, present) in [
                (Method::GET, item.get.is_some()),
                (Method::POST, item.post.is_some()),
                (Method::PUT, item.put.is_some()),
                (Method::DELETE, item.delete.is_some()),
                (Method::PATCH, item.patch.is_some()),
            ] {
                if present {
                    operations.push((method, concrete.clone()));
                }
            }
        }
        operations
    }

    async fn status_of(
        app: &Router,
        method: Method,
        path: &str,
        caller: &OperatorCaller,
    ) -> StatusCode {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("content-type", "application/json");
        if let Some(value) = caller.authorization() {
            request = request.header("authorization", value);
        }
        let request = request.body(Body::from("{}")).expect("request");
        app.clone()
            .oneshot(request)
            .await
            .expect("oneshot")
            .status()
    }

    #[tokio::test]
    async fn every_operator_route_refuses_all_but_an_operator() {
        let (state, dir) = test_state().await;
        let app = build_http_router(state);
        let operations = documented_operations();
        assert!(
            operations.len() >= 20,
            "the OpenAPI document lists {} operations; the router serves at least 20",
            operations.len()
        );
        let mut wrong = Vec::new();
        for (method, path) in &operations {
            if crate::infrastructure::auth::is_public_path(path) {
                continue;
            }
            for caller in &OperatorCaller::ALL {
                let status = status_of(&app, method.clone(), path, caller).await;
                let refused = status == StatusCode::UNAUTHORIZED;
                let authorized =
                    status != StatusCode::UNAUTHORIZED && status != StatusCode::FORBIDDEN;
                let right = if caller.must_be_accepted() {
                    authorized
                } else {
                    refused
                };
                if !right {
                    wrong.push(format!("{method} {path} with {}: {status}", caller.name()));
                }
            }
        }
        let _ = std::fs::remove_dir_all(dir);
        assert!(
            wrong.is_empty(),
            "operator routes answered wrongly:\n{}",
            wrong.join("\n")
        );
    }

    // A path nobody documented is refused before it is routed, so a route
    // added to the router without an entry in the public list is behind the
    // operator check by construction.
    #[tokio::test]
    async fn an_undocumented_path_is_refused_without_an_operator_token() {
        let (state, dir) = test_state().await;
        let app = build_http_router(state);
        let status = status_of(
            &app,
            Method::GET,
            "/v1/not-a-route",
            &OperatorCaller::NoToken,
        )
        .await;
        let _ = std::fs::remove_dir_all(dir);
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    /// **The SEAL routes read a bounded body.** The route took any body
    /// whole into memory before it looked at the token, so one request the
    /// size of the gateway's memory needed no credential at all. A body over
    /// the limit (`spec.network.seal_body_limit_bytes`, 8 MiB by default) is
    /// refused `413` before it is read whole.
    #[tokio::test]
    async fn a_seal_body_over_the_limit_is_refused_before_it_is_read_whole() {
        let (state, dir) = test_state().await;
        let app = build_http_router(state);
        for path in ["/v1/invoke", "/v1/seal/invoke"] {
            let oversized = vec![b' '; 8 * 1024 * 1024 + 1];
            let request = Request::builder()
                .method(Method::POST)
                .uri(path)
                .header("content-type", "application/json")
                .body(Body::from(oversized))
                .expect("request");
            let status = app.clone().oneshot(request).await.expect("router").status();
            assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{path}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// **A SEAL route serves only a call that carries an envelope**
    /// (aegis-architecture ITEM-67, ADR-053 Pillar 5). The agent paths are
    /// public to the operator check because the envelope authenticates them,
    /// so a request with no envelope, or an operator bearer in its place, is
    /// refused as the client's error and reaches no tool.
    #[tokio::test]
    async fn a_seal_call_without_an_envelope_is_refused() {
        let (state, dir) = test_state().await;
        let app = build_http_router(state);
        let mut wrong = Vec::new();
        for path in ["/v1/invoke", "/v1/seal/invoke"] {
            for (case, body) in [
                ("an empty body", ""),
                ("an empty object", "{}"),
                (
                    "a tool call with no envelope",
                    r#"{"tool":"tool-a","arguments":{}}"#,
                ),
            ] {
                for caller in [&OperatorCaller::NoToken, &OperatorCaller::Orchestrator] {
                    let mut request = Request::builder()
                        .method(Method::POST)
                        .uri(path)
                        .header("content-type", "application/json");
                    if let Some(value) = caller.authorization() {
                        request = request.header("authorization", value);
                    }
                    let request = request.body(Body::from(body)).expect("request");
                    let status = app.clone().oneshot(request).await.expect("router").status();
                    if !status.is_client_error() {
                        wrong.push(format!("{path}, {case}, with {}: {status}", caller.name()));
                    }
                }
            }
        }
        let _ = std::fs::remove_dir_all(dir);
        assert!(
            wrong.is_empty(),
            "SEAL calls without an envelope were not refused:\n{}",
            wrong.join("\n")
        );
    }

    #[tokio::test]
    async fn health_is_served_without_a_token() {
        let (state, dir) = test_state().await;
        let app = build_http_router(state);
        let status = status_of(&app, Method::GET, "/health", &OperatorCaller::NoToken).await;
        let _ = std::fs::remove_dir_all(dir);
        assert_eq!(status, StatusCode::OK);
    }

    /// The RPC names the service definition declares, read from the same
    /// `.proto` file `build.rs` compiles.
    fn declared_rpcs() -> Vec<String> {
        let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let candidates = [
            manifest.join("vendor/aegis-proto/proto/seal_gateway.proto"),
            manifest.join("proto-vendor/aegis/seal_gateway.proto"),
        ];
        let proto = candidates
            .iter()
            .find(|p| p.exists())
            .map(|p| std::fs::read_to_string(p).expect("read proto"))
            .expect("seal_gateway.proto next to the build");
        proto
            .lines()
            .filter_map(|line| line.trim().strip_prefix("rpc "))
            .map(|rest| {
                rest.split('(')
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .to_string()
            })
            .collect()
    }

    async fn call_rpc(
        service: &GatewayGrpcService,
        rpc: &str,
        caller: &OperatorCaller,
    ) -> Option<Result<(), tonic::Status>> {
        use presentation::grpc::proto;
        use presentation::grpc::proto::gateway_invocation_service_server::GatewayInvocationService;
        use presentation::grpc::proto::tool_workflow_service_server::ToolWorkflowService;
        fn request<T>(message: T, caller: &OperatorCaller) -> tonic::Request<T> {
            let mut request = tonic::Request::new(message);
            if let Some(value) = caller.authorization() {
                request
                    .metadata_mut()
                    .insert("authorization", value.parse().expect("metadata"));
            }
            request
        }
        let id = uuid::Uuid::new_v4().to_string();
        Some(match rpc {
            "CreateWorkflow" => service
                .create_workflow(request(proto::CreateWorkflowRequest::default(), caller))
                .await
                .map(|_| ()),
            "GetWorkflow" => service
                .get_workflow(request(
                    proto::GetWorkflowRequest { workflow_id: id },
                    caller,
                ))
                .await
                .map(|_| ()),
            "ListWorkflows" => service
                .list_workflows(request(proto::ListWorkflowsRequest::default(), caller))
                .await
                .map(|_| ()),
            "UpdateWorkflow" => service
                .update_workflow(request(proto::UpdateWorkflowRequest::default(), caller))
                .await
                .map(|_| ()),
            "DeleteWorkflow" => service
                .delete_workflow(request(
                    proto::DeleteWorkflowRequest { workflow_id: id },
                    caller,
                ))
                .await
                .map(|_| ()),
            "InvokeWorkflow" => service
                .invoke_workflow(request(
                    proto::InvokeWorkflowRequest {
                        execution_id: id,
                        workflow_name: "not-a-workflow".to_string(),
                        input_json: "{}".to_string(),
                        ..Default::default()
                    },
                    caller,
                ))
                .await
                .map(|_| ()),
            "InvokeCli" => service
                .invoke_cli(request(
                    proto::InvokeCliRequest {
                        execution_id: id,
                        tool_name: "not-a-tool".to_string(),
                        ..Default::default()
                    },
                    caller,
                ))
                .await
                .map(|_| ()),
            "ExploreApi" => service
                .explore_api(request(
                    proto::ExploreApiRequest {
                        api_spec_id: id,
                        parameters_json: "{}".to_string(),
                        ..Default::default()
                    },
                    caller,
                ))
                .await
                .map(|_| ()),
            "InvokeTool" => service
                .invoke_tool(request(
                    proto::InvokeToolRequest {
                        execution_id: id,
                        server: "not-a-server".to_string(),
                        tool: "not-a-tool".to_string(),
                        arguments_json: "{}".to_string(),
                        ..Default::default()
                    },
                    caller,
                ))
                .await
                .map(|_| ()),
            "CallApiOperation" => service
                .call_api_operation(request(
                    proto::CallApiOperationRequest {
                        api_spec_id: id,
                        parameters_json: "{}".to_string(),
                        ..Default::default()
                    },
                    caller,
                ))
                .await
                .map(|_| ()),
            "DescribeApi" => service
                .describe_api(request(
                    proto::DescribeApiRequest {
                        api_spec_id: id,
                        ..Default::default()
                    },
                    caller,
                ))
                .await
                .map(|_| ()),
            "ListTools" => service
                .list_tools(request(proto::ListToolsRequest::default(), caller))
                .await
                .map(|_| ()),
            _ => return None,
        })
    }

    #[tokio::test]
    async fn every_rpc_refuses_all_but_an_operator() {
        let (state, dir) = test_state().await;
        let service = GatewayGrpcService::new(state);
        let rpcs = declared_rpcs();
        assert!(rpcs.len() >= 9, "the service definition declares {rpcs:?}");
        let mut wrong = Vec::new();
        for rpc in &rpcs {
            for caller in &OperatorCaller::ALL {
                let Some(result) = call_rpc(&service, rpc, caller).await else {
                    wrong.push(format!("{rpc}: no case in this test; add one"));
                    break;
                };
                let code = result.err().map(|s| s.code());
                let refused = code == Some(tonic::Code::Unauthenticated);
                let authorized = !matches!(
                    code,
                    Some(tonic::Code::Unauthenticated) | Some(tonic::Code::PermissionDenied)
                );
                let right = if caller.must_be_accepted() {
                    authorized
                } else {
                    refused
                };
                if !right {
                    wrong.push(format!("{rpc} with {}: {code:?}", caller.name()));
                }
            }
        }
        let _ = std::fs::remove_dir_all(dir);
        assert!(
            wrong.is_empty(),
            "RPCs answered wrongly:\n{}",
            wrong.join("\n")
        );
    }

    /// ADR-167 D11.2: the listing tells the orchestrator which secret a CLI
    /// tool runs with, by vault path and field, so it can seal that secret to
    /// the gateway for each call. The environment variable is not listed.
    #[tokio::test]
    async fn list_tools_names_a_cli_tools_tenant_secret_by_path_and_field() {
        use presentation::grpc::proto;
        use presentation::grpc::proto::gateway_invocation_service_server::GatewayInvocationService;
        let (state, dir) = test_state().await;
        let tool = |name: &str, credential| domain::EphemeralCliTool {
            egress_hosts: vec![],
            name: name.to_string(),
            description: "deploy".to_string(),
            docker_image: "example/wrangler:1".to_string(),
            allowed_subcommands: vec!["pages".to_string()],
            require_semantic_judge: false,
            default_timeout_seconds: 60,
            registry_credential_path: None,
            credential,
            tenant_id: None,
        };
        state
            .cli_tools
            .save(tool(
                "wrangler-pages-deploy",
                Some(domain::CliToolCredential::TenantSecret {
                    path: "cloudflare/pages-deploy".to_string(),
                    field: "api_token".to_string(),
                    env: "CLOUDFLARE_API_TOKEN".to_string(),
                }),
            ))
            .await
            .expect("saved");
        state.cli_tools.save(tool("jq", None)).await.expect("saved");
        let service = GatewayGrpcService::new(state);
        let mut request = tonic::Request::new(proto::ListToolsRequest::default());
        request.metadata_mut().insert(
            "authorization",
            OperatorCaller::Orchestrator
                .authorization()
                .expect("operator token")
                .parse()
                .expect("metadata"),
        );
        let tools = service
            .list_tools(request)
            .await
            .expect("listed")
            .into_inner()
            .tools;
        let named = |name: &str| {
            tools
                .iter()
                .find(|t| t.name == name)
                .unwrap_or_else(|| panic!("{name} is listed: {tools:?}"))
                .tenant_secret
                .clone()
        };
        assert_eq!(
            named("wrangler-pages-deploy"),
            Some(proto::TenantSecretRef {
                path: "cloudflare/pages-deploy".to_string(),
                field: "api_token".to_string(),
            })
        );
        assert_eq!(named("jq"), None);
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod grpc_tls_tests {
    //! AEGIS ADR-132 H8: a person's credential rides the call only over TLS.
    //! The gateway's real gRPC server is started here, over TLS with a
    //! throwaway certificate generated in the test and over plaintext, and
    //! called through a real tonic client.

    use super::*;
    use crate::infrastructure::test_tokens::{gateway_config_trusting_test_keys, OperatorCaller};
    // The gateway generates no client (build.rs); the orchestrator's, from
    // the same .proto, speaks the same wire.
    use aegis_orchestrator_proto::aegis::seal_gateway::v1 as proto;
    use proto::gateway_invocation_service_client::GatewayInvocationServiceClient;

    struct Running {
        client: GatewayInvocationServiceClient<tonic::transport::Channel>,
        dir: std::path::PathBuf,
        database_url: String,
    }

    /// Start the gateway's gRPC server on a loopback port, over TLS when
    /// `tls` is set, and connect a client that trusts the throwaway CA.
    async fn start(tls: bool) -> Running {
        start_with(tls, Vec::new()).await
    }

    /// [`start`], with remote MCP servers registered (dialled under the
    /// tests' loopback address rule).
    async fn start_with(tls: bool, mcp_servers: Vec<domain::RemoteMcpServer>) -> Running {
        let dir = std::env::temp_dir().join(format!("gw-tls-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let url = format!("sqlite://{}", dir.join("gateway.db").display());
        let mut config = gateway_config_trusting_test_keys(&url);
        config.mcp_servers = mcp_servers;
        let ca = if tls {
            let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
                .expect("throwaway certificate");
            let cert_path = dir.join("grpc.crt");
            let key_path = dir.join("grpc.key");
            std::fs::write(&cert_path, generated.cert.pem()).expect("write cert");
            std::fs::write(&key_path, generated.signing_key.serialize_pem()).expect("write key");
            config.grpc_tls = Some(domain::GatewayGrpcTlsConfig {
                cert_path: cert_path.display().to_string(),
                key_path: key_path.display().to_string(),
            });
            Some(generated.cert.pem())
        } else {
            None
        };
        let (state, _jti) = build_state_dialling(
            config.clone(),
            application::remote_mcp::transport::AddressPolicy::LoopbackForTests,
        )
        .await
        .expect("build state");
        let mut server = grpc_server_builder(config.grpc_tls.as_ref()).expect("grpc server");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let port = listener.local_addr().expect("addr").port();
        let incoming = tonic::transport::server::TcpIncoming::from(listener);
        let service = GatewayGrpcService::new(state);
        tokio::spawn(async move {
            let _ = server
                .add_service(GatewayInvocationServiceServer::new(service))
                .serve_with_incoming(incoming)
                .await;
        });

        let endpoint = match &ca {
            Some(pem) => {
                tonic::transport::Endpoint::from_shared(format!("https://localhost:{port}"))
                    .expect("endpoint")
                    .tls_config(
                        tonic::transport::ClientTlsConfig::new()
                            .ca_certificate(tonic::transport::Certificate::from_pem(pem))
                            .domain_name("localhost"),
                    )
                    .expect("client tls")
            }
            None => tonic::transport::Endpoint::from_shared(format!("http://127.0.0.1:{port}"))
                .expect("endpoint"),
        };
        let channel = endpoint.connect().await.expect("connect");
        Running {
            client: GatewayInvocationServiceClient::new(channel),
            dir,
            database_url: url,
        }
    }

    fn operator<T>(message: T) -> tonic::Request<T> {
        let mut request = tonic::Request::new(message);
        let value = OperatorCaller::Orchestrator
            .authorization()
            .expect("operator token")
            .parse()
            .expect("metadata");
        request.metadata_mut().insert("authorization", value);
        request
    }

    fn credential() -> proto::ResolvedCredential {
        proto::ResolvedCredential {
            kind: proto::CredentialKind::BearerToken as i32,
            value: "Mk7-channel-test-credential".to_string(),
        }
    }

    fn tool_call(credential: Option<proto::ResolvedCredential>) -> proto::InvokeToolRequest {
        proto::InvokeToolRequest {
            execution_id: "exec-tls".to_string(),
            tenant_id: "tenant-a".to_string(),
            server: "not-registered".to_string(),
            tool: "anything".to_string(),
            arguments_json: "{}".to_string(),
            credential,
            ..Default::default()
        }
    }

    fn refusal_code(status: &tonic::Status) -> Option<String> {
        status
            .metadata()
            .get(crate::infrastructure::errors::REFUSAL_CODE_METADATA)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string)
    }

    #[tokio::test]
    async fn a_credential_on_a_plaintext_listener_is_refused() {
        let mut running = start(false).await;
        let status = running
            .client
            .invoke_tool(operator(tool_call(Some(credential()))))
            .await
            .expect_err("refused");
        assert_eq!(status.code(), tonic::Code::Unavailable);
        assert_eq!(
            refusal_code(&status).as_deref(),
            Some("CREDENTIAL_CHANNEL_NOT_CONFIDENTIAL")
        );
        assert_eq!(status.message(), "This tool is not available right now.");

        let status = running
            .client
            .list_tools(operator(proto::ListToolsRequest {
                bound_servers: vec![proto::BoundServer {
                    server: "not-registered".to_string(),
                    credential: Some(credential()),
                    server_url: String::new(),
                    credential_headers: vec![],
                }],
                ..Default::default()
            }))
            .await
            .expect_err("refused");
        assert_eq!(
            refusal_code(&status).as_deref(),
            Some("CREDENTIAL_CHANNEL_NOT_CONFIDENTIAL")
        );
        let _ = std::fs::remove_dir_all(running.dir);
    }

    #[tokio::test]
    async fn a_call_without_a_credential_on_a_plaintext_listener_behaves_as_before() {
        let mut running = start(false).await;
        let tools = running
            .client
            .list_tools(operator(proto::ListToolsRequest::default()))
            .await
            .expect("listed");
        assert!(tools.into_inner().tools.is_empty());
        let status = running
            .client
            .invoke_tool(operator(tool_call(None)))
            .await
            .expect_err("no such server");
        assert_eq!(refusal_code(&status).as_deref(), Some("NOT_FOUND"));
        let _ = std::fs::remove_dir_all(running.dir);
    }

    #[tokio::test]
    async fn a_credential_over_tls_is_accepted_by_the_channel_check() {
        let mut running = start(true).await;
        let status = running
            .client
            .invoke_tool(operator(tool_call(Some(credential()))))
            .await
            .expect_err("no such server");
        assert_eq!(refusal_code(&status).as_deref(), Some("NOT_FOUND"));
        let _ = std::fs::remove_dir_all(running.dir);
    }

    #[test]
    fn an_unreadable_certificate_stops_the_gateway_at_start() {
        let missing = domain::GatewayGrpcTlsConfig {
            cert_path: "/nonexistent/grpc.crt".to_string(),
            key_path: "/nonexistent/grpc.key".to_string(),
        };
        let Err(err) = grpc_server_builder(Some(&missing)) else {
            panic!("refuses to start");
        };
        assert!(err.to_string().contains("cert_path"), "{err}");
    }

    // The remote MCP source end to end: the orchestrator's client, the
    // gateway's TLS gRPC server, a loopback MCP server.

    use crate::application::remote_mcp::tests::loopback::Loopback;
    use crate::application::remote_mcp::tests::CapturedLogs;

    const MARKER: &str = "Mk7-end-to-end-credential-marker";

    async fn with_loopback() -> (Loopback, Running) {
        let loopback = Loopback::default();
        loopback.accept(MARKER, &["echo", "custom-fail"]);
        let url = loopback.start().await;
        let server = domain::RemoteMcpServer::new("loop", &url, None).expect("server");
        (loopback, start_with(true, vec![server]).await)
    }

    fn marker_credential() -> proto::ResolvedCredential {
        proto::ResolvedCredential {
            kind: proto::CredentialKind::BearerToken as i32,
            value: MARKER.to_string(),
        }
    }

    fn acting() -> proto::ActingIdentity {
        proto::ActingIdentity {
            user_id: "user-9".to_string(),
            agent_id: "6c1f0e2a-0000-4000-8000-000000000009".to_string(),
            workflow_id: String::new(),
        }
    }

    fn call(tool: &str, credential: Option<proto::ResolvedCredential>) -> proto::InvokeToolRequest {
        proto::InvokeToolRequest {
            execution_id: "exec-e2e".to_string(),
            tenant_id: "tenant-a".to_string(),
            acting: Some(acting()),
            server: "loop".to_string(),
            tool: tool.to_string(),
            arguments_json: r#"{"q":"hello"}"#.to_string(),
            credential,
            server_url: String::new(),
            credential_headers: vec![],
            policy: None,
        }
    }

    async fn audit_text(url: &str) -> String {
        let pool = sqlx::SqlitePool::connect(url).await.expect("audit db");
        let rows: Vec<(String, String)> =
            sqlx::query_as("SELECT event_type, payload FROM gateway_events ORDER BY id")
                .fetch_all(&pool)
                .await
                .expect("audit rows");
        rows.into_iter()
            .map(|(kind, payload)| format!("{kind} {payload}\n"))
            .collect()
    }

    #[tokio::test]
    async fn a_call_with_the_users_credential_is_served() {
        let (loopback, mut running) = with_loopback().await;
        let response = running
            .client
            .invoke_tool(operator(call("echo", Some(marker_credential()))))
            .await
            .expect("served")
            .into_inner();
        let result: serde_json::Value = serde_json::from_str(&response.result_json).expect("json");
        assert_eq!(result["content"][0]["text"], r#"{"q":"hello"}"#);
        assert_eq!(loopback.count("tools/call"), 1);
        let audit = audit_text(&running.database_url).await;
        assert!(audit.contains("RemoteToolInvoked"), "{audit}");
        assert!(audit.contains("\"outcome\":\"ok\""), "{audit}");
        assert!(audit.contains("user-9"), "{audit}");
        let _ = std::fs::remove_dir_all(running.dir);
    }

    #[tokio::test]
    async fn a_call_without_a_credential_is_refused_before_any_request() {
        // The orchestrator sends no credential when the user holds no binding
        // granted to the acting agent (ADR-132 G3): the ungranted agent.
        let (loopback, mut running) = with_loopback().await;
        let status = running
            .client
            .invoke_tool(operator(call("echo", None)))
            .await
            .expect_err("refused");
        assert_eq!(status.code(), tonic::Code::PermissionDenied);
        assert_eq!(
            refusal_code(&status).as_deref(),
            Some("CREDENTIAL_BINDING_REQUIRED")
        );
        assert!(loopback.seen().is_empty(), "no request reached the server");
        let _ = std::fs::remove_dir_all(running.dir);
    }

    #[tokio::test]
    async fn the_listing_adds_each_bound_servers_tools_as_mcp() {
        let (_loopback, mut running) = with_loopback().await;
        let tools = running
            .client
            .list_tools(operator(proto::ListToolsRequest {
                tenant_id: "tenant-a".to_string(),
                acting: Some(acting()),
                policy: None,
                bound_servers: vec![proto::BoundServer {
                    server: "loop".to_string(),
                    credential: Some(marker_credential()),
                    server_url: String::new(),
                    credential_headers: vec![],
                }],
            }))
            .await
            .expect("listed")
            .into_inner()
            .tools;
        let names: Vec<(String, String)> = tools
            .iter()
            .map(|t| (t.name.clone(), t.kind.clone()))
            .collect();
        assert_eq!(
            names,
            vec![
                ("loop.echo".to_string(), "mcp".to_string()),
                ("loop.custom-fail".to_string(), "mcp".to_string())
            ]
        );
        let unbound = running
            .client
            .list_tools(operator(proto::ListToolsRequest {
                acting: Some(acting()),
                ..Default::default()
            }))
            .await
            .expect("listed")
            .into_inner()
            .tools;
        assert!(unbound.is_empty(), "no binding, no remote tools");
        let _ = std::fs::remove_dir_all(running.dir);
    }

    #[tokio::test]
    async fn the_credential_is_absent_from_logs_errors_and_audit_rows() {
        let logs = CapturedLogs::default();
        let _guard = tracing::subscriber::set_default(logs.subscriber());
        let (_loopback, mut running) = with_loopback().await;

        let mut seen = Vec::new();
        for tool in ["echo", "custom-fail", "missing"] {
            match running
                .client
                .invoke_tool(operator(call(tool, Some(marker_credential()))))
                .await
            {
                Ok(response) => seen.push(response.into_inner().result_json),
                Err(status) => seen.push(format!("{status:?}")),
            }
        }
        let _ = running
            .client
            .list_tools(operator(proto::ListToolsRequest {
                acting: Some(acting()),
                bound_servers: vec![proto::BoundServer {
                    server: "loop".to_string(),
                    credential: Some(marker_credential()),
                    server_url: String::new(),
                    credential_headers: vec![],
                }],
                ..Default::default()
            }))
            .await;
        let audit = audit_text(&running.database_url).await;
        tracing::info!("capture marker: the logs were captured");
        let log_text = logs.text();

        assert!(log_text.contains("capture marker"), "the capture works");
        assert!(audit.contains("RemoteToolInvoked"), "the audit was written");
        assert!(!log_text.contains("Mk7-"), "a credential reached the log");
        assert!(!audit.contains("Mk7-"), "a credential reached an audit row");
        for output in &seen {
            assert!(!output.contains("Mk7-"), "a credential reached {output}");
        }
        let _ = std::fs::remove_dir_all(running.dir);
    }

    // AEGIS ADR-132 H9: the gateway keeps no session to a remote server, so
    // two gateways that share nothing serve one person's calls in any order,
    // each call its own initialize, notifications/initialized, tools/call.
    #[tokio::test]
    async fn two_gateways_with_no_shared_state_each_serve_calls_over_grpc() {
        let loopback = Loopback::default();
        loopback.accept(MARKER, &["echo"]);
        let url = loopback.start().await;
        let server = || domain::RemoteMcpServer::new("loop", &url, None).expect("server");
        let mut a = start_with(true, vec![server()]).await;
        let mut b = start_with(true, vec![server()]).await;

        for n in 0..4 {
            let running = if n % 2 == 0 { &mut a } else { &mut b };
            let response = running
                .client
                .invoke_tool(operator(call("echo", Some(marker_credential()))))
                .await;
            assert!(response.is_ok(), "call {n} was served: {response:?}");
        }

        let mut shapes: Vec<Vec<String>> = Vec::new();
        for seen in loopback.seen() {
            if seen.method == "initialize" || shapes.is_empty() {
                shapes.push(Vec::new());
            }
            shapes.last_mut().unwrap().push(seen.method);
        }
        let one_call = ["initialize", "notifications/initialized", "tools/call"].map(String::from);
        assert_eq!(
            shapes,
            vec![one_call.to_vec(); 4],
            "each call is its own initialize, notifications/initialized, tools/call"
        );
        let _ = std::fs::remove_dir_all(a.dir);
        let _ = std::fs::remove_dir_all(b.dir);
    }

    // AEGIS ADR-132 H9a: the `_grounding` a remote server answers on the
    // call's `initialize` reaches the caller as `grounding_json`, never
    // inside `result_json`.
    #[tokio::test]
    async fn the_grounding_an_initialize_answers_reaches_invoke_tool_as_grounding_json() {
        let (loopback, mut running) = with_loopback().await;
        let grounding = serde_json::json!({"you": {"instances": [{"slug": "acme", "id": "i-1"}]}});
        loopback.answer_grounding(MARKER, grounding.clone());
        let response = running
            .client
            .invoke_tool(operator(call("echo", Some(marker_credential()))))
            .await
            .expect("served")
            .into_inner();
        println!("grounding_json: {}", response.grounding_json);
        println!("result_json: {}", response.result_json);
        assert!(
            !response.grounding_json.is_empty(),
            "grounding_json carries the initialize's _grounding, got it empty"
        );
        let carried: serde_json::Value =
            serde_json::from_str(&response.grounding_json).expect("grounding_json is JSON");
        assert_eq!(
            carried, grounding,
            "grounding_json carries the initialize's _grounding"
        );
        assert!(
            !response.result_json.contains("_grounding"),
            "result_json never carries _grounding: {}",
            response.result_json
        );
        let result: serde_json::Value = serde_json::from_str(&response.result_json).expect("json");
        assert_eq!(result["content"][0]["text"], r#"{"q":"hello"}"#);
        let _ = std::fs::remove_dir_all(running.dir);
    }

    #[tokio::test]
    async fn no_grounding_or_a_null_one_leaves_grounding_json_empty() {
        let (loopback, mut running) = with_loopback().await;
        let none = running
            .client
            .invoke_tool(operator(call("echo", Some(marker_credential()))))
            .await
            .expect("served")
            .into_inner();
        println!("none answered: grounding_json {:?}", none.grounding_json);
        assert_eq!(
            none.grounding_json, "",
            "no grounding answered leaves grounding_json empty"
        );
        loopback.answer_grounding(MARKER, serde_json::Value::Null);
        let null = running
            .client
            .invoke_tool(operator(call("echo", Some(marker_credential()))))
            .await
            .expect("served")
            .into_inner();
        println!("null answered: grounding_json {:?}", null.grounding_json);
        assert_eq!(
            null.grounding_json, "",
            "a null grounding leaves grounding_json empty"
        );
        assert!(
            !none.result_json.contains("_grounding"),
            "{}",
            none.result_json
        );
        assert!(
            !null.result_json.contains("_grounding"),
            "{}",
            null.result_json
        );
        let _ = std::fs::remove_dir_all(running.dir);
    }
}

#[cfg(test)]
mod own_server {
    use super::*;
    use crate::application::remote_mcp::tests::loopback::Loopback;
    use crate::application::remote_mcp::transport::AddressPolicy;
    use crate::application::RemoteBinding;
    use crate::domain::{CredentialHeader, SensitiveString};
    use crate::infrastructure::errors::RefusalCode;
    use crate::infrastructure::test_tokens::gateway_config_trusting_test_keys;

    fn code_of(err: &crate::infrastructure::errors::GatewayError) -> Option<RefusalCode> {
        match err {
            crate::infrastructure::errors::GatewayError::Refused { code, .. } => Some(*code),
            _ => None,
        }
    }

    async fn state_with(servers: Vec<domain::RemoteMcpServer>) -> (AppState, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("gw-own-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let url = format!("sqlite://{}", dir.join("gateway.db").display());
        let mut config = gateway_config_trusting_test_keys(&url);
        config.mcp_servers = servers;
        let (state, _jti) = build_state_dialling(config, AddressPolicy::LoopbackForTests)
            .await
            .expect("build state");
        (state, dir)
    }

    #[tokio::test]
    async fn one_own_server_list_failure_is_the_refusal_not_an_empty_list() {
        let (state, dir) = state_with(Vec::new()).await;
        let err = state
            .invocation_service
            .list_remote_tools(vec![RemoteBinding {
                server: "mine".to_string(),
                credential: Some(SensitiveString::new("token")),
                server_url: "http://10.0.0.5/mcp".to_string(),
                headers: vec![CredentialHeader {
                    name: "X-Api-Key".to_string(),
                    value: SensitiveString::new("header-secret"),
                }],
            }])
            .await
            .expect_err("the failure is the answer");
        assert_eq!(code_of(&err), Some(RefusalCode::ServiceUnavailable));
        assert!(
            err.to_string().contains(
                "Your server 'mine' at 10.0.0.5 cannot be reached from this platform: it is not https on port 443."
            ),
            "{err}"
        );
        assert!(!err.to_string().contains("header-secret"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn any_other_listing_leaves_a_failure_out() {
        let loopback = Loopback::default();
        loopback.accept("tok", &["echo"]);
        let url = loopback.start().await;
        let server = domain::RemoteMcpServer::new("loop", &url, None).expect("server");
        let (state, dir) = state_with(vec![server]).await;
        let tools = state
            .invocation_service
            .list_remote_tools(vec![
                RemoteBinding {
                    server: "loop".to_string(),
                    credential: Some(SensitiveString::new("tok")),
                    server_url: String::new(),
                    headers: Vec::new(),
                },
                RemoteBinding {
                    server: "mine".to_string(),
                    credential: Some(SensitiveString::new("tok")),
                    server_url: "http://10.0.0.5/mcp".to_string(),
                    headers: Vec::new(),
                },
            ])
            .await
            .expect("the other server's failure is left out");
        let names: Vec<_> = tools.into_iter().map(|tool| tool.name).collect();
        assert_eq!(names, vec!["loop.echo".to_string()]);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn the_audit_event_names_the_tool_and_not_the_url_or_headers() {
        let (state, dir) = state_with(Vec::new()).await;
        let err = state
            .invocation_service
            .invoke_remote_tool(
                "exec-own",
                &domain::ActingIdentity::default(),
                "linear",
                "issues",
                serde_json::json!({}),
                Some(SensitiveString::new("bearer-secret-marker")),
                "https://10.0.0.5/mcp",
                vec![CredentialHeader {
                    name: "X-Api-Key".to_string(),
                    value: SensitiveString::new("header-secret-marker"),
                }],
            )
            .await
            .expect_err("private address");
        assert_eq!(code_of(&err), Some(RefusalCode::ServiceUnavailable));
        assert!(
            err.to_string().contains("it is not a public address"),
            "{err}"
        );
        let pool =
            sqlx::SqlitePool::connect(&format!("sqlite://{}", dir.join("gateway.db").display()))
                .await
                .expect("audit db");
        let rows: Vec<(String, String)> =
            sqlx::query_as("SELECT event_type, payload FROM gateway_events ORDER BY id")
                .fetch_all(&pool)
                .await
                .expect("audit rows");
        let audit = rows
            .into_iter()
            .map(|(kind, payload)| format!("{kind} {payload}\n"))
            .collect::<String>();
        assert!(audit.contains("RemoteToolInvoked"), "{audit}");
        assert!(audit.contains("linear.issues"), "{audit}");
        assert!(!audit.contains("10.0.0.5"), "{audit}");
        assert!(!audit.contains("header-secret-marker"), "{audit}");
        assert!(!audit.contains("bearer-secret-marker"), "{audit}");
        assert!(!audit.contains("https://"), "{audit}");
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod graceful_shutdown_tests {
    //! A stop sends SIGTERM to the gateway, PID 1 of its container. A PID 1
    //! with no handler ignores it, so every stop waited out podman's stop
    //! timeout and ended in SIGKILL. The gateway now ends both servers on
    //! SIGTERM and exits.

    use super::*;
    use crate::infrastructure::test_tokens::gateway_config_trusting_test_keys;

    #[tokio::test]
    async fn sigterm_ends_both_servers_and_the_serve_returns() {
        let dir = std::env::temp_dir().join(format!("gw-term-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let url = format!("sqlite://{}", dir.join("gateway.db").display());
        let config = gateway_config_trusting_test_keys(&url);
        let (state, _jti) = build_state(config.clone()).await.expect("build state");
        let app = build_http_router(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind http");
        let http_port = listener.local_addr().expect("addr").port();
        let grpc_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind grpc");
        let grpc_server = grpc_server_builder(None).expect("grpc server");

        // The handlers are in place before any signal is sent: a SIGTERM
        // now is the gateway's, not the default that ends the test binary.
        let shutdown = shutdown_signal().expect("install the signal handlers");
        let serving = tokio::spawn(serve_until(
            listener,
            app,
            grpc_listener,
            grpc_server,
            GatewayGrpcService::new(state),
            shutdown,
        ));

        let health = format!("http://127.0.0.1:{http_port}/health");
        let up = reqwest::get(&health).await.expect("health while serving");
        assert_eq!(up.status(), reqwest::StatusCode::OK);

        let sent = std::process::Command::new("kill")
            .args(["-TERM", &std::process::id().to_string()])
            .status()
            .expect("kill");
        assert!(sent.success(), "kill -TERM on the test process");

        let ended = tokio::time::timeout(std::time::Duration::from_secs(5), serving).await;
        let _ = std::fs::remove_dir_all(dir);
        let result = ended.expect("the serve returns within 5 s of SIGTERM");
        result
            .expect("the serve task")
            .expect("the serve ends without error");
        assert!(
            reqwest::get(&health).await.is_err(),
            "the HTTP listener is closed once the serve has returned"
        );
    }
}

#[cfg(test)]
mod session_responses_tests {
    //! The operator plane never hands out a session's security token, on the
    //! list or by id, and an operator bound to a tenant reaches by id only the
    //! sessions its list would show: its own and the system's. Another
    //! tenant's session answers 404, as an id that does not exist would.

    use super::*;
    use crate::domain::SealSessionStatus;
    use crate::infrastructure::test_tokens::{
        gateway_config_trusting_test_keys, operator_authorization_for_tenant,
    };
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};
    use tower::ServiceExt;

    /// Every session's token starts with this, so a body that carries any
    /// session's token contains it.
    const TOKEN_MARK: &str = "never-served-session-token";

    async fn app_with(sessions: &[(&str, Option<&str>)]) -> (Router, AppState, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("gw-sessions-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let url = format!("sqlite://{}", dir.join("gateway.db").display());
        let (state, _jti) = build_state(gateway_config_trusting_test_keys(&url))
            .await
            .expect("build state");
        for (execution_id, tenant) in sessions {
            state
                .seal_sessions
                .save(SealSessionRecord {
                    execution_id: execution_id.to_string(),
                    agent_id: "agent".to_string(),
                    security_context: "ctx".to_string(),
                    public_key_b64: "AAAA".to_string(),
                    security_token: format!("{TOKEN_MARK}-{execution_id}"),
                    session_status: SealSessionStatus::Active,
                    expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
                    allowed_tool_patterns: vec!["*".to_string()],
                    tenant_id: tenant.map(str::to_string),
                    volumes: None,
                })
                .await
                .expect("save session");
        }
        (build_http_router(state.clone()), state, dir)
    }

    async fn call(
        app: &Router,
        method: Method,
        path: &str,
        tenant: Option<&str>,
    ) -> (StatusCode, String) {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", operator_authorization_for_tenant(tenant))
            .body(Body::empty())
            .expect("request");
        let response = app.clone().oneshot(request).await.expect("oneshot");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body");
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    #[tokio::test]
    async fn the_session_list_never_carries_a_security_token() {
        let (app, _state, dir) =
            app_with(&[("exec-a", Some("tenant-a")), ("exec-sys", None)]).await;
        for tenant in [Some("tenant-a"), None] {
            let (status, body) = call(&app, Method::GET, "/v1/seal/sessions", tenant).await;
            assert_eq!(status, StatusCode::OK, "list as {tenant:?}: {body}");
            assert!(
                body.contains("exec-a"),
                "list as {tenant:?} lists the session: {body}"
            );
            assert!(
                !body.contains(TOKEN_MARK),
                "list as {tenant:?} served a session's security token"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a_session_read_by_id_never_carries_its_security_token() {
        let (app, _state, dir) = app_with(&[("exec-a", Some("tenant-a"))]).await;
        let (status, body) = call(
            &app,
            Method::GET,
            "/v1/seal/sessions/exec-a",
            Some("tenant-a"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "owner reads its session: {body}");
        assert!(body.contains("exec-a"), "the session is served: {body}");
        assert!(
            !body.contains(TOKEN_MARK),
            "read by id served the security token"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn another_tenants_session_is_not_found_by_id() {
        let (app, state, dir) = app_with(&[("exec-a", Some("tenant-a"))]).await;

        let (status, body) = call(
            &app,
            Method::GET,
            "/v1/seal/sessions/exec-a",
            Some("tenant-b"),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "another tenant reads it by id: {body}"
        );
        assert!(!body.contains(TOKEN_MARK), "the refusal carries no token");

        let (status, body) = call(
            &app,
            Method::DELETE,
            "/v1/seal/sessions/exec-a",
            Some("tenant-b"),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "another tenant revokes it by id: {body}"
        );
        let session = state
            .seal_sessions
            .find_by_execution_id("exec-a")
            .await
            .expect("find")
            .expect("the session is still there");
        assert_eq!(
            session.session_status,
            SealSessionStatus::Active,
            "another tenant's revoke left the session active"
        );

        let (status, _) = call(
            &app,
            Method::DELETE,
            "/v1/seal/sessions/exec-a",
            Some("tenant-a"),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "the owner revokes it");
        let _ = std::fs::remove_dir_all(dir);
    }
}
