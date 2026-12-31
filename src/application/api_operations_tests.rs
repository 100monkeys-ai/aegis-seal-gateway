//! One operation of a stored REST API, called for a provider registration
//! (AEGIS ADR-157, Update of 2026-12-30, R2 to R5, R7 and R11).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::Router;
use serde_json::{json, Value};

use crate::application::api_operations::{
    ApiAnswer, ApiOperationCall, ApiOperationService, HandedConnection, RegistrationOwner,
};
use crate::application::CredentialResolver;
use crate::domain::{
    ApiSpec, ApiSpecId, ApiSpecRepository, ApiSpecSummary, CredentialRef, CredentialResolutionPath,
    OperationSpec, SensitiveString, SpecForCalls,
};
use crate::infrastructure::errors::{GatewayError, RefusalCode};
use crate::infrastructure::http_client::{HttpClient, MAX_ANSWER_BYTES};
use crate::infrastructure::test_tokens::gateway_config_trusting_test_keys;

use RegistrationOwner::{Platform, Workspace};

const CONNECTION: &str = "connection-made-for-this-test";

struct Stored(Vec<ApiSpec>);

#[async_trait]
impl ApiSpecRepository for Stored {
    async fn save(&self, _: ApiSpec) -> Result<(), GatewayError> {
        unreachable!("a call only reads")
    }
    async fn insert(&self, _: ApiSpec) -> Result<bool, GatewayError> {
        unreachable!("a call only reads")
    }
    async fn find_by_id(&self, _: ApiSpecId) -> Result<Option<ApiSpec>, GatewayError> {
        unreachable!("a call reads no document")
    }
    async fn find_for_calls(&self, id: ApiSpecId) -> Result<Option<SpecForCalls>, GatewayError> {
        let found = self.0.iter().find(|spec| spec.id == id);
        Ok(found.map(|spec| SpecForCalls {
            id: spec.id,
            name: spec.name.clone(),
            base_url: spec.base_url.clone(),
            operations: spec.operations.clone(),
            credential_path: spec.credential_path.clone(),
            tenant_id: spec.tenant_id.clone(),
        }))
    }
    async fn find_by_source_url(&self, _: &str) -> Result<Option<SpecForCalls>, GatewayError> {
        unreachable!("a call finds an API by its id")
    }
    async fn list_for_tenant(&self, _: Option<&str>) -> Result<Vec<ApiSpecSummary>, GatewayError> {
        unreachable!("a call finds an API by its id")
    }
    async fn delete(&self, _: ApiSpecId) -> Result<(), GatewayError> {
        unreachable!("a call only reads")
    }
}

#[derive(Clone, Default)]
struct Seen(Arc<Mutex<Vec<(String, HeaderMap)>>>);

impl Seen {
    /// Each request as `METHOD address body`.
    fn lines(&self) -> Vec<String> {
        let seen = self.0.lock().expect("requests");
        seen.iter().map(|(line, _)| line.clone()).collect()
    }

    fn header(&self, name: &str) -> String {
        let seen = self.0.lock().expect("requests");
        let (_, headers) = seen.last().expect("a request");
        headers[name].to_str().expect("text").to_string()
    }
}

/// A server that answers every request with `status` and `body`.
async fn answering(status: u16, body: impl Into<String>) -> (String, Seen) {
    let body = body.into();
    let seen = Seen::default();
    let recorded = seen.clone();
    let router = Router::new().fallback(
        move |method: Method, uri: Uri, headers: HeaderMap, asked: String| {
            let line = format!("{method} {uri} {asked}");
            recorded.0.lock().expect("requests").push((line, headers));
            let status = StatusCode::from_u16(status).expect("a status");
            let location = [("location", "https://elsewhere.example.test/")];
            std::future::ready((status, location, body.clone()))
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let base = format!("http://{}", listener.local_addr().expect("local addr"));
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (base, seen)
}

fn stored(base: &str, tenant: Option<&str>, credential_path: CredentialResolutionPath) -> ApiSpec {
    let operations = [
        ("repos/get", "GET", "/repos/{owner}/{repo}"),
        ("repos/update", "PATCH", "/repos/{owner}/{repo}"),
        ("repos/list", "GET", "/repos"),
    ];
    let mut spec = ApiSpec::new(
        "forge".to_string(),
        base.replacen("http://", "https://", 1),
        None,
        json!({}),
        HashMap::from(operations.map(|(id, method, path)| {
            let operation = OperationSpec {
                operation_id: id.to_string(),
                method: method.to_string(),
                path: path.to_string(),
            };
            (id.to_string(), operation)
        })),
        credential_path,
    )
    .expect("a valid API");
    spec.tenant_id = tenant.map(str::to_string);
    spec
}

fn user_bound(provider: &str) -> CredentialResolutionPath {
    CredentialResolutionPath::UserBound {
        provider: provider.to_string(),
    }
}

fn static_ref() -> CredentialResolutionPath {
    CredentialResolutionPath::StaticRef(CredentialRef {
        key: "team/api".to_string(),
    })
}

fn connection(provider: &str) -> Option<HandedConnection> {
    Some(HandedConnection {
        provider: provider.to_string(),
        token: SensitiveString::new(CONNECTION),
    })
}

struct Forge {
    service: ApiOperationService,
    api: ApiSpecId,
    seen: Seen,
}

impl Forge {
    /// An API stored for everybody, reached with a connection of `forge`.
    async fn answering(status: u16, body: impl Into<String>) -> Self {
        Self::stored_for(None, user_bound("forge"), status, body).await
    }

    async fn stored_for(
        tenant: Option<&str>,
        credential_path: CredentialResolutionPath,
        status: u16,
        body: impl Into<String>,
    ) -> Self {
        let (base, seen) = answering(status, body).await;
        let (openbao, _) = answering(200, r#"{"data":{"data":{"token":"stored-token"}}}"#).await;
        let mut config = gateway_config_trusting_test_keys("sqlite::memory:");
        config.openbao_addr = Some(openbao);
        config.openbao_token = Some("openbao-test-token".to_string());
        let spec = stored(&base, tenant, credential_path);
        let api = spec.id;
        let service = ApiOperationService::new(
            Arc::new(Stored(vec![spec])),
            HttpClient::loopback_for_tests().expect("client"),
            CredentialResolver::new(config),
        );
        Self { service, api, seen }
    }

    /// A call of the platform's registration, with its person's connection.
    fn call(&self, operation_id: &str, parameters: Value) -> ApiOperationCall {
        ApiOperationCall {
            execution_id: "exec-1".to_string(),
            tenant: Some("tenant-a".to_string()),
            api: self.api,
            operation_id: operation_id.to_string(),
            parameters,
            owner: Platform,
            read_only: false,
            connection: connection("forge"),
            slash_parameters: Vec::new(),
        }
    }

    async fn read(&self) -> Result<ApiAnswer, GatewayError> {
        let call = self.call("repos/get", json!({"owner": "acme", "repo": "web"}));
        self.service.call(call).await
    }
}

#[tokio::test]
async fn a_value_fills_the_path_and_goes_nowhere_else() {
    let forge = Forge::answering(200, "{}").await;
    for (operation, parameters) in [
        ("repos/get", json!({"owner": "a b", "repo": 7, "page": 2})),
        (
            "repos/update",
            json!({"owner": "acme", "repo": "web", "topics": [], "private": true}),
        ),
        ("repos/list", json!({})),
    ] {
        let call = forge.call(operation, parameters);
        forge.service.call(call).await.expect(operation);
    }
    assert_eq!(
        forge.seen.lines(),
        [
            "GET /repos/a%20b/7?page=2 ",
            "PATCH /repos/acme/web {\"private\":true,\"topics\":[]}",
            "GET /repos ",
        ]
    );
    assert_eq!(
        forge.seen.header("authorization"),
        format!("Bearer {CONNECTION}")
    );
    assert_eq!(forge.seen.header("user-agent"), "aegis-seal-gateway");
}

#[tokio::test]
async fn a_path_value_that_would_leave_its_place_sends_nothing() {
    let forge = Forge::answering(200, "{}").await;
    let refused = |parameters: Value, slash: &[&str]| {
        let mut call = forge.call("repos/get", parameters);
        call.slash_parameters = slash.iter().map(|name| name.to_string()).collect();
        forge.service.call(call)
    };
    for value in ["", ".", "..", "a/b", "a\\b", "a\nb", "a\u{0}"] {
        let answer = refused(json!({"owner": "acme", "repo": value}), &[]).await;
        let code = answer.err().and_then(|err| err.refusal_code());
        assert_eq!(code, Some(RefusalCode::InvalidArguments), "{value:?}");
    }
    for value in ["a/../b", "/a", "a/", "a//b", "a/b\\c"] {
        let answer = refused(json!({"owner": "acme", "repo": value}), &["repo"]).await;
        let code = answer.err().and_then(|err| err.refusal_code());
        assert_eq!(code, Some(RefusalCode::InvalidArguments), "{value:?}");
    }
    for parameters in [
        json!({"owner": "acme"}),
        json!({"owner": "acme", "repo": null}),
        json!({"owner": "acme", "repo": ["web"]}),
        json!(["acme", "web"]),
    ] {
        let answer = refused(parameters.clone(), &[]).await;
        let code = answer.err().and_then(|err| err.refusal_code());
        assert_eq!(code, Some(RefusalCode::InvalidArguments), "{parameters}");
    }
    assert!(forge.seen.lines().is_empty(), "{:?}", forge.seen.lines());

    refused(json!({"owner": "%2e%2e", "repo": "a/b"}), &["repo"])
        .await
        .expect("both are ordinary values, encoded");
    assert_eq!(forge.seen.lines(), ["GET /repos/%252e%252e/a%2Fb "]);
}

/// The platform's registration reaches an API stored for everybody, and a
/// workspace's one stored for that workspace. Any other reads as not there.
#[tokio::test]
async fn a_registration_reaches_only_the_apis_it_may_name() {
    for (stored_for, owner, tenant, reached) in [
        (None, Platform, "tenant-a", true),
        (Some("tenant-a"), Platform, "tenant-a", false),
        (Some("tenant-a"), Workspace, "tenant-a", true),
        (Some("tenant-a"), Workspace, "tenant-b", false),
        (None, Workspace, "tenant-a", false),
    ] {
        let path = match stored_for {
            None => user_bound("forge"),
            Some(_) => static_ref(),
        };
        let forge = Forge::stored_for(stored_for, path, 200, "{}").await;
        let mut call = forge.call("repos/list", json!({}));
        call.owner = owner;
        call.tenant = Some(tenant.to_string());
        if owner == Workspace {
            call.connection = None;
        }
        let called = forge.service.call(call).await.map(|_| ());
        let described = forge
            .service
            .describe(forge.api, owner, Some(tenant))
            .await
            .map(|_| ());
        for answer in [called, described] {
            let code = answer.err().and_then(|err| err.refusal_code());
            let expected = (!reached).then_some(RefusalCode::NotFound);
            assert_eq!(code, expected, "{stored_for:?} {owner:?} {tenant}");
        }
        assert_eq!(
            forge.seen.lines().len(),
            usize::from(reached),
            "{stored_for:?} {owner:?} {tenant}"
        );
    }
}

/// A call that names no tenant is no workspace's.
#[tokio::test]
async fn a_workspaces_registration_without_a_workspace_reaches_nothing() {
    let forge = Forge::answering(200, "{}").await;
    let mut call = forge.call("repos/list", json!({}));
    call.owner = Workspace;
    call.tenant = None;
    call.connection = None;
    let answer = forge.service.call(call).await;
    let code = answer.err().and_then(|err| err.refusal_code());
    assert_eq!(code, Some(RefusalCode::NotFound));
    assert!(forge.seen.lines().is_empty());
}

/// An API stored for everybody carries its caller's connection and never a
/// credential of the platform; a workspace's API the other way round.
#[tokio::test]
async fn an_api_with_the_wrong_kind_of_credential_gets_no_request() {
    let delegated = || CredentialResolutionPath::HumanDelegated {
        target_service: "forge".to_string(),
    };
    let auto = || CredentialResolutionPath::Auto {
        system_jit_openbao_engine_path: "aws".to_string(),
        system_jit_role: "r".to_string(),
        target_service: "forge".to_string(),
    };
    for (stored_for, owner, path) in [
        (None, Platform, static_ref()),
        (None, Platform, delegated()),
        (None, Platform, auto()),
        (Some("tenant-a"), Workspace, user_bound("forge")),
        (Some("tenant-a"), Workspace, delegated()),
        (Some("tenant-a"), Workspace, auto()),
    ] {
        let label = format!("{stored_for:?} {path:?}");
        let forge = Forge::stored_for(stored_for, path, 200, "{}").await;
        for connection in [connection("forge"), None] {
            let mut call = forge.call("repos/list", json!({}));
            call.owner = owner;
            call.connection = connection;
            assert!(forge.service.call(call).await.is_err(), "{label}");
        }
        let described = forge
            .service
            .describe(forge.api, owner, Some("tenant-a"))
            .await;
        assert!(described.is_err(), "{label}");
        assert!(forge.seen.lines().is_empty(), "{label}");
    }
}

#[tokio::test]
async fn a_connection_goes_only_to_an_api_of_its_provider() {
    let forge = Forge::answering(200, "{}").await;
    for (handed, code) in [
        (connection("another"), RefusalCode::InvalidArguments),
        (connection("forge-app"), RefusalCode::InvalidArguments),
        (None, RefusalCode::CredentialBindingRequired),
    ] {
        let mut call = forge.call("repos/list", json!({}));
        call.connection = handed;
        let answer = forge.service.call(call).await;
        assert_eq!(answer.err().and_then(|err| err.refusal_code()), Some(code));
    }
    assert!(forge.seen.lines().is_empty());

    let own = Forge::stored_for(Some("tenant-a"), static_ref(), 200, "{}").await;
    let mut call = own.call("repos/list", json!({}));
    call.owner = Workspace;
    let answer = own.service.call(call).await;
    assert_eq!(
        answer.err().and_then(|err| err.refusal_code()),
        Some(RefusalCode::InvalidArguments),
        "a workspace's own API was handed a person's connection"
    );
    assert!(own.seen.lines().is_empty());

    let mut call = own.call("repos/list", json!({}));
    call.owner = Workspace;
    call.connection = None;
    own.service
        .call(call)
        .await
        .expect("its stored credential");
    assert_eq!(own.seen.header("authorization"), "Bearer stored-token");
}

/// What a call says it does is held against the method the API lists.
#[tokio::test]
async fn a_call_that_only_reads_changes_nothing() {
    let forge = Forge::answering(200, "{}").await;
    let whole = json!({"owner": "acme", "repo": "web"});
    let mut call = forge.call("repos/update", whole.clone());
    call.read_only = true;
    let answer = forge.service.call(call).await;
    assert_eq!(
        answer.err().and_then(|err| err.refusal_code()),
        Some(RefusalCode::InvalidArguments)
    );
    assert!(forge.seen.lines().is_empty());

    let mut call = forge.call("repos/get", whole);
    call.read_only = true;
    forge.service.call(call).await.expect("a GET reads");
    assert_eq!(forge.seen.lines(), ["GET /repos/acme/web "]);
}

/// Every status is answered as it came; the caller decides what it means.
#[tokio::test]
async fn an_answer_holds_its_status_and_its_body_or_the_providers_words() {
    let said = |message: &str| json!({"message": message}).to_string();
    for (status, body, holds, message) in [
        (200, r#"{"id":7}"#.to_string(), Some(json!({"id": 7})), ""),
        (200, "[]".to_string(), Some(json!([])), ""),
        (204, String::new(), None, ""),
        (200, String::new(), None, ""),
        (301, said("Moved Permanently"), None, "Moved Permanently"),
        (404, said("Not Found"), None, "Not Found"),
        (
            422,
            r#"{"error":{"message":"No such rule"}}"#.to_string(),
            None,
            "No such rule",
        ),
        (500, "<html>an error page</html>".to_string(), None, ""),
        (403, String::new(), None, ""),
    ] {
        let forge = Forge::answering(status, body.clone()).await;
        let answer = forge.read().await.expect("answered");
        assert_eq!(answer.status, status, "{body}");
        assert_eq!(answer.body, holds, "{status} {body}");
        assert_eq!(answer.message, message, "{status} {body}");
        assert_eq!(forge.seen.lines().len(), 1, "{status}: followed");
    }

    let page = Forge::answering(200, "<html>signed out</html>").await;
    let code = page.read().await.err().and_then(|err| err.refusal_code());
    assert_eq!(code, Some(RefusalCode::RemoteToolError));
}

#[tokio::test]
async fn the_providers_words_are_short_and_hold_no_credential() {
    let words = format!("bad\u{7}\r\n token {CONNECTION} {}", "x".repeat(400));
    let forge = Forge::answering(401, json!({"message": words}).to_string()).await;
    let message = forge.read().await.expect("answered").message;
    assert!(message.starts_with("bad token [redacted] xxx"), "{message}");
    assert_eq!(message.chars().count(), 300);

    let echoed = json!({"seen": format!("Bearer {CONNECTION}")}).to_string();
    let forge = Forge::answering(200, echoed).await;
    let body = forge.read().await.expect("answered").body.expect("a body");
    assert!(!body.to_string().contains(CONNECTION), "{body}");
}

#[tokio::test]
async fn an_answer_over_the_limit_is_refused() {
    let quoted = |bytes: usize| format!("\"{}\"", "x".repeat(bytes - 2));
    let limit = MAX_ANSWER_BYTES as usize;
    let forge = Forge::answering(200, quoted(limit)).await;
    forge.read().await.expect("an answer at the limit");
    let forge = Forge::answering(200, quoted(limit + 1)).await;
    let code = forge.read().await.err().and_then(|err| err.refusal_code());
    assert_eq!(code, Some(RefusalCode::LimitExceeded));
}

#[tokio::test]
async fn a_description_names_each_operation_with_its_method_and_path_values() {
    let forge = Forge::answering(200, "{}").await;
    let mut api = forge
        .service
        .describe(forge.api, Platform, Some("tenant-a"))
        .await
        .expect("described");
    api.operations.sort_by(|a, b| a.id.cmp(&b.id));
    let told: Vec<_> = api
        .operations
        .iter()
        .map(|operation| {
            format!(
                "{} {} {}",
                operation.id,
                operation.method,
                operation.path_parameters.join(",")
            )
        })
        .collect();
    assert_eq!(
        told,
        [
            "repos/get GET owner,repo",
            "repos/list GET ",
            "repos/update PATCH owner,repo",
        ]
    );
    assert_eq!(api.provider.as_deref(), Some("forge"));
    assert!(forge.seen.lines().is_empty(), "a description calls nothing");
}
