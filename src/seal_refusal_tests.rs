//! Each refusal of a SEAL call carries the numeric code of its own kind and
//! that code's HTTP status, in the standard error answer (DEC-88 clause 9, A5;
//! ADR-088 S5), whatever words the caller put into the call.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::Router;
use base64::Engine;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use tower::ServiceExt;

use crate::application::remote_mcp::tests::CapturedLogs;
use crate::domain::security_context::{Capability, SecurityContext};
use crate::domain::{EphemeralCliTool, SealSessionRecord, SealSessionStatus, SessionVolume};
use crate::infrastructure::errors::GatewayError;
use crate::infrastructure::test_tokens::{
    gateway_config_trusting_test_keys, now, sign_rs256, trusted_key, untrusted_key,
    ACCEPTED_AUDIENCE, TRUSTED_ISSUER,
};
use crate::presentation::control_plane::error_response;
use crate::presentation::state::AppState;
use crate::{build_http_router, build_state};

/// The context the sessions name.
const CONTEXT: &str = "refusal-codes";
/// A tool no capability of [`CONTEXT`] matches. It is named with words other
/// refusals speak of, as the other tools and arguments here are.
const UNMATCHED_TOOL: &str = "timestamp.signature";

/// CLI tools that print as many bytes as their last argument says, and ten
/// more on stderr. [`CONTEXT`] allows the first a response of 100 bytes.
const LIMITED_TOOL: &str = "print.limited";
const UNLIMITED_TOOL: &str = "print.unlimited";

/// A stand-in for the container CLI, which runs the tools above.
fn printing_container_cli(dir: &std::path::Path) -> String {
    use std::os::unix::fs::PermissionsExt;
    let cli = dir.join("container-cli");
    std::fs::write(
        &cli,
        "#!/bin/sh\n[ \"$1\" = run ] || exit 0\nfor n; do :; done\nhead -c \"$n\" /dev/zero | tr '\\0' a\nprintf eeeeeeeeee >&2\n",
    )
    .expect("stand-in");
    std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    cli.display().to_string()
}

struct Gateway {
    state: AppState,
    app: Router,
    dir: std::path::PathBuf,
    key: SigningKey,
}

impl Gateway {
    /// A gateway that holds [`CONTEXT`] and one session for each of `exec-1`
    /// (active), `exec-revoked`, `exec-expired`, `exec-narrow` (its own tool
    /// patterns admit `fs.*`) and `exec-no-context` (its context is not
    /// registered).
    async fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("gw-seal-refusal-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let url = format!("sqlite://{}", dir.join("gateway.db").display());
        let mut config = gateway_config_trusting_test_keys(&url);
        config.container_cli = printing_container_cli(&dir);
        let (state, _jti) = build_state(config).await.expect("build state");
        for name in [LIMITED_TOOL, UNLIMITED_TOOL] {
            state
                .cli_tools
                .save(EphemeralCliTool {
                    name: name.to_string(),
                    description: "prints".to_string(),
                    docker_image: "example/print:1".to_string(),
                    allowed_subcommands: vec!["run".to_string()],
                    require_semantic_judge: false,
                    default_timeout_seconds: 30,
                    registry_credential_path: None,
                    credential: None,
                    egress_hosts: vec![],
                    tenant_id: Some("tenant-a".to_string()),
                })
                .await
                .expect("register");
        }
        state
            .security_contexts
            .save(context())
            .await
            .expect("save context");
        let gateway = Self {
            app: build_http_router(state.clone()),
            state,
            dir,
            key: SigningKey::from_bytes(&[7u8; 32]),
        };
        gateway.session("exec-1", |_| {}).await;
        gateway
            .session("exec-revoked", |s| {
                s.session_status = SealSessionStatus::Revoked;
            })
            .await;
        gateway
            .session("exec-expired", |s| {
                s.expires_at = Utc::now() - Duration::minutes(5);
            })
            .await;
        gateway
            .session("exec-narrow", |s| {
                s.allowed_tool_patterns = vec!["fs.*".to_string()];
            })
            .await;
        gateway
            .session("exec-no-context", |s| {
                s.security_context = "not-registered".to_string();
            })
            .await;
        gateway
    }

    async fn session(&self, execution_id: &str, change: impl FnOnce(&mut SealSessionRecord)) {
        let mut session = SealSessionRecord {
            execution_id: execution_id.to_string(),
            agent_id: "agent-1".to_string(),
            security_context: CONTEXT.to_string(),
            public_key_b64: base64::engine::general_purpose::STANDARD
                .encode(self.key.verifying_key().to_bytes()),
            security_token: String::new(),
            session_status: SealSessionStatus::Active,
            expires_at: Utc::now() + Duration::hours(1),
            allowed_tool_patterns: vec!["*".to_string()],
            tenant_id: Some("tenant-a".to_string()),
            volumes: Some(vec![SessionVolume {
                volume_id: "vol-1".to_string(),
                mount_path: "/workspace".to_string(),
                read_only: true,
            }]),
        };
        change(&mut session);
        self.state
            .seal_sessions
            .save(session)
            .await
            .expect("save session");
    }

    /// The envelope of `payload` under `token`, made at `at` and signed with
    /// the sessions' key, as it is on the wire.
    fn envelope_at(&self, token: &str, payload: Value, at: DateTime<Utc>) -> Value {
        let signed = serde_json_canonicalizer::to_vec(&json!({
            "payload": payload,
            "security_token": token,
            "timestamp": at.timestamp(),
        }))
        .expect("JCS");
        let signature = self.key.sign(&signed);
        json!({
            "protocol": "seal/v1",
            "security_token": token,
            "signature": base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
            "payload": payload,
            "timestamp": at.to_rfc3339_opts(SecondsFormat::Millis, true),
        })
    }

    fn envelope(&self, token: &str, payload: Value) -> Value {
        self.envelope_at(token, payload, Utc::now())
    }

    /// A call of `tool` in `exec-1` that only the policy can refuse.
    fn call(&self, tool: &str, arguments: Value) -> Value {
        self.envelope(&token(claims("exec-1")), tool_call(tool, arguments))
    }

    /// The status of `body`'s answer, and the answer's text.
    async fn post(&self, content_type: &str, body: impl Into<Body>) -> (StatusCode, String) {
        self.post_to("/v1/seal/invoke", content_type, body).await
    }

    /// The status and the text of the answer of `path` to `body`.
    async fn post_to(
        &self,
        path: &str,
        content_type: &str,
        body: impl Into<Body>,
    ) -> (StatusCode, String) {
        let request = Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", content_type)
            .body(body.into())
            .expect("request");
        let answer = self.app.clone().oneshot(request).await.expect("router");
        let status = answer.status();
        let body = axum::body::to_bytes(answer.into_body(), 1024 * 1024)
            .await
            .expect("read the answer");
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    async fn send(&self, envelope: &Value) -> (StatusCode, String) {
        self.post("application/json", envelope.to_string()).await
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn capability(tool_pattern: &str) -> Capability {
    Capability {
        tool_pattern: tool_pattern.to_string(),
        path_allowlist: None,
        command_allowlist: None,
        subcommand_allowlist: None,
        domain_allowlist: None,
        max_response_size: None,
        rate_limit: None,
    }
}

fn context() -> SecurityContext {
    SecurityContext {
        name: CONTEXT.to_string(),
        capabilities: vec![
            Capability {
                path_allowlist: Some(vec!["/workspace".into()]),
                ..capability("fs.*")
            },
            Capability {
                command_allowlist: Some(vec!["git".to_string()]),
                subcommand_allowlist: Some(
                    [("git".to_string(), vec!["status".to_string()])].into(),
                ),
                ..capability("cmd.run")
            },
            Capability {
                domain_allowlist: Some(vec!["example.com".to_string()]),
                ..capability("web.*")
            },
            Capability {
                max_response_size: Some(100),
                ..capability(LIMITED_TOOL)
            },
            capability(UNLIMITED_TOOL),
        ],
        deny_list: vec!["fs.signature".to_string()],
        description: String::new(),
        tenant_id: None,
        cli_egress: Default::default(),
        source: Default::default(),
    }
}

/// The claims of a token that passes every check, for the session
/// `execution_id`.
fn claims(execution_id: &str) -> Value {
    json!({
        "iss": TRUSTED_ISSUER,
        "aud": ACCEPTED_AUDIENCE,
        "exp": now() + 3600,
        "iat": now(),
        "jti": uuid::Uuid::new_v4().to_string(),
        "sub": "agent-1",
        "exec_id": execution_id,
        "scp": CONTEXT,
        "wid": "container-1",
        "tenant_id": "tenant-a",
    })
}

fn token(claims: Value) -> String {
    sign_rs256(trusted_key(), &claims)
}

/// A token of `exec-1` with `claim` set to `value`, or left out for `None`.
fn token_with(claim: &str, value: Option<Value>) -> String {
    let mut claims = claims("exec-1");
    match value {
        Some(value) => claims[claim] = value,
        None => {
            claims.as_object_mut().expect("claims").remove(claim);
        }
    }
    token(claims)
}

fn tool_call(tool: &str, arguments: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": "req-1",
        "method": "tools/call",
        "params": { "name": tool, "arguments": arguments },
    })
}

/// `envelope` with its member `name` set to `value` after it was signed.
fn changed(mut envelope: Value, name: &str, value: Value) -> Value {
    envelope[name] = value;
    envelope
}

/// What is wrong with an answer that should be the standard error answer with
/// `code` and `status`, or `None`.
fn wrong(case: &str, answer: &(StatusCode, String), status: u16, code: u32) -> Option<String> {
    let body: Value = serde_json::from_str(&answer.1).unwrap_or(Value::Null);
    let right = answer.0.as_u16() == status
        && body["protocol"] == "seal/v1"
        && body["status"] == "error"
        && body["error"]["code"] == code
        && body["error"]["message"].is_string()
        && body["error"]["timestamp"].is_string()
        && body["error"]["request_id"].is_string();
    (!right).then(|| {
        format!(
            "{case}: expected {status} with {code}, got {} {}",
            answer.0, answer.1
        )
    })
}

/// Sends each case's envelope and reports every answer that is not the
/// standard error answer with the case's status and code.
async fn each_is_refused(gateway: &Gateway, cases: Vec<(&str, Value, u16, u32)>) {
    let mut wrongs = Vec::new();
    for (case, envelope, status, code) in cases {
        let answer = gateway.send(&envelope).await;
        wrongs.extend(wrong(case, &answer, status, code));
    }
    assert!(wrongs.is_empty(), "\n{}", wrongs.join("\n"));
}

/// The two paths an agent's envelope is served on.
const AGENT_PATHS: [&str; 2] = ["/v1/invoke", "/v1/seal/invoke"];

/// A fault of the gateway is answered with a fixed sentence and a request id.
/// The log holds the fault's own words under that id.
#[test]
fn a_fault_is_answered_with_a_request_id_and_its_words_are_in_the_log() {
    const WORDS: &str = "words-of-the-fault";
    let logs = CapturedLogs::default();
    let _guard = tracing::subscriber::set_default(logs.subscriber());
    // With a second dispatcher registered, every one is asked whether a line is
    // logged, not only that of the thread that reaches the line first.
    let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    for fault in [
        GatewayError::Database(WORDS.to_string()),
        GatewayError::Http(WORDS.to_string()),
        GatewayError::Serialization(WORDS.to_string()),
        GatewayError::Internal(WORDS.to_string()),
    ] {
        let kind = format!("{fault:?}");
        let (status, answer) = error_response(fault);
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{kind}");
        assert!(
            !answer.0.to_string().contains(WORDS),
            "{kind}: {}",
            answer.0
        );
        assert!(answer.0["error"].is_string(), "{kind}: {}", answer.0);
        let id = answer.0["request_id"].as_str().expect("a request id");
        assert!(
            logs.text()
                .lines()
                .any(|line| line.contains("ERROR") && line.contains(id) && line.contains(WORDS)),
            "{kind}: the log does not name the fault under its request id"
        );
    }
}

/// What a caller can act on keeps its own sentence: a tool stopped at its time
/// limit, and a refusal.
#[test]
fn a_timeout_and_a_refusal_say_what_happened() {
    let refusal = GatewayError::refused(
        crate::infrastructure::errors::RefusalCode::NotFound,
        "security context 'x' not found",
    );
    for (err, words) in [
        (GatewayError::CliTimeout, "time limit"),
        (refusal, "security context 'x' not found"),
    ] {
        let (_, answer) = error_response(err);
        let said = answer.0["error"].as_str().unwrap_or_default();
        assert!(said.contains(words), "{said}");
    }
}

/// The same on the agent paths, for a fault of the store itself.
#[tokio::test]
async fn a_fault_of_the_store_on_an_agent_path_is_answered_with_a_request_id() {
    let gateway = Gateway::new().await;
    let envelope = gateway.call(UNMATCHED_TOOL, json!({})).to_string();
    let url = format!("sqlite://{}", gateway.dir.join("gateway.db").display());
    let store = sqlx::SqlitePool::connect(&url).await.expect("open db");
    sqlx::query("DROP TABLE seal_sessions")
        .execute(&store)
        .await
        .expect("drop the sessions");
    store.close().await;
    for path in AGENT_PATHS {
        let (status, text) = gateway
            .post_to(path, "application/json", envelope.clone())
            .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{path}: {text}");
        assert!(!text.contains("seal_sessions"), "{path}: {text}");
        let body: Value = serde_json::from_str(&text).expect("JSON");
        assert!(body["request_id"].is_string(), "{path}: {text}");
    }
}

/// An `exec_id` that is no identifier is refused as the token's fault, before
/// a session is looked up by it.
#[tokio::test]
async fn an_exec_id_that_is_no_identifier_is_refused_before_the_lookup() {
    let gateway = Gateway::new().await;
    let mut wrongs = Vec::new();
    for (case, exec_id) in [
        ("a NUL character", "exec-1\u{0}".to_string()),
        ("a line break", "exec-1\n".to_string()),
        ("257 characters", "e".repeat(257)),
    ] {
        let envelope = gateway
            .envelope(&token(claims(&exec_id)), tool_call("fs.read", json!({})))
            .to_string();
        for path in AGENT_PATHS {
            let answer = gateway
                .post_to(path, "application/json", envelope.clone())
                .await;
            wrongs.extend(wrong(&format!("{path}, {case}"), &answer, 401, 1004));
        }
    }
    assert!(wrongs.is_empty(), "\n{}", wrongs.join("\n"));
}

#[tokio::test]
async fn a_refused_envelope_carries_the_code_of_its_kind() {
    let gateway = Gateway::new().await;
    let read = || tool_call("fs.read", json!({"path": "/workspace/a"}));
    let good = || gateway.envelope(&token(claims("exec-1")), read());
    let a_minute_ago = Utc::now() - Duration::minutes(1);
    let cases = vec![
        (
            "another protocol",
            changed(good(), "protocol", json!("signature/v1")),
            400,
            1000,
        ),
        (
            "a number outside I-JSON",
            changed(
                good(),
                "payload",
                tool_call("fs.read", json!({"signature": 9_007_199_254_740_993_u64})),
            ),
            400,
            1000,
        ),
        (
            "a payload that is no tool call",
            gateway.envelope(
                &token(claims("exec-1")),
                json!({"method": "signature", "params": {}}),
            ),
            400,
            1000,
        ),
        (
            "a payload with no method",
            gateway.envelope(&token(claims("exec-1")), json!({"params": {}})),
            400,
            1000,
        ),
        (
            "a tool call that names no tool",
            gateway.envelope(
                &token(claims("exec-1")),
                json!({"method": "tools/call", "params": {"arguments": {}}}),
            ),
            400,
            1000,
        ),
        (
            "a signature that is not base64",
            changed(good(), "signature", json!("not base64")),
            401,
            1001,
        ),
        (
            "a signature of three bytes",
            changed(good(), "signature", json!("AAAA")),
            401,
            1001,
        ),
        (
            "a signature over another payload",
            changed(good(), "payload", tool_call("fs.write", json!({}))),
            401,
            1002,
        ),
        (
            "an envelope a minute old",
            gateway.envelope_at(&token(claims("exec-1")), read(), a_minute_ago),
            401,
            1003,
        ),
    ];
    each_is_refused(&gateway, cases).await;
}

#[tokio::test]
async fn a_refused_token_or_session_carries_the_code_of_its_kind() {
    let gateway = Gateway::new().await;
    let with = |token: &str| {
        gateway.envelope(token, tool_call("fs.read", json!({"path": "/workspace/a"})))
    };
    let cases = vec![
        (
            "an expired token",
            with(&token_with("exp", Some(json!(now() - 3600)))),
            401,
            1003,
        ),
        ("a token of one part", with("signature"), 401, 1004),
        (
            "a token whose claims are not base64",
            with("a.!.c"),
            401,
            1004,
        ),
        (
            "a token whose claims are not JSON",
            with("a.YQ.c"),
            401,
            1004,
        ),
        (
            "a token signed with another key",
            with(&sign_rs256(untrusted_key(), &claims("exec-1"))),
            401,
            1004,
        ),
        (
            "a token for another audience",
            with(&token_with("aud", Some(json!("another")))),
            401,
            1004,
        ),
        (
            "a token with no exec_id",
            with(&token_with("exec_id", None)),
            401,
            1004,
        ),
        (
            "a token with no jti",
            with(&token_with("jti", None)),
            401,
            1004,
        ),
        (
            "a token with an empty wid",
            with(&token_with("wid", Some(json!("")))),
            401,
            1004,
        ),
        (
            "a token that names no tenant",
            with(&token_with("tenant_id", None)),
            401,
            1004,
        ),
        (
            "a token for another context than its session's",
            with(&token_with("scp", Some(json!("another")))),
            401,
            1004,
        ),
        (
            "a token of another agent than its session's",
            with(&token_with("sub", Some(json!("another")))),
            401,
            1004,
        ),
        (
            "no session",
            with(&token(claims("exec-unknown"))),
            401,
            1005,
        ),
        (
            "a revoked session",
            with(&token(claims("exec-revoked"))),
            401,
            1006,
        ),
        (
            "an expired session",
            with(&token(claims("exec-expired"))),
            401,
            1006,
        ),
    ];
    each_is_refused(&gateway, cases).await;
}

#[tokio::test]
async fn a_copy_of_a_message_carries_1003() {
    let gateway = Gateway::new().await;
    let envelope = gateway.call(UNMATCHED_TOOL, json!({}));
    let first = gateway.send(&envelope).await;
    assert_eq!(wrong("the message itself", &first, 403, 2006), None);
    let copy = gateway.send(&envelope).await;
    assert_eq!(wrong("its copy", &copy, 401, 1003), None);
}

/// The tools, paths, commands and domains here are named with words other
/// refusals speak of: what a caller names never chooses the code.
#[tokio::test]
async fn a_call_the_policy_refuses_carries_the_code_of_its_violation() {
    let gateway = Gateway::new().await;
    let mut no_context = claims("exec-no-context");
    no_context["scp"] = json!("not-registered");
    let cases = vec![
        (
            "a tool outside the session's patterns",
            gateway.envelope(
                &token(claims("exec-narrow")),
                tool_call(UNMATCHED_TOOL, json!({})),
            ),
            403,
            2000,
        ),
        (
            "a denied tool",
            gateway.call("fs.signature", json!({})),
            403,
            2001,
        ),
        (
            "a path outside the allowlist",
            gateway.call("fs.read", json!({"path": "/timestamp/signature"})),
            403,
            2002,
        ),
        (
            "a command outside the allowlist",
            gateway.call("cmd.run", json!({"command": "signature"})),
            403,
            2003,
        ),
        (
            "a subcommand outside the allowlist",
            gateway.call("cmd.run", json!({"command": "git signature"})),
            403,
            2003,
        ),
        (
            "a domain outside the allowlist",
            gateway.call("web.fetch", json!({"url": "https://signature.test/"})),
            403,
            2004,
        ),
        (
            "a tool no capability matches",
            gateway.call(UNMATCHED_TOOL, json!({})),
            403,
            2006,
        ),
        (
            "a context that is not registered",
            gateway.envelope(&token(no_context), tool_call("fs.read", json!({}))),
            403,
            3001,
        ),
    ];
    each_is_refused(&gateway, cases).await;
}

/// A capability's `max_response_size` holds for what a CLI tool prints, both
/// streams together: up to it the answer is whole, past it the call is
/// refused and the answer carries nothing of the output.
#[tokio::test]
async fn a_cli_answer_over_its_capabilitys_response_size_is_refused() {
    let gateway = Gateway::new().await;
    let print = |tool: &str, bytes: usize| {
        let arguments = json!({
            "subcommand": "run",
            "args": [bytes.to_string()],
            "fsal_mounts": [{
                "volume_id": "vol-1",
                "mount_path": "/workspace",
                "read_only": true,
                "remote_path": "/aegis/volumes/tenant-a/vol-1",
            }],
        });
        gateway.call(tool, arguments)
    };
    for (tool, bytes) in [(LIMITED_TOOL, 90), (UNLIMITED_TOOL, 5000)] {
        let (status, answer) = gateway.send(&print(tool, bytes)).await;
        assert_eq!(status, StatusCode::OK, "{tool}, {bytes}: {answer}");
        let answer: Value = serde_json::from_str(&answer).expect("JSON");
        assert_eq!(answer["result"]["stdout"], "a".repeat(bytes), "{tool}");
        assert_eq!(answer["result"]["stderr"], "e".repeat(10), "{tool}");
    }
    let answer = gateway.send(&print(LIMITED_TOOL, 91)).await;
    assert_eq!(wrong("one byte over", &answer, 403, 2006), None);
    assert!(!answer.1.contains("aaaa"), "{}", answer.1);
}

/// The answer says that the body is no envelope and repeats nothing of it.
#[tokio::test]
async fn a_body_that_is_no_envelope_carries_1000_and_is_not_repeated() {
    const MARK: &str = "marker-4711";
    let gateway = Gateway::new().await;
    let envelope = gateway.call("fs.read", json!({}));
    let mut without_timestamp = envelope.clone();
    without_timestamp
        .as_object_mut()
        .expect("envelope")
        .remove("timestamp");
    let json_type = "application/json";
    let mut wrongs = Vec::new();
    for (case, content_type, body) in [
        ("an empty body", json_type, String::new()),
        ("an empty object", json_type, "{}".to_string()),
        ("broken JSON", json_type, format!("{{\"{MARK}\": {MARK}")),
        ("no timestamp", json_type, without_timestamp.to_string()),
        (
            "a timestamp that is no time",
            json_type,
            changed(envelope.clone(), "timestamp", json!(MARK)).to_string(),
        ),
        (
            "a protocol of another type",
            json_type,
            changed(envelope.clone(), "protocol", json!([MARK])).to_string(),
        ),
        ("another content type", "text/plain", envelope.to_string()),
    ] {
        let answer = gateway.post(content_type, body).await;
        wrongs.extend(wrong(case, &answer, 400, 1000));
        if answer.1.contains(MARK) {
            wrongs.push(format!("{case}: the answer repeats the body: {}", answer.1));
        }
    }
    let too_large = vec![b' '; 8 * 1024 * 1024 + 1];
    let answer = gateway.post(json_type, too_large).await;
    wrongs.extend(wrong("a body over the limit", &answer, 413, 1000));
    assert!(wrongs.is_empty(), "\n{}", wrongs.join("\n"));
}
