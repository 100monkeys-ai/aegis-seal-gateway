//! An agent's CLI tool call over SEAL mounts only the volumes its execution
//! holds, as the orchestrator named them when it registered the session (zaru
//! ITEM-1795): at their mount points, and read-only where the execution may
//! not write. What the call itself says about them is not taken.
//!
//! The container CLI is a script that prints its arguments, so an answer
//! shows what would have been mounted.

use std::os::unix::fs::PermissionsExt;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use base64::Engine;
use chrono::{SecondsFormat, Utc};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use tower::ServiceExt;

use crate::infrastructure::test_tokens::{
    gateway_config_trusting_test_keys, now, operator_authorization_for_tenant, sign_rs256,
    trusted_key, ACCEPTED_AUDIENCE, TRUSTED_ISSUER,
};
use crate::{build_http_router, build_state};

const TENANT: &str = "tenant-a";
const HELD: &str = "vol-held";
const OTHER: &str = "vol-of-another-execution";

struct Gateway {
    app: Router,
    dir: std::path::PathBuf,
    key: SigningKey,
}

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Gateway {
    async fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("gw-session-volume-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let cli = dir.join("container-cli");
        std::fs::write(&cli, "#!/bin/sh\nprintf '%s\\n' \"$@\"\n").expect("write the script");
        std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let url = format!("sqlite://{}", dir.join("gateway.db").display());
        let mut config = gateway_config_trusting_test_keys(&url);
        config.container_cli = cli.display().to_string();
        let (state, _jti) = build_state(config).await.expect("build state");
        let gateway = Self {
            app: build_http_router(state),
            dir,
            key: SigningKey::from_bytes(&[7u8; 32]),
        };
        let tool = json!({
            "name": "cli-a",
            "description": "cli-a",
            "docker_image": "alpine:a",
            "allowed_subcommands": ["run"],
            "require_semantic_judge": false,
            "default_timeout_seconds": 30,
            "registry_credential_path": null,
        });
        let (status, answer) = gateway.post("/v1/cli-tools", &tool).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
        gateway
    }

    /// The status and the answer of `path` to `body`, sent with the
    /// orchestrator's token; the agent path does not look at it.
    async fn post(&self, path: &str, body: &Value) -> (StatusCode, Value) {
        let request = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(
                "authorization",
                operator_authorization_for_tenant(Some(TENANT)),
            )
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .expect("request");
        let response = self.app.clone().oneshot(request).await.expect("router");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("read the answer");
        (status, serde_json::from_slice(&bytes).expect("JSON"))
    }

    /// Register the session of `exec-1`, naming its volumes when some are given.
    async fn register(&self, volumes: Option<Value>) {
        let mut session = json!({
            "execution_id": "exec-1",
            "agent_id": "agent-1",
            "security_context": "aegis-system-default",
            "public_key_b64": base64::engine::general_purpose::STANDARD
                .encode(self.key.verifying_key().to_bytes()),
            "security_token": "issued",
        });
        if let Some(volumes) = volumes {
            session["volumes"] = volumes;
        }
        let (status, answer) = self.post("/v1/seal/sessions", &session).await;
        assert_eq!(status, StatusCode::OK, "{answer}");
    }

    /// The signed message in which `exec-1` calls the tool with one mount.
    fn message(&self, volume: &str, mount: &str, read_only: bool) -> Value {
        let security_token = sign_rs256(
            trusted_key(),
            &json!({
                "iss": TRUSTED_ISSUER,
                "aud": ACCEPTED_AUDIENCE,
                "exp": now() + 3600,
                "iat": now(),
                "jti": uuid::Uuid::new_v4().to_string(),
                "sub": "agent-1",
                "exec_id": "exec-1",
                "scp": "aegis-system-default",
                "wid": "container-1",
                "tenant_id": TENANT,
            }),
        );
        let payload = json!({
            "jsonrpc": "2.0",
            "id": "req-1",
            "method": "tools/call",
            "params": { "name": "cli-a", "arguments": {
                "subcommand": "run",
                "args": [],
                "fsal_mounts": [{
                    "volume_id": volume,
                    "mount_path": mount,
                    "read_only": read_only,
                    "remote_path": format!("/aegis/volumes/{TENANT}/{volume}"),
                }],
            }},
        });
        let at = Utc::now();
        let signed = serde_json_canonicalizer::to_vec(&json!({
            "payload": payload,
            "security_token": security_token,
            "timestamp": at.timestamp(),
        }))
        .expect("JCS");
        let signature = self.key.sign(&signed);
        json!({
            "protocol": "seal/v1",
            "security_token": security_token,
            "signature": base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
            "payload": payload,
            "timestamp": at.to_rfc3339_opts(SecondsFormat::Millis, true),
        })
    }

    async fn send(&self, message: &Value) -> (StatusCode, Value) {
        self.post("/v1/invoke", message).await
    }

    async fn call(&self, volume: &str, mount: &str, read_only: bool) -> (StatusCode, Value) {
        self.send(&self.message(volume, mount, read_only)).await
    }
}

fn held(read_only: bool) -> Option<Value> {
    Some(json!([{ "volume_id": HELD, "mount_path": "/workspace", "read_only": read_only }]))
}

/// What the container CLI was told to mount.
fn mounted((status, answer): (StatusCode, Value)) -> String {
    assert_eq!(status, StatusCode::OK, "the tool runs: {answer}");
    let printed = answer["result"]["stdout"].as_str().expect("stdout");
    printed
        .lines()
        .find(|line| line.starts_with("type=volume,"))
        .unwrap_or_else(|| panic!("nothing was mounted: {printed}"))
        .to_string()
}

#[tokio::test]
async fn a_volume_the_session_does_not_name_is_refused_and_its_own_is_mounted() {
    let gateway = Gateway::new().await;
    gateway.register(held(false)).await;

    let (status, answer) = gateway.call(OTHER, "/workspace", false).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");

    let mount = mounted(gateway.call(HELD, "/workspace", false).await);
    assert!(
        mount.ends_with(&format!("device=:/aegis/volumes/{TENANT}/{HELD}")),
        "{mount}"
    );
    assert!(!mount.contains(",ro,"), "{mount}");
}

#[tokio::test]
async fn a_read_only_volume_stays_read_only_and_at_its_own_mount_point() {
    let gateway = Gateway::new().await;
    gateway.register(held(true)).await;

    let mount = mounted(gateway.call(HELD, "/workspace/elsewhere", false).await);
    assert!(mount.contains(",ro,"), "mounted read-write: {mount}");
    assert!(mount.contains(",dst=/workspace,"), "{mount}");
}

/// A call may ask for less than its session holds.
#[tokio::test]
async fn a_writable_volume_is_mounted_read_only_when_the_call_asks_so() {
    let gateway = Gateway::new().await;
    gateway.register(held(false)).await;

    let mount = mounted(gateway.call(HELD, "/workspace", true).await);
    assert!(mount.contains(",ro,"), "mounted read-write: {mount}");
}

/// The attestation registers the session again and does not know the volumes.
#[tokio::test]
async fn a_registration_that_names_no_volumes_keeps_the_sessions() {
    let gateway = Gateway::new().await;
    gateway.register(held(true)).await;
    gateway.register(None).await;

    let mount = mounted(gateway.call(HELD, "/workspace", false).await);
    assert!(mount.contains(",ro,"), "mounted read-write: {mount}");
    let (status, answer) = gateway.call(OTHER, "/workspace", false).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
}

/// The orchestrator names the volumes again until the gateway has them, so a
/// call that comes first is told to try again. The very same message works
/// once they are named, since it ran nothing before; after that it is a copy.
#[tokio::test]
async fn a_call_before_the_volumes_are_named_is_told_to_try_again() {
    let gateway = Gateway::new().await;
    gateway.register(None).await;
    let message = gateway.message(HELD, "/workspace", false);

    let (status, answer) = gateway.send(&message).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{answer}");
    let said = answer["error"].as_str().unwrap_or_default();
    assert!(said.contains("Try again"), "{answer}");

    gateway.register(held(false)).await;
    mounted(gateway.send(&message).await);
    let (status, answer) = gateway.send(&message).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "a copy: {answer}");
    assert_eq!(answer["error"]["code"], 1003, "a copy: {answer}");
}

/// A run whose session names an empty list holds no volume: that is final.
#[tokio::test]
async fn a_run_that_holds_no_volume_is_refused_for_good() {
    let gateway = Gateway::new().await;
    gateway.register(Some(json!([]))).await;

    let (status, answer) = gateway.call(HELD, "/workspace", false).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
}

/// A session the gateway does not know may still be on its way.
#[tokio::test]
async fn a_call_before_its_session_is_told_to_try_again() {
    let gateway = Gateway::new().await;

    let (status, answer) = gateway.call(HELD, "/workspace", false).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{answer}");
    assert_eq!(answer["error"]["code"], 1005, "{answer}");
    let said = answer["error"]["message"].as_str().unwrap_or_default();
    assert!(said.contains("try again"), "{answer}");
}
