//! One signed message is accepted once (DEC-88 clause 7, A7; SEAL v1 RFC,
//! replay prevention). What makes a message the same one is its token's `jti`
//! and the bytes its signature covers: a copy is refused, whatever its
//! unsigned parts say, and another call under the same token is accepted.

use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};

use crate::build_state;
use crate::domain::{SealEnvelope, SealSessionRecord, SealSessionStatus};
use crate::infrastructure::errors::{GatewayError, SealCode};
use crate::infrastructure::test_tokens::{
    gateway_config_trusting_test_keys, now, sign_rs256, trusted_key, ACCEPTED_AUDIENCE,
    TRUSTED_ISSUER,
};
use crate::presentation::state::AppState;

/// A context no gateway holds: a call that passes every check of its envelope
/// and its session is then refused for the context, and reaches no tool.
const NO_SUCH_CONTEXT: &str = "no-such-context";

/// A gateway with one active session, and that session's key and token.
struct Fixture {
    state: AppState,
    dir: std::path::PathBuf,
    url: String,
    key: SigningKey,
    jti: String,
    token: String,
}

impl Fixture {
    async fn new(session_lasts: Duration) -> Self {
        let dir = std::env::temp_dir().join(format!("gw-seal-replay-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let url = format!("sqlite://{}", dir.join("gateway.db").display());
        let (state, _jti) = build_state(gateway_config_trusting_test_keys(&url))
            .await
            .expect("build state");

        let key = SigningKey::from_bytes(&[7u8; 32]);
        let jti = uuid::Uuid::new_v4().to_string();
        let token = sign_rs256(
            trusted_key(),
            &json!({
                "iss": TRUSTED_ISSUER,
                "aud": ACCEPTED_AUDIENCE,
                "exp": now() + 3600,
                "iat": now(),
                "jti": jti,
                "sub": "agent-1",
                "exec_id": "exec-1",
                "scp": NO_SUCH_CONTEXT,
                "wid": "container-1",
                "tenant_id": "tenant-a",
            }),
        );
        state
            .seal_sessions
            .save(SealSessionRecord {
                execution_id: "exec-1".to_string(),
                agent_id: "agent-1".to_string(),
                security_context: NO_SUCH_CONTEXT.to_string(),
                public_key_b64: base64::engine::general_purpose::STANDARD
                    .encode(key.verifying_key().to_bytes()),
                security_token: token.clone(),
                session_status: SealSessionStatus::Active,
                expires_at: Utc::now() + session_lasts,
                allowed_tool_patterns: vec!["*".to_string()],
                tenant_id: Some("tenant-a".to_string()),
                volumes: None,
            })
            .await
            .expect("save session");
        Self {
            state,
            dir,
            url,
            key,
            jti,
            token,
        }
    }

    /// The bytes the signature of the call `id` made at `at` covers, written
    /// out here from the RFC (section 7.3) and not by the gateway's own code.
    fn signed_bytes(&self, id: &str, at: DateTime<Utc>) -> Vec<u8> {
        serde_json_canonicalizer::to_vec(&json!({
            "payload": payload(id),
            "security_token": self.token,
            "timestamp": at.timestamp(),
        }))
        .expect("JCS")
    }

    /// The call `id`, made at `at` and signed with the session's key.
    fn envelope(&self, id: &str, at: DateTime<Utc>) -> SealEnvelope {
        let signature = self.key.sign(&self.signed_bytes(id, at));
        SealEnvelope {
            protocol: "seal/v1".to_string(),
            security_token: self.token.clone(),
            signature: base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
            payload: payload(id),
            container_id: None,
            timestamp: at,
        }
    }

    async fn send(&self, envelope: &SealEnvelope) -> Result<Value, GatewayError> {
        self.state
            .invocation_service
            .invoke_seal(envelope.clone(), None)
            .await
    }

    /// What the gateway remembers: each key and when it may be forgotten.
    async fn remembered(&self) -> Vec<(String, DateTime<Utc>)> {
        let pool = sqlx::SqlitePool::connect(&self.url).await.expect("open db");
        sqlx::query_as::<_, (String, String)>("SELECT jti, expires_at FROM seen_jtis")
            .fetch_all(&pool)
            .await
            .expect("read the replay record")
            .into_iter()
            .map(|(key, until)| {
                let until = DateTime::parse_from_rfc3339(&until).expect("a time");
                (key, until.with_timezone(&Utc))
            })
            .collect()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn payload(id: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": { "name": "echo", "arguments": {} },
    })
}

/// Now, on the whole second, so that a copy can name another part of it.
fn this_second() -> DateTime<Utc> {
    DateTime::from_timestamp(Utc::now().timestamp(), 0).expect("timestamp")
}

fn is_accepted(answer: &Result<Value, GatewayError>) -> bool {
    matches!(
        answer,
        Err(GatewayError::Seal {
            code: SealCode::SecurityContextNotFound,
            ..
        })
    )
}

fn is_refused_as_a_copy(answer: &Result<Value, GatewayError>) -> bool {
    matches!(
        answer,
        Err(GatewayError::Seal {
            code: SealCode::TokenExpired,
            message,
        }) if message.contains("replay")
    )
}

#[tokio::test]
async fn a_copy_of_a_message_is_refused() {
    let gateway = Fixture::new(Duration::hours(1)).await;
    let envelope = gateway.envelope("call-1", this_second());

    let first = gateway.send(&envelope).await;
    assert!(is_accepted(&first), "the message itself: {first:?}");
    let copy = gateway.send(&envelope).await;
    assert!(is_refused_as_a_copy(&copy), "its copy: {copy:?}");
}

#[tokio::test]
async fn another_call_under_the_same_token_is_accepted() {
    let gateway = Fixture::new(Duration::hours(1)).await;
    let at = this_second();

    for (case, envelope) in [
        ("the first call", gateway.envelope("call-1", at)),
        ("another call", gateway.envelope("call-2", at)),
        (
            "the first call made again a second later",
            gateway.envelope("call-1", at + Duration::seconds(1)),
        ),
    ] {
        let answer = gateway.send(&envelope).await;
        assert!(is_accepted(&answer), "{case}: {answer:?}");
        let copy = gateway.send(&envelope).await;
        assert!(is_refused_as_a_copy(&copy), "a copy of {case}: {copy:?}");
    }
}

/// The signature covers the timestamp in whole seconds and not the container
/// id, so both can be changed without breaking it.
#[tokio::test]
async fn a_copy_with_other_unsigned_parts_is_still_a_copy() {
    let gateway = Fixture::new(Duration::hours(1)).await;
    let at = this_second();
    let envelope = gateway.envelope("call-1", at);
    let first = gateway.send(&envelope).await;
    assert!(is_accepted(&first), "the message itself: {first:?}");

    let mut another_part_of_the_second = envelope.clone();
    another_part_of_the_second.timestamp = at + Duration::milliseconds(999);
    let mut another_container = envelope.clone();
    another_container.container_id = Some("container-2".to_string());
    for (case, copy) in [
        ("another part of the second", another_part_of_the_second),
        ("another container id", another_container),
    ] {
        let answer = gateway.send(&copy).await;
        assert!(is_refused_as_a_copy(&answer), "{case}: {answer:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn copies_that_arrive_together_give_one_pass() {
    let gateway = Fixture::new(Duration::hours(1)).await;
    let envelope = gateway.envelope("call-1", this_second());

    let sent: Vec<_> = (0..8)
        .map(|_| {
            let service = gateway.state.invocation_service.clone();
            let envelope = envelope.clone();
            tokio::spawn(async move { service.invoke_seal(envelope, None).await })
        })
        .collect();
    let mut accepted = 0;
    for answer in sent {
        let answer = answer.await.expect("the call's task");
        if is_accepted(&answer) {
            accepted += 1;
        } else {
            assert!(is_refused_as_a_copy(&answer), "{answer:?}");
        }
    }
    assert_eq!(accepted, 1, "of 8 copies that arrive together");
}

/// What is remembered is the `jti` with the SHA-256 of the signed bytes. It is
/// kept until the message can no longer be accepted: 30 s past the last moment
/// its signed second can name (a leap second makes that two seconds later).
/// It is not kept for the life of the token, which has a row for every call.
#[tokio::test]
async fn a_message_is_remembered_until_it_is_too_old_to_be_accepted() {
    for session_lasts in [Duration::seconds(5), Duration::hours(1)] {
        let gateway = Fixture::new(session_lasts).await;
        let stamped_ahead = this_second() + Duration::seconds(29);
        let first = gateway
            .send(&gateway.envelope("call-1", stamped_ahead))
            .await;
        assert!(is_accepted(&first), "the message itself: {first:?}");

        let digest = aws_lc_rs::digest::digest(
            &aws_lc_rs::digest::SHA256,
            &gateway.signed_bytes("call-1", stamped_ahead),
        );
        let digest = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(digest);
        let remembered = gateway.remembered().await;
        assert_eq!(remembered.len(), 1, "{remembered:?}");
        let (key, until) = &remembered[0];
        assert_eq!(key, &format!("{}:{digest}", gateway.jti));
        assert!(
            *until > stamped_ahead + Duration::seconds(32),
            "kept until {until}, stamped {stamped_ahead}"
        );
        assert!(
            *until < stamped_ahead + Duration::seconds(120),
            "kept until {until}, stamped {stamped_ahead}"
        );
    }
}
