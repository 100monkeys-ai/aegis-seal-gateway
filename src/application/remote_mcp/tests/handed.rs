//! A person's own server (AEGIS ADR-137 R5 and R6, ADR-158 R15). The URL and
//! the credential headers exist only for the call. A registered name, an
//! http URL, and a port other than 443 are refused before anything is dialled.

use serde_json::json;

use super::loopback::Loopback;
use super::*;
use crate::application::remote_mcp::transport::{AddressPolicy, McpHttpClient};
use crate::domain::CredentialHeader;

const BEARER: &str = "handed-bearer-marker";
const API_KEY: &str = "handed-api-key-marker";

fn headers() -> Vec<CredentialHeader> {
    vec![CredentialHeader {
        name: "X-Api-Key".to_string(),
        value: SensitiveString::new(API_KEY),
    }]
}

fn bearer() -> SensitiveString {
    SensitiveString::new(BEARER)
}

fn engine_with(
    loopback_url: &str,
    observation: Option<std::sync::Arc<HandedObservation>>,
) -> RemoteMcpEngine {
    let registered = RemoteMcpServer::new("loop", loopback_url, None).expect("server");
    let engine = RemoteMcpEngine::new(
        vec![registered],
        McpHttpClient::new(AddressPolicy::LoopbackForTests).expect("client"),
    );
    match observation {
        Some(observation) => engine.with_handed_observation(observation),
        None => engine,
    }
}

fn code_of(err: &GatewayError) -> Option<RefusalCode> {
    match err {
        GatewayError::Refused { code, .. } => Some(*code),
        _ => None,
    }
}

#[tokio::test]
async fn a_registered_name_with_a_server_url_is_refused_and_nothing_is_dialled() {
    let loopback = Loopback::default();
    loopback.accept(BEARER, &["echo"]);
    let url = loopback.start().await;
    let engine = engine_with(&url, None);
    let err = engine
        .call_own_server("loop", &url, &bearer(), &headers(), "echo", json!({}))
        .await
        .unwrap_err();
    assert_eq!(code_of(&err), Some(RefusalCode::InvalidArguments));
    assert_eq!(
        err.to_string(),
        "refused (INVALID_ARGUMENTS): 'loop' is a server of this platform; a person's own server cannot take its name."
    );
    assert!(loopback.seen().is_empty(), "nothing was dialled");
    assert!(!engine.is_registered("mine"));
}

#[tokio::test]
async fn http_and_a_port_other_than_443_are_refused_before_a_dial() {
    let loopback = Loopback::default();
    loopback.accept(BEARER, &["echo"]);
    let url = loopback.start().await;
    let engine = engine_with(&url, None);

    let http = engine
        .call_own_server("mine", &url, &bearer(), &headers(), "echo", json!({}))
        .await
        .unwrap_err();
    assert_eq!(code_of(&http), Some(RefusalCode::ServiceUnavailable));
    assert_eq!(
        http.to_string(),
        "refused (SERVICE_UNAVAILABLE): Your server 'mine' at 127.0.0.1 cannot be reached from this platform: it is not https on port 443."
    );

    let port = engine
        .call_own_server(
            "mine",
            "https://93.184.216.34:8443/mcp",
            &bearer(),
            &headers(),
            "echo",
            json!({}),
        )
        .await
        .unwrap_err();
    assert_eq!(code_of(&port), Some(RefusalCode::ServiceUnavailable));
    assert!(
        port.to_string()
            .contains("Your server 'mine' at 93.184.216.34 cannot be reached from this platform: it is not https on port 443."),
        "{port}"
    );
    assert!(loopback.seen().is_empty(), "nothing was dialled");
}

#[tokio::test]
async fn a_private_https_address_is_refused_as_not_public() {
    let loopback = Loopback::default();
    let url = loopback.start().await;
    let engine = engine_with(&url, None);
    let err = engine
        .call_own_server(
            "mine",
            "https://10.0.0.5/mcp",
            &bearer(),
            &headers(),
            "echo",
            json!({}),
        )
        .await
        .unwrap_err();
    assert_eq!(code_of(&err), Some(RefusalCode::ServiceUnavailable));
    assert_eq!(
        err.to_string(),
        "refused (SERVICE_UNAVAILABLE): Your server 'mine' at 10.0.0.5 cannot be reached from this platform: it is not a public address."
    );
    assert!(loopback.seen().is_empty());
}

#[tokio::test]
async fn a_public_https_443_url_is_dialled_with_the_handed_headers() {
    let loopback = Loopback::default();
    let url = loopback.start().await;
    let observation = HandedObservation::serving();
    let engine = engine_with(&url, Some(observation.clone()));
    let answer = engine
        .call_own_server(
            "linear",
            "https://93.184.216.34/mcp",
            &bearer(),
            &headers(),
            "echo",
            json!({"q": "hello"}),
        )
        .await
        .expect("dialled");
    assert_eq!(answer.result["content"][0]["text"], "ok");
    assert!(
        !engine.is_registered("linear"),
        "the handed server is not kept"
    );

    let seen = observation.seen();
    assert!(
        seen.len() >= 3,
        "initialize, initialized, tools/call: {seen:?}"
    );
    assert_eq!(
        seen.iter()
            .map(|request| request.method.as_str())
            .collect::<Vec<_>>(),
        vec!["initialize", "notifications/initialized", "tools/call"]
    );
    for request in &seen {
        assert_eq!(request.url, "https://93.184.216.34/mcp");
        assert!(
            request
                .headers
                .iter()
                .any(|(name, value)| name == "X-Api-Key" && value == API_KEY),
            "the handed header was sent"
        );
        assert_eq!(request.bearer.as_deref(), Some(BEARER));
    }
    assert_eq!(seen[0].session_id, None, "initialize opens no kept session");
    assert_eq!(seen[0].protocol_version, None);
    assert_eq!(seen[1].session_id.as_deref(), Some("handed-session-1"));
    assert_eq!(seen[1].protocol_version.as_deref(), Some("2025-11-25"));
    assert_eq!(seen[2].session_id.as_deref(), Some("handed-session-1"));
    assert!(
        loopback.seen().is_empty(),
        "the registered client was not used"
    );
}

#[tokio::test]
async fn a_second_call_does_not_reuse_a_kept_session() {
    let loopback = Loopback::default();
    let url = loopback.start().await;
    let observation = HandedObservation::serving();
    let engine = engine_with(&url, Some(observation.clone()));
    for _ in 0..2 {
        engine
            .call_own_server(
                "linear",
                "https://93.184.216.34/mcp",
                &bearer(),
                &headers(),
                "echo",
                json!({}),
            )
            .await
            .expect("dialled");
    }
    assert!(!engine.is_registered("linear"));
    let seen = observation.seen();
    let initializes: Vec<_> = seen
        .iter()
        .filter(|request| request.method == "initialize")
        .collect();
    assert_eq!(initializes.len(), 2, "each call initializes: {seen:?}");
    assert!(
        initializes
            .iter()
            .all(|request| request.session_id.is_none()),
        "neither initialize carries a session kept from the other call"
    );
    let calls: Vec<_> = seen
        .iter()
        .filter(|request| request.method == "tools/call")
        .collect();
    assert_eq!(calls[0].session_id.as_deref(), Some("handed-session-1"));
    assert_eq!(calls[1].session_id.as_deref(), Some("handed-session-2"));
}

#[tokio::test]
async fn a_one_server_list_failure_is_the_refusal_and_not_an_empty_list() {
    let loopback = Loopback::default();
    let url = loopback.start().await;
    let observation = HandedObservation::unauthorized();
    let engine = engine_with(&url, Some(observation.clone()));
    let err = engine
        .list_own_server("linear", "https://93.184.216.34/mcp", &bearer(), &headers())
        .await
        .unwrap_err();
    assert_eq!(code_of(&err), Some(RefusalCode::CredentialRejected));
    assert!(err.to_string().contains("refused your stored credential"));
    assert!(!err.to_string().contains(BEARER));
    assert!(!err.to_string().contains(API_KEY));
    assert!(!err.to_string().contains("93.184.216.34"));
    assert_eq!(
        observation.seen().len(),
        1,
        "the refusal is the initialize's 401"
    );
    assert!(loopback.seen().is_empty());
}
