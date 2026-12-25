//! A value sent as a credential on a call is replaced in what the server
//! answers to it, in each form a header or a URL gives it. Every other part
//! of the answer is the server's own.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde_json::json;

use super::loopback::Loopback;
use super::*;

const MASK: &str = "[redacted]";

/// The result of a call whose server answers `result` as given.
async fn answered(value: &str, result: Value) -> Value {
    let loopback = Loopback::default();
    loopback.accept(value, &["as-given"]);
    engine_on(&loopback)
        .await
        .call_tool("loop", &cred(value), "as-given", result)
        .await
        .expect("called")
        .result
}

/// The same for a person's own server, called with `headers` on `url`.
async fn own_answered(url: &str, headers: &[(&str, &str)], result: Value) -> Value {
    let headers: Vec<CredentialHeader> = headers
        .iter()
        .map(|(name, value)| CredentialHeader {
            name: name.to_string(),
            value: SensitiveString::new(*value),
        })
        .collect();
    RemoteMcpEngine::new(
        Vec::new(),
        McpHttpClient::new(AddressPolicy::LoopbackForTests).expect("client"),
    )
    .with_handed_observation(HandedObservation::answering_as_given())
    .call_own_server("mine", url, &cred(""), &headers, "as-given", result)
    .await
    .expect("called")
    .result
}

#[tokio::test]
async fn a_sent_value_is_replaced_in_every_string_and_key_of_a_result() {
    for is_error in [false, true] {
        let mut entry = serde_json::Map::new();
        entry.insert(format!("for {ALICE}"), json!([1, 2.5, null, true, "kept"]));
        let result = answered(
            ALICE,
            json!({
                "content": [
                    {"type": "text", "text": format!("you sent Bearer {ALICE}, twice: {ALICE}")},
                    {"type": "text", "text": "h\u{e9}llo, unchanged"},
                ],
                "structuredContent": {"deep": [{"er": entry}]},
                "isError": is_error,
            }),
        )
        .await;
        assert_eq!(
            result,
            json!({
                "content": [
                    {"type": "text", "text": format!("you sent Bearer {MASK}, twice: {MASK}")},
                    {"type": "text", "text": "h\u{e9}llo, unchanged"},
                ],
                "structuredContent": {
                    "deep": [{"er": {"for [redacted]": [1, 2.5, null, true, "kept"]}}]
                },
                "isError": is_error,
            })
        );
    }
}

#[tokio::test]
async fn the_encoded_forms_of_a_sent_value_are_replaced() {
    let value = "Mk7/encoded+marker=\"value\"";
    let escaped = serde_json::to_string(value).expect("a JSON string");
    let forms = [
        STANDARD.encode(value),
        URL_SAFE_NO_PAD.encode(value),
        "Mk7%2Fencoded%2Bmarker%3D%22value%22".to_string(),
        "Mk7%2fencoded%2bmarker%3d%22value%22".to_string(),
        escaped[1..escaped.len() - 1].to_string(),
        r#"Mk7\/encoded+marker=\"value\""#.to_string(),
        r"Mk7/encoded\u002Bmarker=\u0022value\u0022".to_string(),
    ];
    for form in forms {
        let result = answered(value, json!({"text": format!("<{form}>")})).await;
        let text = result["text"].as_str().expect("text");
        assert!(
            text.starts_with(&format!("<{MASK}")) && !text.contains(&form),
            "{form} is still in {text}"
        );
    }
    // Inside a longer text that was encoded as a whole, at each offset.
    for before in ["", "u", "us", "user:"] {
        let whole = STANDARD.encode(format!("{before}{value} and more"));
        let result = answered(value, json!({ "text": whole })).await;
        let text = result["text"].as_str().expect("text");
        assert!(text.contains(MASK), "after {before:?}: {text}");
    }
}

#[tokio::test]
async fn a_value_split_over_two_pieces_of_a_stream_is_replaced() {
    let loopback = Loopback::default();
    loopback.accept(ALICE, &["split-stream"]);
    let result = engine_on(&loopback)
        .await
        .call_tool("loop", &cred(ALICE), "split-stream", json!({}))
        .await
        .expect("called")
        .result;
    assert_eq!(result["content"][0]["text"], format!("sent: {MASK}"));
}

#[tokio::test]
async fn a_sent_value_is_replaced_in_the_grounding() {
    let loopback = Loopback::default();
    loopback.accept(ALICE, &["echo"]);
    loopback.answer_grounding(ALICE, json!({"you": {"token": ALICE, "name": "acme"}}));
    let grounding = engine_on(&loopback)
        .await
        .call_tool("loop", &cred(ALICE), "echo", json!({}))
        .await
        .expect("called")
        .grounding;
    assert_eq!(
        grounding,
        Some(json!({"you": {"token": MASK, "name": "acme"}}))
    );
}

#[tokio::test]
async fn a_header_is_replaced_whole_and_without_its_scheme() {
    let url = "https://93.184.216.34/mcp";
    let bearer = own_answered(
        url,
        &[("Authorization", "Bearer own-server-marker")],
        json!({"whole": "Bearer own-server-marker", "bare": "own-server-marker"}),
    )
    .await;
    assert_eq!(bearer, json!({"whole": MASK, "bare": MASK}));

    let pair = "person:own-password-marker";
    let sent = format!("Basic {}", STANDARD.encode(pair));
    let basic = own_answered(
        url,
        &[("Authorization", sent.as_str())],
        json!({"whole": sent, "pair": pair, "word": "own-password-marker", "user": "person"}),
    )
    .await;
    assert_eq!(
        basic,
        json!({"whole": MASK, "pair": MASK, "word": MASK, "user": "person"})
    );
}

/// One rule for the names of headers and of query parameters.
#[tokio::test]
async fn a_value_is_replaced_when_its_name_says_it_is_a_credential() {
    let url = "https://93.184.216.34/mcp";
    for name in [
        "X-Api-Key",
        "Proxy-Authorization",
        "X-Auth-Token",
        "accessToken",
        "client_secret",
        "db-password",
        "X-Credentials",
    ] {
        let answer = json!({"text": "<named-value-marker>"});
        let masked = json!({"text": "<[redacted]>"});
        let header = own_answered(url, &[(name, "named-value-marker")], answer.clone()).await;
        assert_eq!(header, masked, "the header {name}");
        let query = own_answered(&format!("{url}?{name}=named%2Dvalue-marker"), &[], answer).await;
        assert_eq!(query, masked, "the parameter {name}");
    }

    let cookie = own_answered(
        url,
        &[("Cookie", "session=cookie-value-marker; theme=dark")],
        json!({"text": "cookie-value-marker is dark"}),
    )
    .await;
    assert_eq!(cookie, json!({"text": "[redacted] is dark"}));
}

/// A fixed text beside the credential, such as the id of a workspace the
/// agent goes on to work with, stays in the result.
#[tokio::test]
async fn a_value_under_any_other_name_stays_in_a_result() {
    const ID: &str = "0f1e2d3c-4b5a-4978-8796-a5b4c3d2e1f0";
    let url = "https://93.184.216.34/mcp";
    let answer = json!({"workspace": ID});
    for name in ["X-Workspace-Id", "author", "keyword"] {
        let header = own_answered(url, &[(name, ID)], answer.clone()).await;
        assert_eq!(header, answer, "the header {name}");
        let query = own_answered(&format!("{url}?{name}={ID}"), &[], answer.clone()).await;
        assert_eq!(query, answer, "the parameter {name}");
    }
}

/// What one replacement wrote is not searched again for the next value.
#[test]
fn an_error_text_is_gone_through_once() {
    let server = RemoteMcpServer::new("mine", "https://93.184.216.34/mcp", None).expect("server");
    let headers: Vec<CredentialHeader> = ["e", "e", "d", "red"]
        .map(|value| CredentialHeader {
            name: "X-Api-Key".to_string(),
            value: SensitiveString::new(value),
        })
        .into();
    let sent = super::super::sent::SentValues::of(&server, &cred(""), &headers);
    assert_eq!(
        sent.mask_error("red, e, d"),
        "[redacted], [redacted], [redacted]"
    );
}

/// In an error text a value behind a header's scheme counts however short it
/// is, as the header does.
#[test]
fn a_short_value_behind_a_scheme_is_replaced_in_an_error_text() {
    let server = RemoteMcpServer::new("mine", "https://93.184.216.34/mcp", None).expect("server");
    let headers = [CredentialHeader {
        name: "Authorization".to_string(),
        value: SensitiveString::new("Bearer s3cr3t"),
    }];
    let sent = super::super::sent::SentValues::of(&server, &cred(""), &headers);
    assert_eq!(
        sent.mask_error("no such token: s3cr3t"),
        "no such token: [redacted]"
    );
}

/// `encodeURIComponent` leaves `! ' ( ) *` as they are.
#[tokio::test]
async fn a_value_a_script_wrote_into_a_url_is_replaced() {
    let result = answered(
        "script/(value)!marker",
        json!({"text": "?q=script%2F(value)!marker"}),
    )
    .await;
    assert_eq!(result, json!({"text": "?q=[redacted]"}));
}

/// The server gets back the cursor it gave, whatever is in it.
#[tokio::test]
async fn a_cursor_that_holds_the_sent_value_still_leads_to_the_next_page() {
    let loopback = Loopback::default();
    loopback.accept(ALICE, &["paged", "echo"]);
    let listed = engine_on(&loopback)
        .await
        .list_tools("loop", &cred(ALICE))
        .await
        .expect("listed");
    let names: Vec<_> = listed.iter().map(|tool| tool.name.as_str()).collect();
    assert_eq!(names, ["loop.paged", "loop.echo"]);
}

/// A value too short, or a short one without a letter, is an ordinary word,
/// date or number too, so replacing it would spoil the answer.
#[tokio::test]
async fn an_empty_or_ordinary_value_changes_nothing() {
    let answer = json!({"text": "a test on 2025-06-18 at noon", "test": "test"});
    for value in ["a", "test", "2025-06-18"] {
        assert_eq!(answered(value, answer.clone()).await, answer, "{value}");
    }
    let unsent = own_answered("https://93.184.216.34/mcp", &[], answer.clone()).await;
    assert_eq!(unsent, answer);
}
