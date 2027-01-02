//! The client the gateway dials API specs with: a workflow step's and the
//! explorer's operation URL (the spec's `base_url` and the operation's path)
//! and a spec's `source_fetch_url`. A registrar writes those URLs, so this
//! client keeps the address rule `McpHttpClient` keeps (ADR-132 D5; zaru
//! ITEM-1527): an IP literal must be a public address (the shared
//! `is_public`), a host name resolves through the shared public-only
//! resolver, so the dial cannot be steered to a private address between the
//! check and the connect, redirects are not followed (a 3xx is an error),
//! and no proxy from the environment is used (a proxy would resolve the
//! name itself; aa ITEM-197). Ports are not restricted: an API may serve on
//! any port of a public address. The scheme is https (seal ADR-0002 D4).

use std::net::IpAddr;
use std::sync::Arc;

use reqwest::Method;
use serde_json::Value;

use crate::application::remote_mcp::transport::{is_public, PublicOnlyResolver};
use crate::domain::SensitiveString;
use crate::infrastructure::errors::{GatewayError, RefusalCode};

/// The most bytes of an API's answer that are read, whatever a capability
/// allows; the remote MCP client reads as much.
pub const MAX_ANSWER_BYTES: u64 = 8 * 1024 * 1024;

/// The most bytes of a spec that are read. Published ones pass 8 MiB:
/// GitHub's has 14.7 MB.
const MAX_SPEC_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Clone)]
pub struct HttpClient {
    client: reqwest::Client,
    public_only: bool,
}

impl HttpClient {
    /// The production client: https and public addresses only.
    pub fn new() -> Result<Self, GatewayError> {
        Self::build(true)
    }

    /// The tests' client for a loopback server: no address rule and http
    /// allowed, the same redirect and proxy rules.
    #[cfg(test)]
    pub(crate) fn loopback_for_tests() -> Result<Self, GatewayError> {
        Self::build(false)
    }

    /// An API is registered by an https address only, and the tests' loopback
    /// server has no certificate: the tests' client calls it over http.
    #[cfg(test)]
    fn over_http_for_tests(&self, mut url: url::Url) -> url::Url {
        if !self.public_only && url.scheme() == "https" {
            url.set_scheme("http").expect("https to http");
        }
        url
    }

    fn build(public_only: bool) -> Result<Self, GatewayError> {
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            // Some APIs refuse a request that does not say who sends it.
            .user_agent("aegis-seal-gateway")
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(15));
        if public_only {
            builder = builder.dns_resolver(Arc::new(PublicOnlyResolver));
        }
        let client = builder
            .build()
            .map_err(|e| GatewayError::Http(e.to_string()))?;
        Ok(Self {
            client,
            public_only,
        })
    }

    /// Parse `url` and refuse it before any dial when it is not https (seal
    /// ADR-0002 D4) or names a non-public IP literal. A host name is checked at
    /// connect time by the resolver. The refusal does not repeat the URL.
    fn checked_url(&self, url: &str) -> Result<url::Url, GatewayError> {
        let parsed = url::Url::parse(url)
            .map_err(|e| GatewayError::Validation(format!("invalid URL: {e}")))?;
        #[cfg(test)]
        let parsed = self.over_http_for_tests(parsed);
        // The tests' loopback server speaks http; production never does.
        let loopback_test = !self.public_only && parsed.scheme() == "http";
        if parsed.scheme() != "https" && !loopback_test {
            return Err(GatewayError::Validation(format!(
                "URL scheme '{}' is not https; an API is called, and its description fetched, \
                 over https only",
                parsed.scheme()
            )));
        }
        let literal = match parsed.host() {
            None => {
                return Err(GatewayError::Validation("URL has no host".to_string()));
            }
            Some(url::Host::Ipv4(ip)) => Some(IpAddr::V4(ip)),
            Some(url::Host::Ipv6(ip)) => Some(IpAddr::V6(ip)),
            Some(url::Host::Domain(_)) => None,
        };
        if self.public_only {
            if let Some(ip) = literal {
                if !is_public(ip) {
                    return Err(GatewayError::Validation(
                        "URL names a private address; only public addresses are dialled"
                            .to_string(),
                    ));
                }
            }
        }
        Ok(parsed)
    }

    /// A 3xx answer is refused: its target was not checked.
    fn refuse_redirect(status: reqwest::StatusCode) -> Result<(), GatewayError> {
        if status.is_redirection() {
            return Err(GatewayError::Http(format!(
                "the server answered {status}; redirects are not followed"
            )));
        }
        Ok(())
    }

    /// The body of `resp`, as it arrives. One of more than `max` bytes is
    /// refused as `too_large` says, which is given the length the answer
    /// states: before it is read when that length says so, else at the chunk
    /// that passes `max`, which is not kept.
    async fn read_body(
        mut resp: reqwest::Response,
        max: u64,
        too_large: impl Fn(Option<u64>) -> GatewayError,
    ) -> Result<Vec<u8>, GatewayError> {
        let stated = resp.content_length();
        if stated.is_some_and(|bytes| bytes > max) {
            return Err(too_large(stated));
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            if (body.len() + chunk.len()) as u64 > max {
                return Err(too_large(stated));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    /// That `what` is over this client's own limit of `max` bytes, and its
    /// size when the server states one.
    fn over_own_limit(what: &str, max: u64, stated: Option<u64>) -> String {
        let size = stated
            .map(|bytes| format!(" (it has {bytes} bytes)"))
            .unwrap_or_default();
        let max = max / (1024 * 1024);
        format!("{what} is larger than the {max} MiB the gateway reads{size}.")
    }

    /// Fetch a JSON document (a spec's `source_fetch_url`) under the same
    /// rules as [`HttpClient::execute`], of at most [`MAX_SPEC_BYTES`].
    pub async fn get_json(&self, url: &str) -> Result<Value, GatewayError> {
        let url = self.checked_url(url)?;
        let resp = self.client.get(url).send().await?;
        Self::refuse_redirect(resp.status())?;
        let bytes = Self::read_body(resp, MAX_SPEC_BYTES, |stated| {
            let over = Self::over_own_limit("The spec", MAX_SPEC_BYTES, stated);
            GatewayError::Validation(format!(
                "{over} Register one with only the operations you need."
            ))
        })
        .await?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// Call an API operation and read its JSON answer. With `max_response`,
    /// an answer of more bytes is refused, and no more than that is held. One
    /// over [`MAX_ANSWER_BYTES`] always is: the API's failure, not the
    /// refusal of a policy.
    pub async fn execute(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, SensitiveString)],
        body: Option<Value>,
        max_response: Option<u64>,
    ) -> Result<(u16, Value), GatewayError> {
        let resp = self.send(method, url, headers, body).await?;
        Self::refuse_redirect(resp.status())?;
        let status = resp.status().as_u16();
        Ok((status, Self::json_of(resp, max_response).await?))
    }

    /// [`HttpClient::execute`] for a caller that wants a result: only a 2xx
    /// answer is one. Any other status, a redirect's too, comes without its
    /// body, so nobody takes a refusal for a result.
    pub async fn execute_for_result(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, SensitiveString)],
        body: Option<Value>,
        max_response: Option<u64>,
    ) -> Result<(u16, Option<Value>), GatewayError> {
        let resp = self.send(method, url, headers, body).await?;
        let status = resp.status();
        if !status.is_success() {
            return Ok((status.as_u16(), None));
        }
        let status = status.as_u16();
        // The API carried the call out, so an answer that cannot be read is
        // not the failed connection that a caller may try again.
        let result = Self::json_of(resp, max_response)
            .await
            .map_err(|err| match err {
                GatewayError::Http(_) | GatewayError::Serialization(_) => GatewayError::refused(
                    RefusalCode::RemoteToolError,
                    format!(
                        "The API answered {status} with something that is not JSON, or that \
                         ended early."
                    ),
                ),
                err => err,
            })?;
        Ok((status, Some(result)))
    }

    /// The JSON an answer carries, within the limits of
    /// [`HttpClient::execute`]; an empty body is `{}`.
    async fn json_of(
        resp: reqwest::Response,
        max_response: Option<u64>,
    ) -> Result<Value, GatewayError> {
        let bytes = match max_response.filter(|max| *max <= MAX_ANSWER_BYTES) {
            Some(max) => {
                Self::read_body(resp, max, |_| GatewayError::response_too_large(max)).await?
            }
            None => {
                Self::read_body(resp, MAX_ANSWER_BYTES, |stated| {
                    let over = Self::over_own_limit("The API's answer", MAX_ANSWER_BYTES, stated);
                    GatewayError::refused(
                        RefusalCode::RemoteToolError,
                        format!("{over} Ask for less at once, for example one page."),
                    )
                })
                .await?
            }
        };
        if bytes.is_empty() {
            return Ok(serde_json::json!({}));
        }
        Ok(serde_json::from_slice(&bytes)?)
    }

    /// Call an API operation and give its answer as it came: any status, a
    /// redirect's too, which is not followed, and the body unread. One of
    /// more than `max` bytes is refused with `too_large`.
    pub async fn answer(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, SensitiveString)],
        body: Option<Value>,
        max: u64,
        too_large: fn(u64) -> GatewayError,
    ) -> Result<(u16, Vec<u8>), GatewayError> {
        let resp = self.send(method, url, headers, body).await?;
        let status = resp.status().as_u16();
        let body = Self::read_body(resp, max, |_| too_large(max)).await?;
        Ok((status, body))
    }

    async fn send(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, SensitiveString)],
        body: Option<Value>,
    ) -> Result<reqwest::Response, GatewayError> {
        let parsed_method = Method::from_bytes(method.as_bytes())
            .map_err(|e| GatewayError::Validation(format!("invalid method: {e}")))?;
        let mut url = self.checked_url(url)?;
        let body = match body {
            Some(asked) if matches!(parsed_method, Method::GET | Method::HEAD) => {
                name_in_address(&mut url, &asked)?;
                None
            }
            Some(asked) if parsed_method == Method::DELETE && asked == serde_json::json!({}) => {
                None
            }
            body => body,
        };

        let mut req = self.client.request(parsed_method, url);
        for (k, v) in headers {
            req = req.header(k, v.expose());
        }
        if let Some(payload) = body {
            req = req.json(&payload);
        }

        Ok(req.send().await?)
    }
}

/// Name what a GET or HEAD asks for in `url`'s query, a list as its name
/// once for each value: such a call carries no body.
fn name_in_address(url: &mut url::Url, asked: &Value) -> Result<(), GatewayError> {
    let asked = match asked {
        Value::Object(asked) => asked,
        Value::Null => return Ok(()),
        _ => {
            return Err(GatewayError::Validation(
                "what a GET asks for must be an object of names and values".to_string(),
            ));
        }
    };
    if let Some((name, _)) = url
        .query_pairs()
        .find(|(name, _)| asked.contains_key(name.as_ref()))
    {
        return Err(GatewayError::Validation(format!(
            "'{name}' already stands in the operation's address"
        )));
    }
    let mut named = Vec::new();
    for (name, value) in asked {
        let values = match value {
            Value::Array(values) => values.as_slice(),
            one => std::slice::from_ref(one),
        };
        for value in values {
            match value {
                Value::Null => {}
                Value::String(text) => named.push((name, text.clone())),
                Value::Number(_) | Value::Bool(_) => named.push((name, value.to_string())),
                Value::Array(_) | Value::Object(_) => {
                    return Err(GatewayError::Validation(format!(
                        "'{name}' goes into the address, so it must be text, a number, true or \
                         false, or a list of these"
                    )));
                }
            }
        }
    }
    if !named.is_empty() {
        url.query_pairs_mut().extend_pairs(named);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    //! zaru ITEM-1527: this client dials URLs a registrar wrote (a spec's
    //! `base_url` for workflow steps and the explorer, and its
    //! `source_fetch_url`), so it keeps the address rule `McpHttpClient`
    //! keeps (ADR-132 D5): no private, loopback or link-local address,
    //! whether named directly, by a host name that resolves to one, or
    //! through a redirect.
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// A loopback listener answering every connection with `reply`, and the
    /// count of connections it accepted.
    async fn answering(reply: String) -> (std::net::SocketAddr, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("addr");
        let hits = Arc::new(AtomicUsize::new(0));
        let counted = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                counted.fetch_add(1, Ordering::SeqCst);
                let mut buffer = [0u8; 4096];
                let _ = stream.read(&mut buffer).await;
                let _ = stream.write_all(reply.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        (address, hits)
    }

    fn json_ok() -> String {
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 11\r\nconnection: close\r\n\r\n{\"ok\":true}"
            .to_string()
    }

    fn redirect_to(location: &str) -> String {
        format!(
            "HTTP/1.1 302 Found\r\nlocation: {location}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
        )
    }

    /// Each URL must be refused at once (well inside the 15 s request
    /// timeout, so a refusal is the rule, not a dial that timed out).
    async fn refused_at_once(client: &HttpClient, url: &str) {
        let outcome = tokio::time::timeout(
            Duration::from_secs(3),
            client.execute("GET", url, &[], None, None),
        )
        .await;
        assert!(
            matches!(outcome, Ok(Err(_))),
            "{url} must be refused before any dial"
        );
    }

    #[tokio::test]
    async fn an_operation_url_on_a_private_loopback_or_link_local_address_is_refused() {
        let (address, hits) = answering(json_ok()).await;
        let client = HttpClient::new().expect("client");
        let port = address.port();
        for url in [
            format!("https://127.0.0.1:{port}/v1/items"),
            format!("https://[::ffff:127.0.0.1]:{port}/v1/items"),
            "https://[::1]/v1/items".to_string(),
            "https://10.0.0.5/v1/items".to_string(),
            "https://172.16.0.1/v1/items".to_string(),
            "https://192.168.1.10/v1/items".to_string(),
            "https://169.254.169.254/latest/meta-data/".to_string(),
            "https://100.64.0.1/v1/items".to_string(),
            "https://[fd00::1]/v1/items".to_string(),
            "https://[fe80::1]/v1/items".to_string(),
            "https://0.0.0.0/v1/items".to_string(),
        ] {
            refused_at_once(&client, &url).await;
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "the loopback server was dialled"
        );
    }

    #[tokio::test]
    async fn a_host_name_that_resolves_to_loopback_is_refused() {
        let (address, hits) = answering(json_ok()).await;
        let client = HttpClient::new().expect("client");
        let url = format!("https://localhost:{}/v1/items", address.port());
        assert!(client.execute("GET", &url, &[], None, None).await.is_err());
        assert!(client.get_json(&url).await.is_err());
        assert_eq!(hits.load(Ordering::SeqCst), 0, "localhost was dialled");
    }

    #[tokio::test]
    async fn a_spec_source_on_a_private_address_is_refused() {
        let (address, hits) = answering(json_ok()).await;
        let client = HttpClient::new().expect("client");
        for url in [
            format!("https://127.0.0.1:{}/openapi.json", address.port()),
            "https://169.254.169.254/latest/meta-data/".to_string(),
            "https://10.0.0.5/openapi.json".to_string(),
        ] {
            let outcome = tokio::time::timeout(Duration::from_secs(3), client.get_json(&url)).await;
            assert!(
                matches!(outcome, Ok(Err(_))),
                "{url} must be refused at once"
            );
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "the loopback server was dialled"
        );
    }

    /// What a call asks for goes where its method carries it: a GET names it
    /// in the address and has no body, and a POST has it as its body.
    #[tokio::test]
    async fn a_get_names_what_it_asks_for_in_the_address() {
        use axum::http::{Method, Uri};
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = seen.clone();
        let api = axum::Router::new().fallback(move |method: Method, uri: Uri, body: String| {
            let recorded = recorded.clone();
            async move {
                recorded
                    .lock()
                    .expect("calls")
                    .push(format!("{method} {uri} {body}"));
                axum::Json(serde_json::json!({}))
            }
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}/v1/items", listener.local_addr().expect("addr"));
        tokio::spawn(async move {
            let _ = axum::serve(listener, api).await;
        });
        let client = HttpClient::loopback_for_tests().expect("client");

        let asked =
            serde_json::json!({"name": "a b&c", "none": null, "page": 2, "tag": ["x", "y"]});
        for (method, asked) in [
            ("GET", asked),
            ("GET", serde_json::json!({})),
            ("DELETE", serde_json::json!({})),
            ("POST", serde_json::json!({"page": 2})),
        ] {
            client
                .execute(method, &url, &[], Some(asked), None)
                .await
                .expect("answered");
        }
        assert_eq!(
            *seen.lock().expect("calls"),
            [
                "GET /v1/items?name=a+b%26c&page=2&tag=x&tag=y ",
                "GET /v1/items ",
                "DELETE /v1/items ",
                "POST /v1/items {\"page\":2}",
            ]
        );

        // What cannot be named there is refused: left out, the call would
        // read more than was asked.
        let filtered = format!("{url}?page=1");
        for (url, asked) in [
            (&url, serde_json::json!({"filter": {"a": 1}})),
            (&url, serde_json::json!(["page"])),
            (&url, serde_json::json!("page=2")),
            (&filtered, serde_json::json!({"page": 2})),
        ] {
            let refused = client.execute("GET", url, &[], Some(asked), None).await;
            assert!(matches!(refused, Err(GatewayError::Validation(_))));
        }
        assert_eq!(seen.lock().expect("calls").len(), 4, "the API was called");
    }

    /// An API is called, and a description fetched, over https only (seal
    /// ADR-0002 D4): any other scheme is refused before any dial, and the
    /// refusal repeats neither the address nor a header.
    #[tokio::test]
    async fn an_address_that_is_not_https_is_refused_before_any_dial() {
        let client = HttpClient::new().expect("client");
        let headers = [(
            "authorization".to_string(),
            SensitiveString::new("Bearer a-test-credential"),
        )];
        for url in [
            "http://api.example.test/v1/items?key=in-the-query",
            "HTTP://api.example.test/v1/items?key=in-the-query",
            "ftp://api.example.test/v1/items?key=in-the-query",
        ] {
            for outcome in [
                client
                    .execute("GET", url, &headers, None, None)
                    .await
                    .map(|_| ()),
                client.get_json(url).await.map(|_| ()),
            ] {
                let Err(GatewayError::Validation(said)) = outcome else {
                    panic!("{url} must be refused by its scheme: {outcome:?}");
                };
                assert!(said.contains("https"), "{said}");
                assert!(!said.contains("in-the-query"), "{said}");
                assert!(!said.contains("a-test-credential"), "{said}");
            }
        }
    }

    #[tokio::test]
    async fn a_redirect_is_not_followed_by_an_operation_or_a_spec_fetch() {
        let (target, target_hits) = answering(json_ok()).await;
        let (redirector, redirector_hits) =
            answering(redirect_to(&format!("http://{target}/internal"))).await;
        // Loopback is allowed for this client only, so that the redirect,
        // not the address rule, is what is tested.
        let client = HttpClient::loopback_for_tests().expect("client");
        let url = format!("http://{redirector}/v1/items");
        assert!(
            client.execute("GET", &url, &[], None, None).await.is_err(),
            "a 3xx answer is an error, not an empty success"
        );
        assert!(client.get_json(&url).await.is_err());
        assert_eq!(redirector_hits.load(Ordering::SeqCst), 2);
        assert_eq!(
            target_hits.load(Ordering::SeqCst),
            0,
            "the redirect was followed"
        );
    }

    /// A call that finds nobody says so and names the host, never the whole
    /// address: its query may hold a key, and the text goes to the caller and
    /// into the audit record.
    #[tokio::test]
    async fn a_failed_connection_names_the_host_and_not_the_query() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("addr");
        drop(listener);
        let client = HttpClient::loopback_for_tests().expect("client");
        let url = format!("http://{address}/v1/items?key=in-the-query");
        for outcome in [
            client
                .execute("GET", &url, &[], None, None)
                .await
                .map(|_| ()),
            client.get_json(&url).await.map(|_| ()),
        ] {
            let said = outcome.expect_err("nobody listens there").to_string();
            assert!(said.contains("127.0.0.1"), "{said}");
            assert!(!said.contains("in-the-query"), "{said}");
        }
    }

    #[tokio::test]
    async fn the_test_client_still_reads_a_loopback_answer() {
        let (address, _) = answering(json_ok()).await;
        let client = HttpClient::loopback_for_tests().expect("client");
        let (status, body) = client
            .execute(
                "GET",
                &format!("http://{address}/v1/items"),
                &[],
                None,
                None,
            )
            .await
            .expect("answer");
        assert_eq!(status, 200);
        assert_eq!(body["ok"], true);
    }

    /// The answer is 11 bytes: with its length stated, and in chunks without
    /// one, it is read whole up to the limit and refused past it.
    #[tokio::test]
    async fn an_answer_over_the_limit_is_refused_and_never_cut() {
        let chunked = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n6\r\n{\"ok\":\r\n5\r\ntrue}\r\n0\r\n\r\n";
        let client = HttpClient::loopback_for_tests().expect("client");
        for reply in [json_ok(), chunked.to_string()] {
            let (address, _) = answering(reply.clone()).await;
            let url = format!("http://{address}/v1/items");
            for max in [None, Some(11)] {
                let (_, body) = client
                    .execute("GET", &url, &[], None, max)
                    .await
                    .expect("an answer within the limit");
                assert_eq!(body["ok"], true, "{max:?}: {reply}");
            }
            for max in [10, 0] {
                let refused = client.execute("GET", &url, &[], None, Some(max)).await;
                assert!(
                    matches!(
                        refused,
                        Err(GatewayError::ResponseTooLarge { max_bytes }) if max_bytes == max
                    ),
                    "{max}: {refused:?}"
                );
            }
        }
    }

    /// An answer that never ends is refused at the limit, not read on until
    /// the request times out.
    #[tokio::test]
    async fn an_endless_answer_is_refused_at_the_limit() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buffer = [0u8; 4096];
            let _ = stream.read(&mut buffer).await;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n")
                .await;
            while stream.write_all(&[b' '; 1024]).await.is_ok() {}
        });
        let client = HttpClient::loopback_for_tests().expect("client");
        let url = format!("http://{address}/v1/items");
        let refused = tokio::time::timeout(
            Duration::from_secs(5),
            client.execute("GET", &url, &[], None, Some(100_000)),
        )
        .await
        .expect("refused well before the request's own timeout");
        assert!(
            matches!(refused, Err(GatewayError::ResponseTooLarge { .. })),
            "{refused:?}"
        );
    }

    const MIB: usize = 1024 * 1024;

    /// An answer whose end is the connection's.
    const UNSTATED: &str = "HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n";

    fn stating(bytes: usize) -> String {
        format!("HTTP/1.1 200 OK\r\ncontent-length: {bytes}\r\nconnection: close\r\n\r\n")
    }

    /// `{"ok":true}` and blanks after it, `bytes` in all.
    fn padded(bytes: usize) -> Vec<u8> {
        let mut body = br#"{"ok":true}"#.to_vec();
        body.resize(bytes, b' ');
        body
    }

    /// The URL of a server that answers `head` and `body`.
    async fn sending(head: &str, body: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("addr");
        let head = head.to_string();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buffer = [0u8; 4096];
                let _ = stream.read(&mut buffer).await;
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&body).await;
                let _ = stream.shutdown().await;
            }
        });
        format!("http://{address}/v1/items")
    }

    /// Only a 2xx answer is a result. One that cannot be read is refused as
    /// the API's failure, which no caller takes for a lost connection.
    #[tokio::test]
    async fn only_a_2xx_answer_is_given_as_a_result() {
        let client = HttpClient::loopback_for_tests().expect("client");
        for (status, given) in [(200, true), (302, false), (422, false), (503, false)] {
            let head = format!("HTTP/1.1 {status} Said\r\nconnection: close\r\n\r\n");
            let url = sending(&head, padded(11)).await;
            let (answered, result) = client
                .execute_for_result("GET", &url, &[], None, None)
                .await
                .expect("an answer");
            assert_eq!(answered, status);
            assert_eq!(result.is_some(), given, "{status}");
        }

        let url = sending(UNSTATED, b"oops".to_vec()).await;
        let refused = client
            .execute_for_result("GET", &url, &[], None, None)
            .await;
        assert!(
            matches!(
                refused,
                Err(GatewayError::Refused {
                    code: RefusalCode::RemoteToolError,
                    ..
                })
            ),
            "{refused:?}"
        );
    }

    #[tokio::test]
    async fn an_api_answer_is_read_up_to_a_fixed_limit() {
        const LIMIT: usize = 8 * MIB;
        let more = Some(64 * MIB as u64);
        let client = HttpClient::loopback_for_tests().expect("client");
        let url = sending(UNSTATED, padded(LIMIT)).await;
        for max in [None, more] {
            let (_, body) = client
                .execute("GET", &url, &[], None, max)
                .await
                .expect("an answer within the limit");
            assert_eq!(body["ok"], true, "{max:?}");
        }

        let stated = stating(LIMIT + 1);
        for (head, bytes) in [
            (UNSTATED, LIMIT + 1),
            (UNSTATED, 64 * MIB),
            (stated.as_str(), LIMIT + 1),
        ] {
            let url = sending(head, padded(bytes)).await;
            for max in [None, more] {
                let refused = client.execute("GET", &url, &[], None, max).await;
                let Err(GatewayError::Refused { code, message, .. }) = &refused else {
                    panic!("{head}{bytes}, {max:?}: {refused:?}");
                };
                assert_eq!(*code, RefusalCode::RemoteToolError);
                assert!(message.contains("8 MiB"), "{message}");
                assert_eq!(message.contains("8388609 bytes"), head == stated);
            }
            // A capability's own lower limit is the one that refuses.
            let refused = client.execute("GET", &url, &[], None, Some(1000)).await;
            assert!(
                matches!(
                    refused,
                    Err(GatewayError::ResponseTooLarge { max_bytes: 1000 })
                ),
                "{refused:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_spec_is_read_up_to_a_fixed_limit() {
        const LIMIT: usize = 32 * MIB;
        let client = HttpClient::loopback_for_tests().expect("client");
        let url = sending(UNSTATED, padded(LIMIT)).await;
        let spec = client
            .get_json(&url)
            .await
            .expect("a spec within the limit");
        assert_eq!(spec["ok"], true);

        let stated = stating(LIMIT + 1);
        for (head, bytes) in [
            (UNSTATED, LIMIT + 1),
            (UNSTATED, 64 * MIB),
            (stated.as_str(), LIMIT + 1),
        ] {
            let url = sending(head, padded(bytes)).await;
            let refused = client.get_json(&url).await;
            let Err(GatewayError::Validation(message)) = &refused else {
                panic!("{head}{bytes}: {refused:?}");
            };
            assert!(message.contains("32 MiB"), "{message}");
            assert_eq!(message.contains("33554433 bytes"), head == stated);
        }
    }

    /// 148 bytes that unpack to 100,011: `{"ok":true}` and blanks. This client
    /// unpacks nothing; one that does must hold the limit to what it unpacks.
    #[tokio::test]
    async fn a_compressed_answer_does_not_pass_the_limit() {
        let packed: Vec<u8> = [
            &[31, 139, 8, 0, 0, 0, 0, 0, 2, 3, 237, 193, 49, 13, 0, 32][..],
            &[12, 0, 48, 43, 100, 50, 240, 179, 139, 131, 132, 192, 181],
            &[224, 29, 27, 28, 109, 43, 230, 136, 190, 215, 201, 219],
            &[0; 96],
            &[128, 111, 61, 93, 243, 122, 128, 171, 134, 1, 0],
        ]
        .concat();
        assert_eq!(packed.len(), 148);
        let head = "HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ncontent-length: 148\r\nconnection: close\r\n\r\n";
        let url = sending(head, packed).await;
        let client = HttpClient::loopback_for_tests().expect("client");
        let answer = client.execute("GET", &url, &[], None, Some(1000)).await;
        assert!(answer.is_err(), "{answer:?}");
    }
}
