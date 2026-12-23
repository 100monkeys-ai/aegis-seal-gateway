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
//! any port of a public address.

use std::net::IpAddr;
use std::sync::Arc;

use reqwest::Method;
use serde_json::Value;

use crate::application::remote_mcp::transport::{is_public, PublicOnlyResolver};
use crate::domain::SensitiveString;
use crate::infrastructure::errors::GatewayError;

#[derive(Clone)]
pub struct HttpClient {
    client: reqwest::Client,
    public_only: bool,
}

impl HttpClient {
    /// The production client: public addresses only.
    pub fn new() -> Result<Self, GatewayError> {
        Self::build(true)
    }

    /// The tests' client for a loopback server: no address rule, the same
    /// redirect and proxy rules.
    #[cfg(test)]
    pub(crate) fn loopback_for_tests() -> Result<Self, GatewayError> {
        Self::build(false)
    }

    fn build(public_only: bool) -> Result<Self, GatewayError> {
        let mut builder = reqwest::Client::builder()
            .no_proxy()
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

    /// Parse `url` and refuse it before any dial when it is not http(s) or
    /// names a non-public IP literal. A host name is checked at connect time
    /// by the resolver.
    fn checked_url(&self, url: &str) -> Result<url::Url, GatewayError> {
        let parsed = url::Url::parse(url)
            .map_err(|e| GatewayError::Validation(format!("invalid URL: {e}")))?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(GatewayError::Validation(format!(
                "URL scheme '{}' is not http or https",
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

    /// Fetch a JSON document (a spec's `source_fetch_url`) under the same
    /// rules as [`HttpClient::execute`].
    pub async fn get_json(&self, url: &str) -> Result<Value, GatewayError> {
        let url = self.checked_url(url)?;
        let resp = self.client.get(url).send().await?;
        Self::refuse_redirect(resp.status())?;
        let bytes = resp.bytes().await?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub async fn execute(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, SensitiveString)],
        body: Option<Value>,
    ) -> Result<(u16, Value), GatewayError> {
        let parsed_method = Method::from_bytes(method.as_bytes())
            .map_err(|e| GatewayError::Validation(format!("invalid method: {e}")))?;
        let url = self.checked_url(url)?;

        let mut req = self.client.request(parsed_method, url);
        for (k, v) in headers {
            req = req.header(k, v.expose());
        }
        if let Some(payload) = body {
            req = req.json(&payload);
        }

        let resp = req.send().await?;
        Self::refuse_redirect(resp.status())?;
        let status = resp.status().as_u16();
        let bytes = resp.bytes().await?;
        if bytes.is_empty() {
            Ok((status, serde_json::json!({})))
        } else {
            let value: Value = serde_json::from_slice(&bytes)?;
            Ok((status, value))
        }
    }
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
            client.execute("GET", url, &[], None),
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
            format!("http://127.0.0.1:{port}/v1/items"),
            format!("http://[::ffff:127.0.0.1]:{port}/v1/items"),
            "http://[::1]/v1/items".to_string(),
            "http://10.0.0.5/v1/items".to_string(),
            "http://172.16.0.1/v1/items".to_string(),
            "http://192.168.1.10/v1/items".to_string(),
            "http://169.254.169.254/latest/meta-data/".to_string(),
            "http://100.64.0.1/v1/items".to_string(),
            "http://[fd00::1]/v1/items".to_string(),
            "http://[fe80::1]/v1/items".to_string(),
            "http://0.0.0.0/v1/items".to_string(),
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
        let url = format!("http://localhost:{}/v1/items", address.port());
        assert!(client.execute("GET", &url, &[], None).await.is_err());
        assert!(client.get_json(&url).await.is_err());
        assert_eq!(hits.load(Ordering::SeqCst), 0, "localhost was dialled");
    }

    #[tokio::test]
    async fn a_spec_source_on_a_private_address_is_refused() {
        let (address, hits) = answering(json_ok()).await;
        let client = HttpClient::new().expect("client");
        for url in [
            format!("http://127.0.0.1:{}/openapi.json", address.port()),
            "http://169.254.169.254/latest/meta-data/".to_string(),
            "http://10.0.0.5/openapi.json".to_string(),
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
            client.execute("GET", &url, &[], None).await.is_err(),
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

    #[tokio::test]
    async fn the_test_client_still_reads_a_loopback_answer() {
        let (address, _) = answering(json_ok()).await;
        let client = HttpClient::loopback_for_tests().expect("client");
        let (status, body) = client
            .execute("GET", &format!("http://{address}/v1/items"), &[], None)
            .await
            .expect("answer");
        assert_eq!(status, 200);
        assert_eq!(body["ok"], true);
    }
}
