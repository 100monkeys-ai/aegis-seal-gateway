//! The MCP Streamable HTTP transport, as the 2025-11-25 specification states
//! it for a client (AEGIS ADR-132 G1): every JSON-RPC message is its own POST
//! (the protocol has no batching since 2025-06-18), `Accept` lists both
//! `application/json` and `text/event-stream`, a request's answer is read from
//! either a JSON body or an event stream, `MCP-Session-Id` and
//! `MCP-Protocol-Version` are sent after initialization.
//!
//! The gateway dials these servers itself, so ADR-132 D5's address rule holds
//! here: only public addresses, only ports 443 and 80. A host name is resolved
//! through a resolver that answers only public addresses, so the connection
//! cannot be steered to a private one between the check and the dial;
//! redirects are not followed, and no proxy from the environment is used.
//!
//! One server is the exception (DEC-132 clause 13): the private platform server
//! the gateway's own configuration names. Its client dials that name, port and
//! address and no other, over TLS that trusts the configured CA alone.
//!
//! The credential is a parameter of each send and is held nowhere here. No
//! log line or error built here carries it, a header value or the request
//! body; of the URL only the host. Of a response body only a 5xx answer's
//! JSON error text is kept, for the operator's log (see [`McpReply`]).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;

use crate::domain::{CredentialHeader, PrivateMcpServer, SensitiveString};

/// The version this gateway sends on `initialize` (AEGIS ADR-137 R3).
pub const MCP_PROTOCOL_VERSION: &str = "2025-11-25";

/// Answered `protocolVersion` values this gateway accepts, then sends back on
/// that call's later messages (AEGIS ADR-137 R3). Any other answer is refused.
pub const ACCEPTED_MCP_PROTOCOL_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26"];

pub fn protocol_version_accepted(version: &str) -> bool {
    ACCEPTED_MCP_PROTOCOL_VERSIONS.contains(&version)
}
const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Which addresses the client may dial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressPolicy {
    /// ADR-132 D5: public addresses only, ports 443 and 80 only.
    PublicOnly,
    /// The tests' loopback MCP server: loopback addresses only, any port.
    #[cfg(test)]
    LoopbackForTests,
}

/// Why a send produced no JSON-RPC answer. None of these carries a header,
/// a body, or any part of the URL but its host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpTransportError {
    /// The address rule refused the server's address.
    AddressRefused(String),
    /// The connection failed or timed out.
    Unreachable(Unreachable),
    /// The server answered something that is not an MCP answer.
    Protocol(String),
}

/// A request that got no answer, and why, as far as the HTTP client can say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unreachable {
    /// The short kind: "timed out", "could not connect" or "request failed".
    pub kind: &'static str,
    /// reqwest's description of the error with its source chain joined by
    /// ": ", the error predicates that hold, and the server's host, e.g.
    /// `error sending request: client error (SendRequest): connection closed
    /// before message completed (is: none; host: cortex.page)`.
    pub detail: String,
    /// Whether the failure came while the answer's body was being read, after
    /// the server had begun to answer.
    pub body_partly_read: bool,
}

/// What a POST answered.
#[derive(Debug)]
pub struct McpReply {
    pub status: u16,
    /// The `MCP-Session-Id` the server issued, if it issued one.
    pub session_id: Option<String>,
    /// The seconds the server asked the caller to wait, when it said
    /// ([`retry_after_of`]).
    pub retry_after: Option<u64>,
    /// The JSON-RPC response to the request sent (a 2xx answer), or the
    /// JSON-RPC error object a non-2xx body held; `None` for a 202 or a body
    /// that held neither.
    pub message: Option<Value>,
    /// A 5xx answer's body, kept only when it is a JSON object with an
    /// `error` or a `message` field; the caller logs its head with any echo
    /// of the credential replaced.
    pub error_body: Option<Value>,
}

#[derive(Clone)]
pub struct McpHttpClient {
    http: reqwest::Client,
    policy: AddressPolicy,
    /// Set on the private platform server's client: the one name and port it
    /// dials, in place of `policy`.
    private: Option<(String, u16)>,
}

/// How the private platform server's name is resolved.
#[derive(Debug, Clone)]
pub(crate) enum Lookup {
    System,
    #[cfg(test)]
    Fixed(Vec<IpAddr>),
}

impl McpHttpClient {
    pub fn new(policy: AddressPolicy) -> anyhow::Result<Self> {
        Self::build(policy, true)
    }

    /// A client for one handed URL (AEGIS ADR-137 R5, ADR-158 R15). Idle
    /// connections are not pooled, so dropping the client keeps nothing
    /// keyed by that URL.
    pub fn for_one_call(policy: AddressPolicy) -> anyhow::Result<Self> {
        Self::build(policy, false)
    }

    /// The client for the private platform server, and for nothing else.
    pub fn for_private_server(private: &PrivateMcpServer) -> anyhow::Result<Self> {
        let ca = std::fs::read(&private.ca_path)
            .map_err(|e| anyhow::anyhow!("private_mcp_servers.ca_path {}: {e}", private.ca_path))?;
        Self::private_client(private, &ca, Lookup::System)
    }

    pub(crate) fn private_client(
        private: &PrivateMcpServer,
        ca_pem: &[u8],
        lookup: Lookup,
    ) -> anyhow::Result<Self> {
        let authorities = reqwest::Certificate::from_pem_bundle(ca_pem)?;
        if authorities.is_empty() {
            anyhow::bail!(
                "private_mcp_servers.ca_path {} holds no certificate",
                private.ca_path
            );
        }
        let mut builder = Self::builder()
            .https_only(true)
            .tls_built_in_root_certs(false)
            .dns_resolver(Arc::new(PinnedResolver {
                address: private.address,
                lookup,
            }));
        for authority in authorities {
            builder = builder.add_root_certificate(authority);
        }
        Ok(Self {
            http: builder.build()?,
            policy: AddressPolicy::PublicOnly,
            private: Some((private.host().to_string(), private.port())),
        })
    }

    /// What every client here keeps: no proxy, no redirect, and the timeouts.
    fn builder() -> reqwest::ClientBuilder {
        // No proxy from the environment (HTTP_PROXY, HTTPS_PROXY,
        // ALL_PROXY): a proxy resolves the server's name itself, which would
        // skip the public-only resolver and the address rule (aa ITEM-197).
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(30))
    }

    fn build(policy: AddressPolicy, pool_idle: bool) -> anyhow::Result<Self> {
        let mut builder = Self::builder();
        if !pool_idle {
            builder = builder.pool_max_idle_per_host(0);
        }
        if policy == AddressPolicy::PublicOnly {
            builder = builder.dns_resolver(Arc::new(PublicOnlyResolver));
        }
        Ok(Self {
            http: builder.build()?,
            policy,
            private: None,
        })
    }

    /// Check a server's URL against the address rule before any dial.
    pub fn check_url(&self, url: &url::Url) -> Result<(), McpTransportError> {
        if let Some((host, port)) = &self.private {
            let configured = url.scheme() == "https"
                && url.host_str() == Some(host.as_str())
                && url.port_or_known_default() == Some(*port);
            return if configured {
                Ok(())
            } else {
                Err(McpTransportError::AddressRefused(
                    "not the private server's configured https name and port".to_string(),
                ))
            };
        }
        match self.policy {
            AddressPolicy::PublicOnly => public_address_allowed(url),
            #[cfg(test)]
            AddressPolicy::LoopbackForTests => {
                let host = url
                    .host()
                    .ok_or_else(|| McpTransportError::AddressRefused("no host".to_string()))?;
                match host {
                    url::Host::Ipv4(ip) if ip.is_loopback() => Ok(()),
                    url::Host::Ipv6(ip) if ip.is_loopback() => Ok(()),
                    _ => Err(McpTransportError::AddressRefused(
                        "the tests dial loopback only".to_string(),
                    )),
                }
            }
        }
    }

    /// POST one JSON-RPC message. `protocol_version`, the version the
    /// server answered on `initialize`, is sent as `MCP-Protocol-Version` on
    /// every message after it. `headers` are the credential headers handed
    /// on this call; they are not logged.
    pub async fn send(
        &self,
        url: &url::Url,
        session_id: Option<&str>,
        protocol_version: Option<&str>,
        credential: &SensitiveString,
        headers: &[CredentialHeader],
        message: &Value,
    ) -> Result<McpReply, McpTransportError> {
        self.check_url(url)?;
        let mut request = self
            .http
            .post(url.clone())
            .header(
                reqwest::header::ACCEPT,
                "application/json, text/event-stream",
            )
            .header(reqwest::header::CONTENT_TYPE, "application/json");
        let authorization_handed = headers
            .iter()
            .any(|header| header.name.eq_ignore_ascii_case("authorization"));
        if !credential.expose().is_empty() && !authorization_handed {
            request = request.bearer_auth(credential.expose());
        }
        for header in headers {
            request = request.header(header.name.as_str(), header.value.expose());
        }
        let mut request = request.body(message.to_string());
        if let Some(version) = protocol_version {
            request = request.header("MCP-Protocol-Version", version);
        }
        if let Some(id) = session_id {
            request = request.header("MCP-Session-Id", id);
        }
        let response = request
            .send()
            .await
            .map_err(|e| transport_error(url, e, false))?;

        let status = response.status().as_u16();
        let header = |name: &str| {
            response
                .headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(ToString::to_string)
        };
        let session = header("mcp-session-id");
        let retry_after = retry_after_of(
            header("retry-after").as_deref(),
            header("ratelimit").as_deref(),
            header("ratelimit-reset").as_deref(),
            chrono::Utc::now(),
        );
        let event_stream = header("content-type")
            .map(|v| v.to_ascii_lowercase().starts_with("text/event-stream"))
            .unwrap_or(false);
        let request_id = message.get("id").cloned();

        let mut error_body = None;
        let message = if status == 202 {
            None
        } else if event_stream {
            read_event_stream(url, response, request_id.as_ref()).await?
        } else {
            let body = read_capped(url, response).await?;
            if body.is_empty() {
                None
            } else {
                let parsed = serde_json::from_slice::<Value>(&body).ok();
                if status >= 500 && is_json_error(parsed.as_ref()) {
                    error_body = parsed.clone();
                }
                parsed
            }
        };
        Ok(McpReply {
            status,
            session_id: session,
            retry_after,
            message,
            error_body,
        })
    }
}

/// The seconds a rate-limited server asks the caller to wait, from the
/// first of its fields that says: `Retry-After` as seconds or as an HTTP
/// date (RFC 9110 10.2.3), then the `RateLimit` field's `t=<seconds>`
/// (draft-ietf-httpapi-ratelimit-headers), then `RateLimit-Reset` in
/// seconds. A date already past waits nothing. `None` when no field says.
pub(crate) fn retry_after_of(
    retry_after: Option<&str>,
    ratelimit: Option<&str>,
    ratelimit_reset: Option<&str>,
    now: chrono::DateTime<chrono::Utc>,
) -> Option<u64> {
    if let Some(value) = retry_after.map(str::trim) {
        if let Ok(seconds) = value.parse::<u64>() {
            return Some(seconds);
        }
        if let Ok(at) = chrono::DateTime::parse_from_rfc2822(value) {
            let wait = at.with_timezone(&chrono::Utc) - now;
            return Some(wait.num_seconds().max(0) as u64);
        }
    }
    if let Some(field) = ratelimit {
        let reset = field
            .split([';', ','])
            .filter_map(|part| part.trim().strip_prefix("t="))
            .find_map(|n| n.trim().parse::<u64>().ok());
        if reset.is_some() {
            return reset;
        }
    }
    ratelimit_reset.and_then(|v| v.trim().parse().ok())
}

/// Whether a body is a JSON object carrying an `error` or a `message` field.
fn is_json_error(body: Option<&Value>) -> bool {
    body.and_then(Value::as_object)
        .is_some_and(|object| object.contains_key("error") || object.contains_key("message"))
}

/// The unreachable error `err` amounts to. Its description is taken with the
/// URL removed, since reqwest prints the whole URL; only the host is added.
fn transport_error(
    url: &url::Url,
    err: reqwest::Error,
    body_partly_read: bool,
) -> McpTransportError {
    let kind = if err.is_timeout() {
        "timed out"
    } else if err.is_connect() {
        "could not connect"
    } else {
        "request failed"
    };
    let err = err.without_url();
    let mut chain = err.to_string();
    let mut source = std::error::Error::source(&err);
    while let Some(cause) = source {
        chain.push_str(": ");
        chain.push_str(&cause.to_string());
        source = cause.source();
    }
    let predicates: Vec<&str> = [
        (err.is_redirect(), "redirect"),
        (err.is_body(), "body"),
        (err.is_decode(), "decode"),
        (err.is_connect(), "connect"),
        (err.is_timeout(), "timeout"),
    ]
    .into_iter()
    .filter_map(|(holds, word)| holds.then_some(word))
    .collect();
    let predicates = if predicates.is_empty() {
        "none".to_string()
    } else {
        predicates.join(", ")
    };
    let host = url.host_str().unwrap_or("none");
    McpTransportError::Unreachable(Unreachable {
        kind,
        detail: format!("{chain} (is: {predicates}; host: {host})"),
        body_partly_read,
    })
}

async fn read_capped(
    url: &url::Url,
    mut response: reqwest::Response,
) -> Result<Vec<u8>, McpTransportError> {
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| transport_error(url, e, true))?
    {
        body.extend_from_slice(&chunk);
        if body.len() > MAX_RESPONSE_BYTES {
            return Err(McpTransportError::Protocol(
                "the answer is larger than the gateway reads".to_string(),
            ));
        }
    }
    Ok(body)
}

/// Read an SSE answer until the JSON-RPC response to `request_id` arrives.
/// Requests and notifications the server sends before it are skipped.
async fn read_event_stream(
    url: &url::Url,
    mut response: reqwest::Response,
    request_id: Option<&Value>,
) -> Result<Option<Value>, McpTransportError> {
    let mut buffer = EventBuffer::default();
    let mut read = 0usize;
    loop {
        while let Some(event) = buffer.next_event() {
            if let Some(found) = response_in_event(&event, request_id) {
                return Ok(Some(found));
            }
        }
        match response
            .chunk()
            .await
            .map_err(|e| transport_error(url, e, true))?
        {
            Some(chunk) => {
                read += chunk.len();
                if read > MAX_RESPONSE_BYTES {
                    return Err(McpTransportError::Protocol(
                        "the event stream is larger than the gateway reads".to_string(),
                    ));
                }
                buffer.push(&chunk);
            }
            None => {
                // The stream ended: a last event may lack its blank line.
                return Ok(response_in_event(&buffer.rest(), request_id));
            }
        }
    }
}

/// The bytes of an event stream not yet read as events. A chunk may end
/// inside a letter, so only a whole event is decoded; and no byte is searched
/// again for an event's end, but the few a separator may have begun in.
#[derive(Default)]
struct EventBuffer {
    bytes: Vec<u8>,
    /// Where the next event starts.
    start: usize,
    /// Up to where `bytes` holds no separator.
    searched: usize,
}

impl EventBuffer {
    fn push(&mut self, chunk: &[u8]) {
        self.bytes.drain(..self.start);
        self.searched -= self.start;
        self.start = 0;
        self.bytes.extend_from_slice(chunk);
    }

    /// The next complete event, without the blank line that ends it.
    fn next_event(&mut self) -> Option<String> {
        for at in self.searched..self.bytes.len() {
            let rest = &self.bytes[at..];
            let separator = if rest.starts_with(b"\n\n") {
                2
            } else if rest.starts_with(b"\r\n\r\n") {
                4
            } else {
                continue;
            };
            let event = String::from_utf8_lossy(&self.bytes[self.start..at]).into_owned();
            self.start = at + separator;
            self.searched = self.start;
            return Some(event);
        }
        // The last three bytes may begin a separator the next chunk ends.
        self.searched = self.bytes.len().saturating_sub(3).max(self.start);
        None
    }

    /// What is left when the stream ends.
    fn rest(&self) -> String {
        String::from_utf8_lossy(&self.bytes[self.start..]).into_owned()
    }
}

fn response_in_event(event: &str, request_id: Option<&Value>) -> Option<Value> {
    let data: Vec<&str> = event
        .lines()
        .filter_map(|line| line.strip_prefix("data:"))
        .map(|rest| rest.strip_prefix(' ').unwrap_or(rest))
        .collect();
    if data.is_empty() {
        return None;
    }
    let value: Value = serde_json::from_str(&data.join("\n")).ok()?;
    let is_response = value.get("result").is_some() || value.get("error").is_some();
    let matches = match request_id {
        Some(id) => value.get("id") == Some(id),
        None => true,
    };
    (is_response && matches).then_some(value)
}

/// Resolves a host name to its public addresses only (ADR-132 D5). Shared
/// with `infrastructure::http_client::HttpClient`, which dials API specs
/// under the same rule (zaru ITEM-1527).
pub(crate) struct PublicOnlyResolver;

impl reqwest::dns::Resolve for PublicOnlyResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addresses: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|address| is_public(address.ip()))
                .collect();
            if addresses.is_empty() {
                return Err("the host resolves to no public address".into());
            }
            Ok(Box::new(addresses.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// Resolves the private platform server's name, and answers only when every
/// address it resolves to is the configured one (DEC-132 clause 13).
struct PinnedResolver {
    address: IpAddr,
    lookup: Lookup,
}

impl reqwest::dns::Resolve for PinnedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        let pinned = self.address;
        let lookup = self.lookup.clone();
        Box::pin(async move {
            let resolved: Vec<IpAddr> = match lookup {
                Lookup::System => tokio::net::lookup_host((host.as_str(), 0))
                    .await?
                    .map(|address| address.ip())
                    .collect(),
                #[cfg(test)]
                Lookup::Fixed(addresses) => addresses,
            };
            if resolved.is_empty() || resolved.iter().any(|address| *address != pinned) {
                return Err("the name does not resolve to the configured address alone".into());
            }
            let pinned = std::iter::once(SocketAddr::new(pinned, 0));
            Ok(Box::new(pinned) as reqwest::dns::Addrs)
        })
    }
}

/// ADR-132 D5 for a URL: public addresses only, ports 443 and 80 only.
/// A domain name is not resolved here; [`PublicOnlyResolver`] does that at
/// connect time and drops any private answer.
pub fn public_address_allowed(url: &url::Url) -> Result<(), McpTransportError> {
    let port = url
        .port_or_known_default()
        .ok_or_else(|| McpTransportError::AddressRefused("no port".to_string()))?;
    let host = url
        .host()
        .ok_or_else(|| McpTransportError::AddressRefused("no host".to_string()))?;
    if port != 443 && port != 80 {
        return Err(McpTransportError::AddressRefused(format!(
            "port {port} is not 443 or 80"
        )));
    }
    let literal = match host {
        url::Host::Ipv4(ip) => Some(IpAddr::V4(ip)),
        url::Host::Ipv6(ip) => Some(IpAddr::V6(ip)),
        url::Host::Domain(_) => None,
    };
    if let Some(ip) = literal {
        if !is_public(ip) {
            return Err(McpTransportError::AddressRefused(
                "a private address".to_string(),
            ));
        }
    }
    Ok(())
}

/// Whether `ip` is a public unicast address.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_public_v4(v4),
            None => is_public_v6(v6),
        },
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || a == 0
        || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (18..=19).contains(&b))
        || a >= 240)
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let first = ip.segments()[0];
    !(ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (first & 0xfe00) == 0xfc00
        || (first & 0xffc0) == 0xfe80
        || first == 0x2001 && ip.segments()[1] == 0x0db8
        || ip.segments()[..6] == [0, 0, 0, 0, 0, 0])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// aa ITEM-197: no proxy from the environment carries an MCP dial. A
    /// proxy resolves the server's name itself, so the public-only resolver
    /// and the address rule would be skipped. The client is built with
    /// HTTP_PROXY naming a local listener; a dial to a public name must never
    /// reach that listener.
    #[tokio::test]
    async fn the_client_takes_no_proxy_from_the_environment() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let proxy = format!("http://{}", listener.local_addr().expect("addr"));
        let names = ["HTTP_PROXY", "http_proxy"];
        let before: Vec<_> = names.iter().map(std::env::var_os).collect();
        for name in names {
            std::env::set_var(name, &proxy);
        }
        let client = McpHttpClient::new(AddressPolicy::PublicOnly);
        for (name, value) in names.iter().zip(before) {
            match value {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
        let client = client.expect("client");

        let dial = tokio::time::timeout(
            Duration::from_secs(3),
            client.http.get("http://mcp.example.test/mcp").send(),
        );
        let proxied = tokio::time::timeout(Duration::from_secs(3), listener.accept());
        let (_, proxied) = tokio::join!(dial, proxied);
        assert!(
            proxied.is_err(),
            "the MCP client sent its dial to the proxy named in the environment"
        );
    }

    #[test]
    fn only_public_addresses_and_web_ports_are_dialled() {
        let client = McpHttpClient::new(AddressPolicy::PublicOnly).expect("client");
        for refused in [
            "https://127.0.0.1/mcp",
            "https://10.0.0.5/mcp",
            "https://192.168.1.10/mcp",
            "https://172.16.0.1/mcp",
            "https://169.254.169.254/mcp",
            "https://100.64.0.1/mcp",
            "https://[::1]/mcp",
            "https://[fd00::1]/mcp",
            "https://[fe80::1]/mcp",
            "https://[::ffff:10.0.0.1]/mcp",
            "https://mcp.example.test:8443/mcp",
        ] {
            let url = url::Url::parse(refused).expect("url");
            assert!(
                matches!(
                    client.check_url(&url),
                    Err(McpTransportError::AddressRefused(_))
                ),
                "{refused} must be refused"
            );
        }
        for allowed in [
            "https://93.184.216.34/mcp",
            "http://mcp.example.test/mcp",
            "https://mcp.example.test/mcp",
        ] {
            let url = url::Url::parse(allowed).expect("url");
            assert!(client.check_url(&url).is_ok(), "{allowed} must pass");
        }
    }

    #[test]
    fn an_event_stream_answer_is_found_among_other_messages() {
        let stream = "id: 1\ndata:\n\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":7,\n\n";
        let mut buffer = EventBuffer::default();
        buffer.push(stream.as_bytes());
        let mut found = None;
        while let Some(event) = buffer.next_event() {
            if let Some(v) = response_in_event(&event, Some(&serde_json::json!(7))) {
                found = Some(v);
            }
        }
        assert!(found.is_none(), "an unparsable event is skipped");
        let event = "data: {\"jsonrpc\":\"2.0\",\"id\":7,\r\ndata: \"result\":{\"ok\":true}}";
        let value = response_in_event(event, Some(&serde_json::json!(7))).expect("the response");
        assert_eq!(value["result"]["ok"], true);
        assert!(response_in_event(event, Some(&serde_json::json!(8))).is_none());
    }

    /// Answers one request with an event stream of `pieces`, one HTTP chunk
    /// each, which the client reads one at a time.
    async fn event_stream_of(pieces: Vec<Vec<u8>>) -> url::Url {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let address = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut request = Vec::new();
            let mut part = [0u8; 4096];
            while !request.ends_with(b"}") {
                let read = socket.read(&mut part).await.expect("read");
                assert!(read > 0, "the request ended before its body");
                request.extend_from_slice(&part[..read]);
            }
            let mut answer = b"HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n".to_vec();
            for piece in pieces {
                answer.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
                answer.extend_from_slice(&piece);
                answer.extend_from_slice(b"\r\n");
            }
            answer.extend_from_slice(b"0\r\n\r\n");
            socket.write_all(&answer).await.expect("write");
        });
        url::Url::parse(&format!("http://{address}/mcp")).expect("url")
    }

    async fn answer_of(pieces: Vec<Vec<u8>>) -> Option<Value> {
        let url = event_stream_of(pieces).await;
        McpHttpClient::new(AddressPolicy::LoopbackForTests)
            .expect("client")
            .send(
                &url,
                None,
                None,
                &SensitiveString::new("token"),
                &[],
                &serde_json::json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call"}),
            )
            .await
            .expect("the stream is read")
            .message
    }

    #[tokio::test]
    async fn a_letter_cut_between_two_chunks_is_read_whole() {
        for letter in ["\u{e9}", "\u{1f642}"] {
            let text = format!("a{letter}b");
            let answer = serde_json::json!({"jsonrpc": "2.0", "id": 7, "result": {"text": text}});
            let stream = format!("data: {answer}\n\n");
            let at = stream.find(letter).expect("the letter is sent as it is");
            for cut in 1..letter.len() {
                let (first, second) = stream.as_bytes().split_at(at + cut);
                let message = answer_of(vec![first.to_vec(), second.to_vec()])
                    .await
                    .expect("the answer");
                assert_eq!(message["result"]["text"], text, "cut after byte {cut}");
            }
        }
    }

    #[tokio::test]
    async fn an_event_is_found_wherever_the_stream_is_cut() {
        for end in ["\n\n", "\r\n\r\n"] {
            let note = serde_json::json!({"jsonrpc": "2.0", "method": "notifications/progress"});
            let answer = serde_json::json!({"jsonrpc": "2.0", "id": 7, "result": {"ok": true}});
            let stream = format!("data: {note}{end}data: {answer}{end}");
            let bytes = stream.bytes().map(|byte| vec![byte]).collect();
            let message = answer_of(bytes).await.expect("the answer");
            assert_eq!(message["result"]["ok"], true);
        }
    }
}

#[cfg(test)]
mod retry_after_tests {
    use super::retry_after_of;
    use chrono::TimeZone;

    #[test]
    fn each_field_a_server_may_use_says_how_long_to_wait() {
        let now = chrono::Utc.with_ymd_and_hms(2026, 12, 5, 0, 6, 49).unwrap();
        assert_eq!(retry_after_of(Some(" 7 "), None, None, now), Some(7));
        assert_eq!(
            retry_after_of(Some("Sat, 05 Dec 2026 00:08:19 GMT"), None, None, now),
            Some(90)
        );
        assert_eq!(
            retry_after_of(Some("Sat, 05 Dec 2026 00:00:00 GMT"), None, None, now),
            Some(0),
            "a date already past waits nothing"
        );
        assert_eq!(
            retry_after_of(None, Some("\"api\";r=0;t=42"), None, now),
            Some(42)
        );
        assert_eq!(retry_after_of(None, None, Some("13"), now), Some(13));
        assert_eq!(
            retry_after_of(Some("soon"), Some("\"api\";r=0;t=5"), None, now),
            Some(5),
            "an unreadable Retry-After gives way to the next field"
        );
        assert_eq!(retry_after_of(None, Some("\"api\";r=0"), None, now), None);
        assert_eq!(retry_after_of(None, None, None, now), None);
    }
}
