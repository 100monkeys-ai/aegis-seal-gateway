//! Remote MCP servers as a tool source (AEGIS ADR-132 G1, G5, G6).
//!
//! **No session is kept (ADR-132 H9, ADR-137 R5).** The gateway holds nothing
//! about a remote server between calls: each tool call, and each listing, is
//! its own handshake (`initialize`, then `notifications/initialized`) followed
//! by the request, and everything the handshake answered is dropped when the
//! call returns. The `MCP-Session-Id` the server answers on `initialize` is
//! sent on that call's later messages and then forgotten, and so is the
//! protocol version it answered. A person's own server is the same, and its
//! URL and credential headers are not kept either: the client that dialled
//! them is dropped with the call and is not the client registered servers
//! share, so no idle connection remains keyed by that URL. Gateway replicas
//! therefore share no state and are balanced blindly. A per-replica cache may
//! only ever be an optimisation that correctness never needs; there is none.
//!
//! **The credential.** It arrives on each call, resolved by the orchestrator,
//! and lives only as long as that call: it is a parameter here, sent as
//! `Authorization: Bearer` and dropped when the call returns. Nothing here
//! logs, stores or relays it: a server's result and its error text are
//! relayed with any occurrence of it replaced (`sent`).
//!
//! **One retry, for a listing only.** A listing whose handshake or
//! `tools/list` gets no answer at all (the transport's `Unreachable`, before
//! any of an answer was read) is made once more, on a new handshake, after
//! [`RETRY_PAUSE`]; the retry is logged at info, and only the second failure
//! is logged as unreachable and refused. Nothing else is retried: not a
//! status the server answered (a 4xx, a 429 with its `Retry-After`, a 5xx),
//! not an answer whose body was partly read, and never a `tools/call`, which
//! may write. A listing reads only, so making it twice changes nothing.

use std::collections::HashMap;
use std::time::Duration;

use serde_json::{json, Value};

use crate::domain::{CredentialHeader, RemoteMcpServer, SensitiveString};
use crate::infrastructure::errors::{GatewayError, RefusalCode};
pub(crate) mod sent;
pub mod transport;

use self::sent::SentValues;
use self::transport::{
    protocol_version_accepted, public_address_allowed, AddressPolicy, McpHttpClient, McpReply,
    McpTransportError,
};

const NOT_PUBLIC: &str = "it is not a public address";
const NOT_HTTPS: &str = "it is not https on port 443";
const NO_ANSWER: &str = "it did not answer";

const MAX_LIST_PAGES: usize = 50;
const MAX_RELAYED_MESSAGE: usize = 1000;
/// How long a listing waits before its one retry.
const RETRY_PAUSE: Duration = Duration::from_millis(250);
/// How much of a 5xx answer's JSON error body the log carries.
const MAX_LOGGED_ERROR_BODY: usize = 200;

/// Why one attempt failed: a transport error not yet logged or refused, so
/// the caller can decide on a retry first, or a refusal already decided.
enum Failure {
    Transport(McpTransportError),
    Refused(GatewayError),
}

impl From<GatewayError> for Failure {
    fn from(err: GatewayError) -> Self {
        Self::Refused(err)
    }
}

impl Failure {
    /// Whether this failure may be retried: no answer came at all.
    fn retryable(&self) -> bool {
        matches!(
            self,
            Self::Transport(McpTransportError::Unreachable(unreachable))
                if !unreachable.body_partly_read
        )
    }

    /// The refusal this failure amounts to, logging a transport error.
    /// `handed` is a person's own server: a transport failure uses R5's sentence.
    fn into_refusal(self, server: &RemoteMcpServer, handed: bool) -> GatewayError {
        match self {
            Self::Transport(err) if handed => handed_transport_refusal(server, &err),
            Self::Transport(err) => transport_refusal(server, &err),
            Self::Refused(err) => err,
        }
    }
}

/// A remote tool as `tools/list` described it, under its exposed name.
#[derive(Debug, Clone, PartialEq)]
pub struct RemoteTool {
    /// `<server>.<tool>`.
    pub name: String,
    pub description: String,
    pub input_schema: Value,
    pub server: String,
}

/// What a tool call answers: the `tools/call` result, unchanged but for the
/// values sent as this call's credential, which are replaced ([`SentValues`]),
/// and the `_grounding` the server answered on that call's `initialize`, when
/// it answered one that is not null (AEGIS ADR-132 H9a), treated the same. The grounding is never
/// folded into the result, which every agent's remote result carries, and
/// never logged or audited here.
#[derive(Debug, Clone, PartialEq)]
pub struct RemoteCallAnswer {
    pub result: Value,
    pub grounding: Option<Value>,
}

/// What one call's handshake answered; it lives only as long as that call.
struct Handshake {
    session_id: Option<String>,
    protocol_version: String,
    /// The `initialize` result's `_grounding`, when present and not null.
    grounding: Option<Value>,
    /// The JSON-RPC id of the next request on this handshake (`initialize`
    /// is 1).
    next_id: u64,
}

impl Handshake {
    fn next_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }
}

pub struct RemoteMcpEngine {
    servers: HashMap<String, RemoteMcpServer>,
    client: McpHttpClient,
    /// The one private platform server, with the client that dials it and
    /// nothing else (AEGIS DEC-132 clause 13).
    private: Option<(RemoteMcpServer, McpHttpClient)>,
    /// Replaces the one-call client in tests, after the address rule has
    /// already accepted the URL. Production never sets it.
    #[cfg(test)]
    handed_observation: Option<std::sync::Arc<HandedObservation>>,
}

impl RemoteMcpEngine {
    pub fn new(servers: Vec<RemoteMcpServer>, client: McpHttpClient) -> Self {
        Self {
            servers: servers
                .into_iter()
                .map(|server| (server.name.clone(), server))
                .collect(),
            client,
            private: None,
            #[cfg(test)]
            handed_observation: None,
        }
    }

    /// Add the private platform server, dialled by `client` alone.
    pub fn with_private_server(mut self, server: RemoteMcpServer, client: McpHttpClient) -> Self {
        self.private = Some((server, client));
        self
    }

    #[cfg(test)]
    pub(crate) fn with_handed_observation(
        mut self,
        observation: std::sync::Arc<HandedObservation>,
    ) -> Self {
        self.handed_observation = Some(observation);
        self
    }

    pub fn is_registered(&self, server: &str) -> bool {
        self.private_named(server).is_some() || self.servers.contains_key(server)
    }

    fn private_named(&self, name: &str) -> Option<&(RemoteMcpServer, McpHttpClient)> {
        self.private
            .as_ref()
            .filter(|(server, _)| server.name == name)
    }

    /// The tools `server` shows the holder of `credential` (its list depends
    /// on the credential), named `<server>.<tool>`: one handshake, its pages
    /// on it; made once more if it got no answer at all (the module's
    /// "One retry").
    pub async fn list_tools(
        &self,
        server: &str,
        credential: &SensitiveString,
    ) -> Result<Vec<RemoteTool>, GatewayError> {
        let (registered, client) = self.server(server)?;
        let via = Outbound::Client(client);
        self.list_on(&via, registered, credential, &[], false).await
    }

    /// List the tools of a person's own server at `url` for this call only
    /// (AEGIS ADR-137 R5, ADR-158 R15). A registered name is refused and
    /// nothing is dialled. The URL and `headers` are not kept.
    pub async fn list_own_server(
        &self,
        name: &str,
        url: &str,
        credential: &SensitiveString,
        headers: &[CredentialHeader],
    ) -> Result<Vec<RemoteTool>, GatewayError> {
        if self.is_registered(name) {
            return Err(platform_name_refusal(name));
        }
        let server = admit_own_server(name, url)?;
        validate_credential_headers(headers)?;
        validate_credential_size(name, url, credential, headers)?;
        self.list_handed(&server, credential, headers).await
    }

    /// Call `tool` on a person's own server at `url` for this call only.
    pub async fn call_own_server(
        &self,
        name: &str,
        url: &str,
        credential: &SensitiveString,
        headers: &[CredentialHeader],
        tool: &str,
        arguments: Value,
    ) -> Result<RemoteCallAnswer, GatewayError> {
        if self.is_registered(name) {
            return Err(platform_name_refusal(name));
        }
        let server = admit_own_server(name, url)?;
        validate_credential_headers(headers)?;
        validate_credential_size(name, url, credential, headers)?;
        self.call_handed(&server, credential, headers, tool, arguments)
            .await
    }

    async fn list_handed(
        &self,
        server: &RemoteMcpServer,
        credential: &SensitiveString,
        headers: &[CredentialHeader],
    ) -> Result<Vec<RemoteTool>, GatewayError> {
        #[cfg(test)]
        if let Some(observation) = &self.handed_observation {
            let via = Outbound::Observed(observation.as_ref());
            return self.list_on(&via, server, credential, headers, true).await;
        }
        let client = one_handed_client(server)?;
        let via = Outbound::Client(&client);
        let listed = self.list_on(&via, server, credential, headers, true).await;
        drop(client);
        listed
    }

    async fn call_handed(
        &self,
        server: &RemoteMcpServer,
        credential: &SensitiveString,
        headers: &[CredentialHeader],
        tool: &str,
        arguments: Value,
    ) -> Result<RemoteCallAnswer, GatewayError> {
        #[cfg(test)]
        if let Some(observation) = &self.handed_observation {
            let via = Outbound::Observed(observation.as_ref());
            return self
                .call_on(&via, server, credential, headers, tool, arguments, true)
                .await;
        }
        let client = one_handed_client(server)?;
        let via = Outbound::Client(&client);
        let called = self
            .call_on(&via, server, credential, headers, tool, arguments, true)
            .await;
        drop(client);
        called
    }

    async fn list_on(
        &self,
        via: &Outbound<'_>,
        registered: &RemoteMcpServer,
        credential: &SensitiveString,
        headers: &[CredentialHeader],
        handed: bool,
    ) -> Result<Vec<RemoteTool>, GatewayError> {
        match self.list_once(via, registered, credential, headers).await {
            Err(failure) if failure.retryable() => {
                tracing::info!(server = %registered.name, "remote MCP server retried once");
                tokio::time::sleep(RETRY_PAUSE).await;
                self.list_once(via, registered, credential, headers)
                    .await
                    .map_err(|failure| failure.into_refusal(registered, handed))
            }
            listed => listed.map_err(|failure| failure.into_refusal(registered, handed)),
        }
    }

    /// One listing: a handshake and the pages of `tools/list` on it.
    async fn list_once(
        &self,
        via: &Outbound<'_>,
        registered: &RemoteMcpServer,
        credential: &SensitiveString,
        headers: &[CredentialHeader],
    ) -> Result<Vec<RemoteTool>, Failure> {
        let mut handshake = self.handshake(via, registered, credential, headers).await?;
        let mut tools = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..MAX_LIST_PAGES {
            let params = match &cursor {
                Some(c) => json!({ "cursor": c }),
                None => json!({}),
            };
            let page = self
                .request(
                    via,
                    registered,
                    &mut handshake,
                    credential,
                    headers,
                    "tools/list",
                    params,
                )
                .await?;
            for tool in page
                .result
                .get("tools")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let Some(name) = tool.get("name").and_then(Value::as_str) else {
                    continue;
                };
                tools.push(RemoteTool {
                    name: registered.tool_name(name),
                    description: tool
                        .get("description")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                    input_schema: tool
                        .get("inputSchema")
                        .cloned()
                        .unwrap_or_else(|| json!({"type": "object"})),
                    server: registered.name.clone(),
                });
            }
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        Ok(tools)
    }

    /// Call `tool` on `server` with `arguments` unchanged, on a handshake of
    /// its own; answers the `tools/call` result (an `isError` result
    /// included) beside the grounding that handshake answered, as
    /// [`RemoteCallAnswer`] says.
    pub async fn call_tool(
        &self,
        server: &str,
        credential: &SensitiveString,
        tool: &str,
        arguments: Value,
    ) -> Result<RemoteCallAnswer, GatewayError> {
        let (registered, client) = self.server(server)?;
        let via = Outbound::Client(client);
        self.call_on(&via, registered, credential, &[], tool, arguments, false)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn call_on(
        &self,
        via: &Outbound<'_>,
        server: &RemoteMcpServer,
        credential: &SensitiveString,
        headers: &[CredentialHeader],
        tool: &str,
        arguments: Value,
        handed: bool,
    ) -> Result<RemoteCallAnswer, GatewayError> {
        let refusal = |failure: Failure| failure.into_refusal(server, handed);
        let mut handshake = self
            .handshake(via, server, credential, headers)
            .await
            .map_err(refusal)?;
        let answered = self
            .request(
                via,
                server,
                &mut handshake,
                credential,
                headers,
                "tools/call",
                json!({ "name": tool, "arguments": arguments }),
            )
            .await
            .map_err(refusal)?;
        Ok(RemoteCallAnswer {
            result: answered.result,
            grounding: handshake.grounding,
        })
    }

    /// The registered server `name`, and the client that may dial it.
    fn server(&self, name: &str) -> Result<(&RemoteMcpServer, &McpHttpClient), GatewayError> {
        if let Some((server, client)) = self.private_named(name) {
            return Ok((server, client));
        }
        self.servers
            .get(name)
            .map(|server| (server, &self.client))
            .ok_or_else(|| {
                GatewayError::refused(
                    RefusalCode::NotFound,
                    format!("Not found: server '{name}'."),
                )
            })
    }

    /// One request on `handshake`. A 404 is the server's answer, relayed as
    /// a refusal: nothing is retried, since nothing was kept to go stale.
    #[allow(clippy::too_many_arguments)]
    async fn request(
        &self,
        via: &Outbound<'_>,
        server: &RemoteMcpServer,
        handshake: &mut Handshake,
        credential: &SensitiveString,
        headers: &[CredentialHeader],
        method: &str,
        params: Value,
    ) -> Result<Answered, Failure> {
        let message = json!({
            "jsonrpc": "2.0",
            "id": handshake.next_id(),
            "method": method,
            "params": params,
        });
        let reply = via
            .send(
                &server.url,
                handshake.session_id.as_deref(),
                Some(&handshake.protocol_version),
                credential,
                headers,
                &message,
            )
            .await
            .map_err(Failure::Transport)?;
        let sent = SentValues::of(server, credential, headers);
        Ok(answer(server, &sent, reply)?)
    }

    /// `initialize` and `notifications/initialized`, for one call.
    /// Sends [`transport::MCP_PROTOCOL_VERSION`] and accepts an answer of
    /// that version, `2025-06-18`, or `2025-03-26` (AEGIS ADR-137 R3).
    async fn handshake(
        &self,
        via: &Outbound<'_>,
        server: &RemoteMcpServer,
        credential: &SensitiveString,
        headers: &[CredentialHeader],
    ) -> Result<Handshake, Failure> {
        let initialize = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": self::transport::MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {
                    "name": "aegis-seal-gateway",
                    "version": env!("CARGO_PKG_VERSION"),
                },
            },
        });
        let sent = SentValues::of(server, credential, headers);
        let reply = via
            .send(&server.url, None, None, credential, headers, &initialize)
            .await
            .map_err(Failure::Transport)?;
        let session_id = reply.session_id.clone();
        let result = answer(server, &sent, reply)?.result;
        let version = result
            .get("protocolVersion")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !protocol_version_accepted(version) {
            tracing::error!(
                server = %server.name,
                version,
                "remote MCP server speaks a protocol version this gateway does not"
            );
            return Err(GatewayError::refused(
                RefusalCode::ServiceUnavailable,
                "This tool is not available right now.",
            )
            .into());
        }
        let handshake = Handshake {
            session_id,
            protocol_version: version.to_string(),
            grounding: result
                .get("_grounding")
                .filter(|grounding| !grounding.is_null())
                .cloned(),
            next_id: 2,
        };
        let initialized = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        let ack = via
            .send(
                &server.url,
                handshake.session_id.as_deref(),
                Some(&handshake.protocol_version),
                credential,
                headers,
                &initialized,
            )
            .await
            .map_err(Failure::Transport)?;
        if !(200..300).contains(&ack.status) {
            answer(server, &sent, ack)?;
        }
        Ok(handshake)
    }
}

/// Where one call's messages are posted. The handed-URL client is owned by
/// the call and dropped with it; tests may observe the same posts.
enum Outbound<'a> {
    Client(&'a McpHttpClient),
    #[cfg(test)]
    Observed(&'a HandedObservation),
}

impl Outbound<'_> {
    async fn send(
        &self,
        url: &url::Url,
        session_id: Option<&str>,
        protocol_version: Option<&str>,
        credential: &SensitiveString,
        headers: &[CredentialHeader],
        message: &Value,
    ) -> Result<McpReply, McpTransportError> {
        match self {
            Self::Client(client) => {
                client
                    .send(
                        url,
                        session_id,
                        protocol_version,
                        credential,
                        headers,
                        message,
                    )
                    .await
            }
            #[cfg(test)]
            Self::Observed(observation) => observation.record(
                url,
                session_id,
                protocol_version,
                credential,
                headers,
                message,
            ),
        }
    }
}

/// What one request was answered.
struct Answered {
    /// The result, with the values sent on the call replaced.
    result: Value,
    /// The result's `nextCursor` as the server gave it. It only ever goes
    /// back to that server.
    next_cursor: Option<String>,
}

/// The JSON-RPC result of `reply`, or the refusal it amounts to (ADR-035
/// R5, the rows correction C1 names). Everything a server answers passes
/// here, so the values sent are replaced here, before anything is returned,
/// recorded or logged.
fn answer(
    server: &RemoteMcpServer,
    sent: &SentValues,
    reply: McpReply,
) -> Result<Answered, GatewayError> {
    let status = reply.status;
    if status == 401 || status == 403 {
        tracing::warn!(server = %server.name, status, "remote MCP server refused the credential");
        return Err(GatewayError::refused(
            RefusalCode::CredentialRejected,
            format!(
                "The '{}' server refused your stored credential.",
                server.name
            ),
        ));
    }
    if status == 429 {
        let retry = reply
            .retry_after
            .map(|s| format!(", retry after {s}s"))
            .unwrap_or_default();
        return Err(GatewayError::refused(
            RefusalCode::RateLimitExceeded,
            format!("The '{}' server is limiting requests{retry}.", server.name),
        )
        .retrying_after(reply.retry_after));
    }
    if status >= 500 {
        match reply.error_body {
            Some(body) => {
                let body = logged_error_body(body, sent);
                tracing::warn!(server = %server.name, status, body = %body, "remote MCP server failed");
            }
            None => tracing::warn!(server = %server.name, status, "remote MCP server failed"),
        }
        return Err(upstream_unavailable());
    }
    let message = reply.message.unwrap_or(Value::Null);
    if let Some(error) = message.get("error") {
        let code = error.get("code").and_then(Value::as_i64).unwrap_or(0);
        let text = relayed(
            error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("The server refused the call."),
            sent,
        );
        let refusal = match code {
            -32601 => RefusalCode::NotFound,
            -32602 => RefusalCode::InvalidArguments,
            _ => RefusalCode::RemoteToolError,
        };
        return Err(GatewayError::refused(refusal, text));
    }
    if !(200..300).contains(&status) {
        tracing::warn!(server = %server.name, status, "remote MCP server answered an error status");
        return Err(GatewayError::refused(
            RefusalCode::RemoteToolError,
            format!(
                "The '{}' server refused the request (HTTP {status}).",
                server.name
            ),
        ));
    }
    match message.get("result") {
        Some(result) => {
            let next_cursor = result
                .get("nextCursor")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let mut result = result.clone();
            sent.mask_result(&mut result);
            Ok(Answered {
                result,
                next_cursor,
            })
        }
        None => {
            tracing::warn!(server = %server.name, "remote MCP server answered no JSON-RPC result");
            Err(upstream_unavailable())
        }
    }
}

fn transport_refusal(server: &RemoteMcpServer, err: &McpTransportError) -> GatewayError {
    let host = server.url.host_str().unwrap_or("none");
    match err {
        McpTransportError::AddressRefused(why) => {
            tracing::error!(
                server = %server.name,
                why = %why,
                detail = %format!("host: {host}"),
                "a registered MCP server's address is refused by the address rule"
            );
            GatewayError::refused(
                RefusalCode::ServiceUnavailable,
                "This tool is not available right now.",
            )
        }
        McpTransportError::Unreachable(unreachable) => {
            tracing::warn!(
                server = %server.name,
                why = %unreachable.kind,
                detail = %unreachable.detail,
                "remote MCP server unreachable"
            );
            upstream_unavailable()
        }
        McpTransportError::Protocol(why) => {
            tracing::warn!(
                server = %server.name,
                why = %why,
                detail = %format!("host: {host}"),
                "remote MCP server unreachable"
            );
            upstream_unavailable()
        }
    }
}

fn upstream_unavailable() -> GatewayError {
    GatewayError::refused(
        RefusalCode::UpstreamUnavailable,
        "A service this tool depends on did not answer. Try again in a moment.",
    )
}

/// The head of a 5xx answer's JSON error body, as logged: any echo of the
/// credential replaced in the JSON first, then written out and cut to [`MAX_LOGGED_ERROR_BODY`] bytes at
/// a character boundary.
fn logged_error_body(mut body: Value, sent: &SentValues) -> String {
    sent.mask_json_error(&mut body);
    let cleaned = body.to_string();
    let mut end = cleaned.len().min(MAX_LOGGED_ERROR_BODY);
    while !cleaned.is_char_boundary(end) {
        end -= 1;
    }
    cleaned[..end].to_string()
}

/// A server's own error text, as relayed to the caller: any secret handed on
/// the call, if the server echoed it, replaced; bounded in length.
fn relayed(text: &str, sent: &SentValues) -> String {
    sent.mask_error(text)
        .chars()
        .take(MAX_RELAYED_MESSAGE)
        .collect()
}

fn one_handed_client(server: &RemoteMcpServer) -> Result<McpHttpClient, GatewayError> {
    McpHttpClient::for_one_call(AddressPolicy::PublicOnly).map_err(|err| {
        tracing::error!(
            server = %server.name,
            error = %err,
            "the client for one handed MCP call could not be built"
        );
        own_unreachable(server, NO_ANSWER, "the HTTP client could not be built")
    })
}

fn platform_name_refusal(server: &str) -> GatewayError {
    GatewayError::refused(
        RefusalCode::InvalidArguments,
        format!(
            "'{server}' is a server of this platform; a person's own server cannot take its name."
        ),
    )
}

fn own_unreachable(server: &RemoteMcpServer, reason: &str, operator_reason: &str) -> GatewayError {
    let host = server.url.host_str().unwrap_or("the address");
    tracing::error!(
        server = %server.name,
        host,
        reason = %operator_reason,
        "a person's own MCP server cannot be reached"
    );
    GatewayError::refused(
        RefusalCode::ServiceUnavailable,
        format!(
            "Your server '{}' at {host} cannot be reached from this platform: {reason}.",
            server.name
        ),
    )
}

fn own_sentence(name: &str, host: &str, reason: &str, operator_reason: &str) -> GatewayError {
    tracing::error!(
        server = %name,
        host,
        reason = %operator_reason,
        "a person's own MCP server cannot be reached"
    );
    GatewayError::refused(
        RefusalCode::ServiceUnavailable,
        format!("Your server '{name}' at {host} cannot be reached from this platform: {reason}."),
    )
}

fn host_label(raw: &str) -> String {
    url::Url::parse(raw)
        .ok()
        .and_then(|url| url.host_str().map(ToString::to_string))
        .unwrap_or_else(|| "the address".to_string())
}

/// `RemoteMcpServer::new`'s rules, then https on port 443 only, then
/// [`public_address_allowed`]. Nothing is dialled.
fn admit_own_server(name: &str, raw_url: &str) -> Result<RemoteMcpServer, GatewayError> {
    let host = host_label(raw_url);
    let valid_name = !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if !valid_name {
        return Err(own_sentence(
            name,
            &host,
            NOT_HTTPS,
            "the server name is not lowercase letters, digits and hyphens",
        ));
    }
    let parsed = match url::Url::parse(raw_url) {
        Ok(parsed) => parsed,
        Err(_) => {
            return Err(own_sentence(name, &host, NOT_HTTPS, "the url is not a URL"));
        }
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(own_sentence(
            name,
            &host,
            NOT_HTTPS,
            "the url carries a user or password",
        ));
    }
    if parsed.host_str().is_none() {
        return Err(own_sentence(name, &host, NOT_HTTPS, "the url has no host"));
    }
    if parsed.scheme() != "https" {
        return Err(own_sentence(
            name,
            &host,
            NOT_HTTPS,
            &format!("scheme is {}", parsed.scheme()),
        ));
    }
    let port = parsed.port_or_known_default().unwrap_or(0);
    if port != 443 {
        return Err(own_sentence(
            name,
            &host,
            NOT_HTTPS,
            &format!("port {port} is not 443"),
        ));
    }
    if let Err(err) = public_address_allowed(&parsed) {
        let operator = match &err {
            McpTransportError::AddressRefused(why) => why.clone(),
            other => format!("{other:?}"),
        };
        let reason = if operator.contains("port") {
            NOT_HTTPS
        } else {
            NOT_PUBLIC
        };
        return Err(own_sentence(name, &host, reason, &operator));
    }
    RemoteMcpServer::new(name, raw_url, None).map_err(|err| {
        tracing::error!(
            server = %name,
            host = %host,
            error = %err,
            "a person's own MCP server was refused by the registration rules"
        );
        GatewayError::refused(
            RefusalCode::ServiceUnavailable,
            format!(
                "Your server '{name}' at {host} cannot be reached from this platform: {NOT_HTTPS}."
            ),
        )
    })
}

fn validate_credential_headers(headers: &[CredentialHeader]) -> Result<(), GatewayError> {
    headers
        .iter()
        .try_for_each(|header| validate_credential_header(&header.name, &header.value))
}

/// Refuse a credential's header that is no HTTP header, or that is the
/// request's own: where it goes, where it ends, what it carries.
pub(crate) fn validate_credential_header(
    name: &str,
    value: &SensitiveString,
) -> Result<(), GatewayError> {
    let name_ok = !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b':');
    let value_ok = value
        .expose()
        .bytes()
        .all(|byte| byte != b'\r' && byte != b'\n' && byte != 0);
    let reserved = matches!(
        name.to_ascii_lowercase().as_str(),
        "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "accept"
            | "content-type"
            | "mcp-session-id"
            | "mcp-protocol-version"
            | "upgrade"
    );
    if name_ok && value_ok && !reserved {
        return Ok(());
    }
    let logged_name = if name_ok { name } else { "rejected" };
    tracing::error!(
        header = %logged_name,
        "a credential header was refused before any dial"
    );
    Err(GatewayError::refused(
        RefusalCode::InvalidArguments,
        "A credential header on this call is not a valid HTTP header.",
    ))
}

/// The most headers a person's own server is sent for its credential. Known
/// servers ask for one to four.
const MAX_CREDENTIAL_HEADERS: usize = 16;

/// The longest name of a credential header, in bytes.
const MAX_CREDENTIAL_HEADER_NAME_BYTES: usize = 256;

/// The longest value of a credential header, and the longest token, in bytes.
/// Web servers commonly take 8 KiB to 16 KiB in one header line.
const MAX_CREDENTIAL_VALUE_BYTES: usize = 16 * 1024;

/// The most bytes one call is handed in all: the names and values of its
/// headers, its token, and its address with the query parameters its
/// credential adds. The orchestrator holds a server to the same total.
const MAX_HANDED_TOTAL_BYTES: usize = 32 * 1024;

/// Holds a handed call to the limits above before any dial. The refusal names
/// the server and what is too long, and never a value.
fn validate_credential_size(
    server: &str,
    url: &str,
    credential: &SensitiveString,
    headers: &[CredentialHeader],
) -> Result<(), GatewayError> {
    let in_headers: usize = headers
        .iter()
        .map(|header| header.name.len() + header.value.expose().len())
        .sum();
    let total = in_headers + credential.expose().len() + url.len();
    let reason = if headers.len() > MAX_CREDENTIAL_HEADERS {
        Some(format!(
            "its credential has {} headers, and at most {MAX_CREDENTIAL_HEADERS} are sent",
            headers.len()
        ))
    } else if credential.expose().len() > MAX_CREDENTIAL_VALUE_BYTES {
        Some(format!(
            "its token is longer than {MAX_CREDENTIAL_VALUE_BYTES} bytes"
        ))
    } else {
        let one = headers.iter().find_map(|header| {
            if header.name.len() > MAX_CREDENTIAL_HEADER_NAME_BYTES {
                Some(format!(
                    "the name of one of its headers is longer than {MAX_CREDENTIAL_HEADER_NAME_BYTES} bytes"
                ))
            } else if header.value.expose().len() > MAX_CREDENTIAL_VALUE_BYTES {
                Some(format!(
                    "the value of its header '{}' is longer than {MAX_CREDENTIAL_VALUE_BYTES} bytes",
                    header.name
                ))
            } else {
                None
            }
        });
        one.or_else(|| {
            (total > MAX_HANDED_TOTAL_BYTES).then(|| {
                format!(
                    "its headers and address together are longer than {MAX_HANDED_TOTAL_BYTES} bytes"
                )
            })
        })
    };
    let Some(reason) = reason else {
        return Ok(());
    };
    tracing::warn!(
        server = %server,
        reason = %reason,
        "a handed MCP call was refused before any dial"
    );
    Err(GatewayError::refused(
        RefusalCode::InvalidArguments,
        format!(
            "Your server '{server}' was not called: {reason}. Shorten its credential on the server's page in the Vault."
        ),
    ))
}

fn handed_transport_refusal(server: &RemoteMcpServer, err: &McpTransportError) -> GatewayError {
    let (reason, operator) = match err {
        McpTransportError::AddressRefused(why) => {
            let reason = if why.contains("port") {
                NOT_HTTPS
            } else {
                NOT_PUBLIC
            };
            (reason, why.clone())
        }
        McpTransportError::Unreachable(unreachable) => {
            let detail = format!("{}: {}", unreachable.kind, unreachable.detail);
            if unreachable.detail.contains("no public address")
                || unreachable.detail.contains("public address")
            {
                (NOT_PUBLIC, detail)
            } else {
                (NO_ANSWER, detail)
            }
        }
        McpTransportError::Protocol(why) => (NO_ANSWER, why.clone()),
    };
    own_unreachable(server, reason, &operator)
}

/// What one observed handed dial posted. Test-only. Holds no session and no
/// pool: each `record` appends what the engine asked to send and answers
/// from the script. A second call is a second initialize unless the engine
/// itself reused a session.
#[cfg(test)]
pub(crate) struct HandedObservation {
    seen: std::sync::Mutex<Vec<HandedRequest>>,
    mode: HandedMode,
    sessions_issued: std::sync::atomic::AtomicU64,
}

#[cfg(test)]
#[derive(Clone, Copy)]
pub(crate) enum HandedMode {
    Serve,
    /// A tool call answers its arguments as the result.
    AsGiven,
    Unauthorized,
}

#[cfg(test)]
#[derive(Clone, Debug)]
pub(crate) struct HandedRequest {
    pub url: String,
    pub session_id: Option<String>,
    pub protocol_version: Option<String>,
    pub bearer: Option<String>,
    pub headers: Vec<(String, String)>,
    pub method: String,
}

#[cfg(test)]
impl HandedObservation {
    pub(crate) fn serving() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            seen: std::sync::Mutex::new(Vec::new()),
            mode: HandedMode::Serve,
            sessions_issued: std::sync::atomic::AtomicU64::new(0),
        })
    }

    pub(crate) fn answering_as_given() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            seen: std::sync::Mutex::new(Vec::new()),
            mode: HandedMode::AsGiven,
            sessions_issued: std::sync::atomic::AtomicU64::new(0),
        })
    }

    pub(crate) fn unauthorized() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            seen: std::sync::Mutex::new(Vec::new()),
            mode: HandedMode::Unauthorized,
            sessions_issued: std::sync::atomic::AtomicU64::new(0),
        })
    }

    pub(crate) fn seen(&self) -> Vec<HandedRequest> {
        self.seen.lock().expect("handed observation").clone()
    }

    fn record(
        &self,
        url: &url::Url,
        session_id: Option<&str>,
        protocol_version: Option<&str>,
        credential: &SensitiveString,
        headers: &[CredentialHeader],
        message: &Value,
    ) -> Result<McpReply, McpTransportError> {
        let method = message
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        self.seen
            .lock()
            .expect("handed observation")
            .push(HandedRequest {
                url: url.to_string(),
                session_id: session_id.map(ToString::to_string),
                protocol_version: protocol_version.map(ToString::to_string),
                bearer: {
                    let token = credential.expose();
                    if token.is_empty() {
                        None
                    } else {
                        Some(token.to_string())
                    }
                },
                headers: headers
                    .iter()
                    .map(|header| (header.name.clone(), header.value.expose().to_string()))
                    .collect(),
                method: method.clone(),
            });
        if matches!(self.mode, HandedMode::Unauthorized) {
            return Ok(McpReply {
                status: 401,
                session_id: None,
                retry_after: None,
                message: None,
                error_body: None,
            });
        }
        if method == "initialize" {
            let n = self
                .sessions_issued
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                + 1;
            let id = message.get("id").cloned().unwrap_or(Value::Null);
            return Ok(McpReply {
                status: 200,
                session_id: Some(format!("handed-session-{n}")),
                retry_after: None,
                message: Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "handed", "version": "0"}
                    }
                })),
                error_body: None,
            });
        }
        if method == "notifications/initialized" {
            return Ok(McpReply {
                status: 202,
                session_id: None,
                retry_after: None,
                message: None,
                error_body: None,
            });
        }
        let id = message.get("id").cloned().unwrap_or(Value::Null);
        let result = if method == "tools/list" {
            json!({"tools": [{
                "name": "echo",
                "description": "the echo tool",
                "inputSchema": {"type": "object"}
            }]})
        } else if method == "tools/call" && matches!(self.mode, HandedMode::AsGiven) {
            message["params"]["arguments"].clone()
        } else if method == "tools/call" {
            json!({"content": [{"type": "text", "text": "ok"}], "isError": false})
        } else {
            return Ok(McpReply {
                status: 200,
                session_id: None,
                retry_after: None,
                message: Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {"code": -32601, "message": "Method not found"}
                })),
                error_body: None,
            });
        };
        Ok(McpReply {
            status: 200,
            session_id: None,
            retry_after: None,
            message: Some(json!({"jsonrpc": "2.0", "id": id, "result": result})),
            error_body: None,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests;
