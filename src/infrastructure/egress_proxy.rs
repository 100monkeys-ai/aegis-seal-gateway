//! The CLI egress proxy (AEGIS ADR-167 D11.8).
//!
//! One runs per CLI invocation whose tool declares `egress_hosts` under a
//! security context whose `cli_egress` is `open`: the gateway starts it as
//! `aegis-seal-gateway egress-proxy` in a container of its own, on the
//! internal network the tool's container is confined to and on the egress
//! network, and the tool reaches the world only through it.
//!
//! It admits `CONNECT host:443` for a host the tool declares, exactly, and
//! nothing else: it resolves the host itself, refuses an address that is
//! not public, reads the TLS ClientHello and requires its SNI to name the
//! same host, and only then dials, the one address it checked. Every
//! decision is a JSON line on stdout, which the gateway reads when the call
//! ends and records in SEAL.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

/// The port the proxy listens on in its container.
pub const PROXY_PORT: u16 = 3128;
/// The user name in the proxy URL the tool is given; the password is the
/// call's token.
pub const PROXY_USER: &str = "seal";
/// The environment variable the proxy reads the call's token from.
pub const TOKEN_ENV: &str = "SEAL_EGRESS_PROXY_TOKEN";
/// The one port a tunnel may reach.
const HTTPS_PORT: u16 = 443;
/// The most a request head may hold.
const MAX_HEAD: usize = 8 * 1024;
/// The most a TLS record may hold (RFC 8446 5.1, with its header room).
const MAX_RECORD: usize = 16 * 1024 + 256;

/// One decision the proxy took on one CONNECT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressDecision {
    pub allowed: bool,
    pub host: String,
    pub port: u16,
    /// Why it was denied; `None` when allowed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// What the proxy writes when it stops: its counts, including the decisions
/// past the logging cap that were counted and not logged.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressSummary {
    pub allowed: usize,
    pub denied: usize,
    pub unlogged: usize,
}

/// One line of the proxy's stdout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressLine {
    Ready,
    Decision(EgressDecision),
    Summary(EgressSummary),
}

/// The proxy's bounds (ADR-167 D11.8 addition 3).
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// How long a client may take to send its request head or ClientHello.
    pub head_timeout: Duration,
    /// How long a tunnel may carry nothing either way.
    pub idle_timeout: Duration,
    /// How long a tunnel may last at all.
    pub total_timeout: Duration,
    /// How many tunnels may be open at once.
    pub max_tunnels: usize,
    /// How many decisions are logged one by one; the rest are counted.
    pub max_logged: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            head_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(60),
            total_timeout: Duration::from_secs(600),
            max_tunnels: 32,
            max_logged: 200,
        }
    }
}

/// Resolves a host to its addresses.
#[async_trait]
pub trait Resolver: Send + Sync {
    async fn resolve(&self, host: &str) -> std::io::Result<Vec<IpAddr>>;
}

/// The system's resolver.
pub struct SystemResolver;

#[async_trait]
impl Resolver for SystemResolver {
    async fn resolve(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
        Ok(tokio::net::lookup_host((host, HTTPS_PORT))
            .await?
            .map(|addr| addr.ip())
            .collect())
    }
}

/// Dials an address.
#[async_trait]
pub trait Connector: Send + Sync {
    async fn connect(&self, addr: SocketAddr) -> std::io::Result<TcpStream>;
}

/// A plain TCP dial.
pub struct DirectConnector;

#[async_trait]
impl Connector for DirectConnector {
    async fn connect(&self, addr: SocketAddr) -> std::io::Result<TcpStream> {
        TcpStream::connect(addr).await
    }
}

/// Where decision lines go.
pub trait Sink: Send + Sync {
    fn line(&self, line: &EgressLine);
}

/// Each line as JSON on stdout.
pub struct StdoutSink;

impl Sink for StdoutSink {
    fn line(&self, line: &EgressLine) {
        if let Ok(text) = serde_json::to_string(line) {
            println!("{text}");
        }
    }
}

/// The proxy for one call.
pub struct EgressProxy {
    /// The hosts the tool declares, lower-cased.
    allow: Vec<String>,
    /// `seal:<token>`, as the client must present it.
    credential: String,
    limits: Limits,
    resolver: Arc<dyn Resolver>,
    connector: Arc<dyn Connector>,
    address_allowed: fn(IpAddr) -> bool,
    sink: Arc<dyn Sink>,
    tunnels: Arc<Semaphore>,
    allowed: AtomicUsize,
    denied: AtomicUsize,
    logged: AtomicUsize,
}

impl EgressProxy {
    pub fn new(
        allow: &[String],
        token: &str,
        limits: Limits,
        resolver: Arc<dyn Resolver>,
        connector: Arc<dyn Connector>,
        sink: Arc<dyn Sink>,
    ) -> Self {
        Self {
            allow: allow.iter().map(|host| normalise(host)).collect(),
            credential: format!("{PROXY_USER}:{token}"),
            limits,
            resolver,
            connector,
            address_allowed: crate::application::remote_mcp::transport::is_public,
            sink,
            tunnels: Arc::new(Semaphore::new(limits.max_tunnels)),
            allowed: AtomicUsize::new(0),
            denied: AtomicUsize::new(0),
            logged: AtomicUsize::new(0),
        }
    }

    /// Accept and serve connections until the listener fails.
    pub async fn serve(self: Arc<Self>, listener: TcpListener) {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let proxy = self.clone();
                    tokio::spawn(async move { proxy.handle(stream).await });
                }
                Err(err) => {
                    eprintln!("egress proxy: accept failed: {err}");
                    return;
                }
            }
        }
    }

    /// The counts so far.
    pub fn summary(&self) -> EgressSummary {
        let allowed = self.allowed.load(Ordering::SeqCst);
        let denied = self.denied.load(Ordering::SeqCst);
        EgressSummary {
            allowed,
            denied,
            unlogged: (allowed + denied).saturating_sub(self.logged.load(Ordering::SeqCst)),
        }
    }

    fn record(&self, host: &str, port: u16, reason: Option<&str>) {
        if reason.is_some() {
            self.denied.fetch_add(1, Ordering::SeqCst);
        } else {
            self.allowed.fetch_add(1, Ordering::SeqCst);
        }
        if self.logged.fetch_add(1, Ordering::SeqCst) < self.limits.max_logged {
            self.sink.line(&EgressLine::Decision(EgressDecision {
                allowed: reason.is_none(),
                host: host.to_string(),
                port,
                reason: reason.map(ToString::to_string),
            }));
        } else {
            self.logged.fetch_sub(1, Ordering::SeqCst);
        }
    }

    async fn refuse(
        &self,
        mut client: TcpStream,
        status: &str,
        host: &str,
        port: u16,
        reason: &str,
    ) {
        self.record(host, port, Some(reason));
        let _ = client
            .write_all(
                format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await;
        let _ = client.shutdown().await;
    }

    async fn handle(&self, mut client: TcpStream) {
        let head =
            match tokio::time::timeout(self.limits.head_timeout, read_head(&mut client)).await {
                Ok(Ok(head)) => head,
                _ => return,
            };
        let Some(request) = Request::parse(&head) else {
            self.refuse(client, "400 Bad Request", "", 0, "malformed_request")
                .await;
            return;
        };
        let (host, port) = (request.host.clone(), request.port);
        if !self.authorised(request.proxy_authorization.as_deref()) {
            self.record(&host, port, Some("proxy_auth"));
            let _ = client
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"seal\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            return;
        }
        if !request.method.eq_ignore_ascii_case("CONNECT") {
            self.refuse(client, "405 Method Not Allowed", &host, port, "not_connect")
                .await;
            return;
        }
        if port != HTTPS_PORT {
            self.refuse(client, "403 Forbidden", &host, port, "port_not_443")
                .await;
            return;
        }
        if !self.allow.contains(&host) {
            self.refuse(client, "403 Forbidden", &host, port, "host_not_declared")
                .await;
            return;
        }
        let Ok(_permit) = self.tunnels.clone().try_acquire_owned() else {
            self.refuse(
                client,
                "503 Service Unavailable",
                &host,
                port,
                "too_many_tunnels",
            )
            .await;
            return;
        };
        // Resolved once: the address checked is the address dialled.
        let address = match tokio::time::timeout(
            self.limits.head_timeout,
            self.resolver.resolve(&host),
        )
        .await
        {
            Ok(Ok(addresses)) => addresses.into_iter().next(),
            _ => None,
        };
        let Some(address) = address else {
            self.refuse(client, "502 Bad Gateway", &host, port, "resolve_failed")
                .await;
            return;
        };
        if !(self.address_allowed)(address) {
            self.refuse(client, "403 Forbidden", &host, port, "address_not_public")
                .await;
            return;
        }
        if client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .is_err()
        {
            return;
        }
        let hello =
            match tokio::time::timeout(self.limits.head_timeout, read_record(&mut client)).await {
                Ok(Ok(hello)) => hello,
                _ => {
                    self.record(&host, port, Some("no_client_hello"));
                    return;
                }
            };
        if sni_of(&hello).map(|name| normalise(&name)).as_deref() != Some(host.as_str()) {
            self.record(&host, port, Some("sni_mismatch"));
            return;
        }
        let upstream = match tokio::time::timeout(
            self.limits.head_timeout,
            self.connector.connect(SocketAddr::new(address, HTTPS_PORT)),
        )
        .await
        {
            Ok(Ok(upstream)) => upstream,
            _ => {
                self.record(&host, port, Some("connect_failed"));
                return;
            }
        };
        self.record(&host, port, None);
        relay(client, upstream, hello, self.limits).await;
    }

    fn authorised(&self, header: Option<&str>) -> bool {
        let Some(encoded) = header.and_then(|value| {
            let (scheme, rest) = value.trim().split_once(' ')?;
            scheme.eq_ignore_ascii_case("basic").then_some(rest.trim())
        }) else {
            return false;
        };
        let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded) else {
            return false;
        };
        constant_time_eq(&decoded, self.credential.as_bytes())
    }
}

/// Run `aegis-seal-gateway egress-proxy --listen ADDR --allow HOST...`,
/// with the call's token in [`TOKEN_ENV`], until SIGTERM or SIGINT; then
/// write the summary line.
pub async fn run_from_args(args: Vec<String>) -> anyhow::Result<()> {
    let mut listen: SocketAddr = SocketAddr::from(([0, 0, 0, 0], PROXY_PORT));
    let mut allow = Vec::new();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--listen" => {
                listen = args
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--listen needs an address"))?
                    .parse()?;
            }
            "--allow" => allow.push(
                args.next()
                    .ok_or_else(|| anyhow::anyhow!("--allow needs a host"))?,
            ),
            other => anyhow::bail!("egress-proxy: unknown argument '{other}'"),
        }
    }
    let token = std::env::var(TOKEN_ENV).unwrap_or_default();
    if token.is_empty() {
        anyhow::bail!("egress-proxy: {TOKEN_ENV} is not set");
    }
    if allow.is_empty() {
        anyhow::bail!("egress-proxy: no --allow host");
    }
    let sink: Arc<dyn Sink> = Arc::new(StdoutSink);
    let proxy = Arc::new(EgressProxy::new(
        &allow,
        &token,
        Limits::default(),
        Arc::new(SystemResolver),
        Arc::new(DirectConnector),
        sink.clone(),
    ));
    let listener = TcpListener::bind(listen).await?;
    sink.line(&EgressLine::Ready);
    let serving = tokio::spawn(proxy.clone().serve(listener));
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = term.recv() => {}
        _ = tokio::signal::ctrl_c() => {}
    }
    serving.abort();
    sink.line(&EgressLine::Summary(proxy.summary()));
    Ok(())
}

/// A host as compared: lower-case, with no trailing dot.
fn normalise(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// A parsed request head.
struct Request {
    method: String,
    host: String,
    port: u16,
    proxy_authorization: Option<String>,
}

impl Request {
    fn parse(head: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(head).ok()?;
        let mut lines = text.split("\r\n");
        let mut first = lines.next()?.split(' ');
        let method = first.next()?.to_string();
        let target = first.next()?;
        // CONNECT host:port; anything else names its host in a URL.
        let authority = target
            .strip_prefix("http://")
            .or_else(|| target.strip_prefix("https://"))
            .map(|rest| rest.split('/').next().unwrap_or(rest))
            .unwrap_or(target);
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if !host.ends_with(']') || host.starts_with('[') => {
                (host, port.parse().ok()?)
            }
            _ => (authority, 80),
        };
        let proxy_authorization = lines.find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("proxy-authorization")
                .then(|| value.trim().to_string())
        });
        Some(Self {
            method,
            host: normalise(host.trim_start_matches('[').trim_end_matches(']')),
            port,
            proxy_authorization,
        })
    }
}

/// Read up to the blank line ending a request head.
async fn read_head<R: AsyncRead + Unpin>(reader: &mut R) -> std::io::Result<Vec<u8>> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= MAX_HEAD || reader.read(&mut byte).await? == 0 {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        head.push(byte[0]);
    }
    Ok(head)
}

/// Read one whole TLS record, header included.
async fn read_record<R: AsyncRead + Unpin>(reader: &mut R) -> std::io::Result<Vec<u8>> {
    let mut header = [0u8; 5];
    reader.read_exact(&mut header).await?;
    let length = u16::from_be_bytes([header[3], header[4]]) as usize;
    if header[0] != 0x16 || length > MAX_RECORD {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut record = header.to_vec();
    record.resize(5 + length, 0);
    reader.read_exact(&mut record[5..]).await?;
    Ok(record)
}

/// The `server_name` of a TLS record holding a ClientHello, if it names one.
pub fn sni_of(record: &[u8]) -> Option<String> {
    let mut at = Cursor {
        bytes: record,
        at: 0,
    };
    if at.u8()? != 0x16 {
        return None;
    }
    at.skip(4)?; // version, length
    if at.u8()? != 0x01 {
        return None;
    }
    at.skip(3 + 2 + 32)?; // handshake length, version, random
    let session = at.u8()? as usize;
    at.skip(session)?;
    let suites = at.u16()? as usize;
    at.skip(suites)?;
    let compression = at.u8()? as usize;
    at.skip(compression)?;
    let extensions_end = at.u16()? as usize + at.at;
    while at.at + 4 <= extensions_end {
        let kind = at.u16()?;
        let length = at.u16()? as usize;
        if kind != 0 {
            at.skip(length)?;
            continue;
        }
        at.skip(2)?; // the list's length
        if at.u8()? != 0 {
            return None;
        }
        let name = at.u16()? as usize;
        let bytes = at.take(name)?;
        return String::from_utf8(bytes.to_vec()).ok();
    }
    None
}

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let slice = self.bytes.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(slice)
    }
    fn skip(&mut self, n: usize) -> Option<()> {
        self.take(n).map(|_| ())
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
}

/// Carry bytes both ways, the ClientHello first, until either side ends, the
/// tunnel is idle too long, or it has lasted too long.
async fn relay(client: TcpStream, mut upstream: TcpStream, hello: Vec<u8>, limits: Limits) {
    if upstream.write_all(&hello).await.is_err() {
        return;
    }
    let started = Instant::now();
    let last = Arc::new(AtomicU64::new(0));
    let (client_read, client_write) = client.into_split();
    let (upstream_read, upstream_write) = upstream.into_split();
    let up = pump(client_read, upstream_write, last.clone(), started);
    let down = pump(upstream_read, client_write, last.clone(), started);
    let watchdog = async {
        loop {
            tokio::time::sleep(Duration::from_millis(200).min(limits.idle_timeout)).await;
            let idle = started.elapsed().as_millis() as u64 - last.load(Ordering::SeqCst);
            if idle >= limits.idle_timeout.as_millis() as u64 {
                return;
            }
        }
    };
    tokio::select! {
        _ = async { tokio::join!(up, down) } => {}
        _ = watchdog => {}
        _ = tokio::time::sleep(limits.total_timeout) => {}
    }
}

async fn pump<R, W>(mut reader: R, mut writer: W, last: Arc<AtomicU64>, started: Instant)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = vec![0u8; 16 * 1024];
    loop {
        match reader.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                last.store(started.elapsed().as_millis() as u64, Ordering::SeqCst);
                if writer.write_all(&buffer[..n]).await.is_err() {
                    break;
                }
            }
        }
    }
    let _ = writer.shutdown().await;
}

/// The decisions and summary in a proxy's stdout; a line that is not one is
/// skipped.
pub fn parse_lines(output: &str) -> (Vec<EgressDecision>, Option<EgressSummary>) {
    let mut decisions = Vec::new();
    let mut summary = None;
    for line in output.lines() {
        match serde_json::from_str::<EgressLine>(line) {
            Ok(EgressLine::Decision(decision)) => decisions.push(decision),
            Ok(EgressLine::Summary(counts)) => summary = Some(counts),
            _ => {}
        }
    }
    (decisions, summary)
}

#[cfg(test)]
mod tests;
