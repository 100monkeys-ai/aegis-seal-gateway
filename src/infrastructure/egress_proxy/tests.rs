use std::collections::HashMap;
use std::sync::Mutex;

use super::*;

const TOKEN: &str = "call-token-5c1e";
const HOST: &str = "api.example.com";
/// A public address the tests' connector never really dials.
const PUBLIC: [u8; 4] = [1, 1, 1, 1];

#[derive(Default)]
struct MemorySink(Mutex<Vec<EgressLine>>);

impl Sink for MemorySink {
    fn line(&self, line: &EgressLine) {
        self.0.lock().unwrap().push(line.clone());
    }
}

impl MemorySink {
    fn decisions(&self) -> Vec<EgressDecision> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter_map(|line| match line {
                EgressLine::Decision(decision) => Some(decision.clone()),
                _ => None,
            })
            .collect()
    }
}

struct MapResolver {
    map: HashMap<String, Vec<IpAddr>>,
    calls: AtomicUsize,
}

#[async_trait]
impl Resolver for MapResolver {
    async fn resolve(&self, host: &str) -> std::io::Result<Vec<IpAddr>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.map
            .get(host)
            .cloned()
            .ok_or_else(|| std::io::ErrorKind::NotFound.into())
    }
}

/// Dials the tests' upstream whatever address it is asked for, and keeps
/// the addresses asked for.
struct Redirect {
    upstream: SocketAddr,
    dialled: Mutex<Vec<SocketAddr>>,
}

#[async_trait]
impl Connector for Redirect {
    async fn connect(&self, addr: SocketAddr) -> std::io::Result<TcpStream> {
        self.dialled.lock().unwrap().push(addr);
        TcpStream::connect(self.upstream).await
    }
}

struct Rig {
    proxy: Arc<EgressProxy>,
    address: SocketAddr,
    sink: Arc<MemorySink>,
    resolver: Arc<MapResolver>,
    connector: Arc<Redirect>,
    /// What the upstream received, once a tunnel reached it.
    received: Arc<Mutex<Vec<u8>>>,
}

impl Rig {
    async fn new(resolves_to: IpAddr, limits: Limits) -> Self {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_address = upstream.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let kept = received.clone();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = upstream.accept().await {
                let kept = kept.clone();
                tokio::spawn(async move {
                    let mut buffer = vec![0u8; 4096];
                    if let Ok(n) = socket.read(&mut buffer).await {
                        kept.lock().unwrap().extend_from_slice(&buffer[..n]);
                        let _ = socket.write_all(b"pong").await;
                    }
                    // Hold the tunnel open until the client goes.
                    let _ = socket.read(&mut buffer).await;
                });
            }
        });
        let sink = Arc::new(MemorySink::default());
        let resolver = Arc::new(MapResolver {
            map: HashMap::from([(HOST.to_string(), vec![resolves_to])]),
            calls: AtomicUsize::new(0),
        });
        let connector = Arc::new(Redirect {
            upstream: upstream_address,
            dialled: Mutex::new(Vec::new()),
        });
        let proxy = Arc::new(EgressProxy::new(
            &[HOST.to_string()],
            TOKEN,
            limits,
            resolver.clone(),
            connector.clone(),
            sink.clone(),
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(proxy.clone().serve(listener));
        Self {
            proxy,
            address,
            sink,
            resolver,
            connector,
            received,
        }
    }

    async fn public() -> Self {
        Self::new(IpAddr::from(PUBLIC), Limits::default()).await
    }

    /// Send `request_line` with the call's credential (or `auth`), and
    /// answer the status line and the open socket.
    async fn ask(&self, request_line: &str, auth: Option<&str>) -> (String, TcpStream) {
        let mut socket = TcpStream::connect(self.address).await.unwrap();
        let credential = auth.map(ToString::to_string).unwrap_or_else(|| {
            base64::engine::general_purpose::STANDARD.encode(format!("{PROXY_USER}:{TOKEN}"))
        });
        let request = format!(
            "{request_line}\r\nHost: {HOST}\r\nProxy-Authorization: Basic {credential}\r\n\r\n"
        );
        socket.write_all(request.as_bytes()).await.unwrap();
        let head = read_head(&mut socket).await.unwrap_or_default();
        let status = String::from_utf8_lossy(&head)
            .lines()
            .next()
            .unwrap_or_default()
            .to_string();
        (status, socket)
    }

    async fn connect(&self, host: &str) -> (String, TcpStream) {
        self.ask(&format!("CONNECT {host}:443 HTTP/1.1"), None)
            .await
    }

    fn reasons(&self) -> Vec<Option<String>> {
        self.sink
            .decisions()
            .into_iter()
            .map(|d| d.reason)
            .collect()
    }

    fn dialled(&self) -> Vec<SocketAddr> {
        self.connector.dialled.lock().unwrap().clone()
    }
}

/// A TLS record holding a ClientHello that names `sni`, if any.
fn client_hello(sni: Option<&str>) -> Vec<u8> {
    let mut extensions = Vec::new();
    if let Some(name) = sni {
        let name = name.as_bytes();
        let mut entry = vec![0u8];
        entry.extend_from_slice(&(name.len() as u16).to_be_bytes());
        entry.extend_from_slice(name);
        let mut body = (entry.len() as u16).to_be_bytes().to_vec();
        body.extend_from_slice(&entry);
        extensions.extend_from_slice(&0u16.to_be_bytes());
        extensions.extend_from_slice(&(body.len() as u16).to_be_bytes());
        extensions.extend_from_slice(&body);
    }
    let mut hello = vec![0x03, 0x03];
    hello.extend_from_slice(&[7u8; 32]);
    hello.push(0);
    hello.extend_from_slice(&[0, 2, 0x13, 0x01]);
    hello.extend_from_slice(&[1, 0]);
    hello.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    hello.extend_from_slice(&extensions);
    let mut handshake = vec![0x01];
    handshake.extend_from_slice(&(hello.len() as u32).to_be_bytes()[1..]);
    handshake.extend_from_slice(&hello);
    let mut record = vec![0x16, 0x03, 0x01];
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

async fn settle() {
    tokio::time::sleep(Duration::from_millis(100)).await;
}

#[test]
fn the_sni_is_read_from_a_client_hello() {
    assert_eq!(sni_of(&client_hello(Some(HOST))).as_deref(), Some(HOST));
    assert_eq!(sni_of(&client_hello(None)), None);
    assert_eq!(sni_of(b"\x16\x03\x01\x00"), None);
}

/// A declared host is tunnelled to the one address the proxy resolved and
/// checked, resolved once, the ClientHello first.
#[tokio::test]
async fn a_declared_host_is_tunnelled_to_the_address_it_checked() {
    let rig = Rig::public().await;
    let (status, mut socket) = rig.connect(HOST).await;
    assert_eq!(status, "HTTP/1.1 200 Connection Established");
    let hello = client_hello(Some(HOST));
    socket.write_all(&hello).await.unwrap();
    let mut answer = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), socket.read_exact(&mut answer))
        .await
        .expect("an answer")
        .unwrap();
    assert_eq!(&answer, b"pong");
    assert_eq!(*rig.received.lock().unwrap(), hello);
    assert_eq!(rig.dialled(), vec![SocketAddr::from((PUBLIC, 443))]);
    assert_eq!(
        rig.resolver.calls.load(Ordering::SeqCst),
        1,
        "resolved more than once"
    );
    assert_eq!(rig.reasons(), vec![None]);
}

#[tokio::test]
async fn a_host_the_tool_does_not_declare_is_refused() {
    let rig = Rig::public().await;
    let (status, _) = rig.connect("exfil.example.net").await;
    assert_eq!(status, "HTTP/1.1 403 Forbidden");
    let (status, _) = rig.connect("sub.api.example.com").await;
    assert_eq!(status, "HTTP/1.1 403 Forbidden", "no wildcard");
    settle().await;
    assert_eq!(rig.resolver.calls.load(Ordering::SeqCst), 0);
    assert!(rig.dialled().is_empty());
    assert_eq!(
        rig.reasons(),
        vec![Some("host_not_declared".to_string()); 2]
    );
}

#[tokio::test]
async fn only_connect_to_port_443_is_admitted() {
    let rig = Rig::public().await;
    let (status, _) = rig.ask(&format!("CONNECT {HOST}:22 HTTP/1.1"), None).await;
    assert_eq!(status, "HTTP/1.1 403 Forbidden");
    let (status, _) = rig.ask(&format!("GET http://{HOST}/ HTTP/1.1"), None).await;
    assert_eq!(status, "HTTP/1.1 405 Method Not Allowed");
    settle().await;
    assert!(rig.dialled().is_empty());
    assert_eq!(
        rig.reasons(),
        vec![
            Some("port_not_443".to_string()),
            Some("not_connect".to_string())
        ]
    );
}

#[tokio::test]
async fn a_call_without_its_token_is_refused() {
    let rig = Rig::public().await;
    let wrong = base64::engine::general_purpose::STANDARD.encode("seal:another-call");
    let (status, _) = rig
        .ask(&format!("CONNECT {HOST}:443 HTTP/1.1"), Some(&wrong))
        .await;
    assert_eq!(status, "HTTP/1.1 407 Proxy Authentication Required");
    settle().await;
    assert!(rig.dialled().is_empty());
    assert_eq!(rig.reasons(), vec![Some("proxy_auth".to_string())]);
}

/// A declared host that resolves to an address that is not public, v4 or
/// v6, is refused and not dialled.
#[tokio::test]
async fn a_declared_host_resolving_to_a_private_address_is_refused() {
    for address in [
        "10.0.0.7",
        "127.0.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "fd00::1",
        "fe80::1",
        "::1",
        "::ffff:10.0.0.7",
    ] {
        let rig = Rig::new(address.parse().unwrap(), Limits::default()).await;
        let (status, _) = rig.connect(HOST).await;
        assert_eq!(status, "HTTP/1.1 403 Forbidden", "{address}");
        settle().await;
        assert!(rig.dialled().is_empty(), "{address} was dialled");
        assert_eq!(rig.reasons(), vec![Some("address_not_public".to_string())]);
    }
}

/// A ClientHello naming another host than the CONNECT closes the tunnel
/// before anything is dialled.
#[tokio::test]
async fn a_client_hello_naming_another_host_closes_the_tunnel() {
    for sni in [Some("exfil.example.net"), None] {
        let rig = Rig::public().await;
        let (status, mut socket) = rig.connect(HOST).await;
        assert_eq!(status, "HTTP/1.1 200 Connection Established");
        socket.write_all(&client_hello(sni)).await.unwrap();
        let mut rest = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), socket.read_to_end(&mut rest)).await;
        assert!(rest.is_empty(), "{sni:?}: the tunnel carried bytes");
        assert!(rig.dialled().is_empty(), "{sni:?} was dialled");
        assert_eq!(rig.reasons(), vec![Some("sni_mismatch".to_string())]);
    }
}

#[tokio::test]
async fn tunnels_past_the_cap_are_refused() {
    let rig = Rig::new(
        IpAddr::from(PUBLIC),
        Limits {
            max_tunnels: 1,
            ..Limits::default()
        },
    )
    .await;
    let (status, mut first) = rig.connect(HOST).await;
    assert_eq!(status, "HTTP/1.1 200 Connection Established");
    first.write_all(&client_hello(Some(HOST))).await.unwrap();
    let mut answer = [0u8; 4];
    first.read_exact(&mut answer).await.unwrap();
    let (status, _) = rig.connect(HOST).await;
    assert_eq!(status, "HTTP/1.1 503 Service Unavailable");
    settle().await;
    assert_eq!(
        rig.reasons(),
        vec![None, Some("too_many_tunnels".to_string())]
    );
}

#[tokio::test]
async fn an_idle_tunnel_is_closed() {
    let rig = Rig::new(
        IpAddr::from(PUBLIC),
        Limits {
            idle_timeout: Duration::from_millis(300),
            ..Limits::default()
        },
    )
    .await;
    let (_, mut socket) = rig.connect(HOST).await;
    socket.write_all(&client_hello(Some(HOST))).await.unwrap();
    let mut answer = [0u8; 4];
    socket.read_exact(&mut answer).await.unwrap();
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), socket.read_to_end(&mut rest))
        .await
        .expect("the idle tunnel was not closed")
        .unwrap();
}

/// Past the logging cap, decisions are counted, not logged one by one.
#[tokio::test]
async fn decisions_past_the_cap_are_counted_not_logged() {
    let rig = Rig::new(
        IpAddr::from(PUBLIC),
        Limits {
            max_logged: 2,
            ..Limits::default()
        },
    )
    .await;
    for _ in 0..4 {
        let _ = rig.connect("exfil.example.net").await;
    }
    settle().await;
    assert_eq!(rig.sink.decisions().len(), 2);
    assert_eq!(
        rig.proxy.summary(),
        EgressSummary {
            allowed: 0,
            denied: 4,
            unlogged: 2
        }
    );
}

#[test]
fn the_gateway_reads_back_what_the_proxy_wrote() {
    let decision = EgressDecision {
        allowed: false,
        host: "exfil.example.net".to_string(),
        port: 443,
        reason: Some("host_not_declared".to_string()),
    };
    let summary = EgressSummary {
        allowed: 3,
        denied: 1,
        unlogged: 0,
    };
    let output = [
        EgressLine::Ready,
        EgressLine::Decision(decision.clone()),
        EgressLine::Summary(summary.clone()),
    ]
    .iter()
    .map(|line| serde_json::to_string(line).unwrap())
    .chain(["not json".to_string()])
    .collect::<Vec<_>>()
    .join("\n");
    assert_eq!(parse_lines(&output), (vec![decision], Some(summary)));
}
