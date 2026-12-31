//! The one private platform server (AEGIS ADR-132, DEC-132 clause 13): dialled
//! only at the configured name, address and port, over TLS that verifies
//! against the configured CA; reached by no other server entry, handed URL or
//! API spec. A loopback TLS server stands in for it. Nothing here is a real
//! key: each certificate is made for the test and dropped with it.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use axum::http::StatusCode;
use axum::routing::post;
use axum::Router;
use serde_json::json;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::rustls::{crypto::ring, ServerConfig};
use tokio_rustls::{server::TlsStream, TlsAcceptor};

use super::loopback::Loopback;
use super::{code_of, cred};
use crate::application::remote_mcp::transport::{
    AddressPolicy, Lookup, McpHttpClient, McpTransportError,
};
use crate::application::remote_mcp::RemoteMcpEngine;
use crate::domain::{PrivateMcpServer, RemoteMcpServer, SensitiveString};
use crate::infrastructure::errors::RefusalCode;
use crate::infrastructure::http_client::HttpClient;

const NAME: &str = "openbao-mcp.test";
const TOKEN: &str = "Mk7-platform-credential-marker";
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

struct TlsListener {
    tcp: TcpListener,
    tls: TlsAcceptor,
}

impl axum::serve::Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let Ok((stream, address)) = self.tcp.accept().await else {
                continue;
            };
            // A client that refuses the certificate ends the handshake here.
            if let Ok(stream) = self.tls.accept(stream).await {
                return (stream, address);
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}

/// Serve `router` over TLS as `name`; answers the port and the certificate,
/// which is its own CA.
async fn serve_tls(name: &str, router: Router) -> (u16, String) {
    let made = rcgen::generate_simple_self_signed(vec![name.to_string()]).expect("certificate");
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(made.signing_key.serialize_der()));
    let config = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(vec![made.cert.der().clone()], key)
        .expect("server config");
    let tcp = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = tcp.local_addr().expect("addr").port();
    let listener = TlsListener {
        tcp,
        tls: TlsAcceptor::from(Arc::new(config)),
    };
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (port, made.cert.pem())
}

/// The entry, at a loopback address the configuration itself would refuse.
fn entry(port: u16) -> PrivateMcpServer {
    let url = format!("https://{NAME}:{port}/mcp");
    PrivateMcpServer {
        server: RemoteMcpServer::new("openbao", &url, None).expect("server"),
        address: LOOPBACK,
        ca_path: String::new(),
    }
}

/// An engine whose private server's name resolves to `resolved`.
fn engine(entry: &PrivateMcpServer, ca: &str, resolved: &[IpAddr]) -> RemoteMcpEngine {
    let client =
        McpHttpClient::private_client(entry, ca.as_bytes(), Lookup::Fixed(resolved.to_vec()))
            .expect("client");
    RemoteMcpEngine::new(
        Vec::new(),
        McpHttpClient::new(AddressPolicy::PublicOnly).expect("client"),
    )
    .with_private_server(entry.server.clone(), client)
}

fn accepting() -> Loopback {
    let loopback = Loopback::default();
    loopback.accept(TOKEN, &["echo"]);
    loopback
}

#[tokio::test]
async fn it_is_listed_and_called_at_its_name_address_and_port() {
    let loopback = accepting();
    let (port, ca) = serve_tls(NAME, loopback.router()).await;
    let engine = engine(&entry(port), &ca, &[LOOPBACK]);

    let tools = engine
        .list_tools("openbao", &cred(TOKEN))
        .await
        .expect("listed");
    assert_eq!(tools[0].name, "openbao.echo");
    let answer = engine
        .call_tool("openbao", &cred(TOKEN), "echo", json!({"q": 1}))
        .await
        .expect("called");
    assert_eq!(answer.result["isError"], false);
}

#[tokio::test]
async fn a_name_that_resolves_to_any_other_address_is_not_dialled() {
    let loopback = accepting();
    let (port, ca) = serve_tls(NAME, loopback.router()).await;
    let other = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
    for resolved in [vec![other], vec![LOOPBACK, other], Vec::new()] {
        let refused = engine(&entry(port), &ca, &resolved)
            .call_tool("openbao", &cred(TOKEN), "echo", json!({}))
            .await
            .expect_err("refused");
        assert_eq!(code_of(&refused), Some(RefusalCode::UpstreamUnavailable));
    }
    assert!(loopback.seen().is_empty(), "nothing reached the server");
}

#[tokio::test]
async fn a_certificate_for_another_name_or_from_another_ca_is_refused() {
    let loopback = accepting();
    let (port, ca) = serve_tls("another.test", loopback.router()).await;
    let wrong_name = engine(&entry(port), &ca, &[LOOPBACK])
        .call_tool("openbao", &cred(TOKEN), "echo", json!({}))
        .await;
    assert!(wrong_name.is_err(), "a certificate for another name");

    let (port, _) = serve_tls(NAME, loopback.router()).await;
    let (_, other_ca) = serve_tls(NAME, Router::new()).await;
    let wrong_ca = engine(&entry(port), &other_ca, &[LOOPBACK])
        .call_tool("openbao", &cred(TOKEN), "echo", json!({}))
        .await;
    assert!(wrong_ca.is_err(), "a certificate from another CA");
    assert!(loopback.seen().is_empty(), "no credential was sent");
}

#[tokio::test]
async fn a_redirect_is_refused_and_not_followed() {
    let loopback = accepting();
    let target = loopback.start().await;
    let router = Router::new().route(
        "/mcp",
        post(move || async move { (StatusCode::TEMPORARY_REDIRECT, [("location", target)]) }),
    );
    let (port, ca) = serve_tls(NAME, router).await;
    let refused = engine(&entry(port), &ca, &[LOOPBACK])
        .call_tool("openbao", &cred(TOKEN), "echo", json!({}))
        .await
        .expect_err("refused");
    assert_eq!(code_of(&refused), Some(RefusalCode::RemoteToolError));
    assert!(loopback.seen().is_empty(), "the redirect was not followed");
}

#[tokio::test]
async fn its_client_sends_nothing_over_http_or_to_another_name_or_port() {
    let loopback = accepting();
    let (port, ca) = serve_tls(NAME, loopback.router()).await;
    let client = McpHttpClient::private_client(
        &entry(port),
        ca.as_bytes(),
        Lookup::Fixed(vec![LOOPBACK]),
    )
    .expect("client");
    for url in [
        format!("http://{NAME}:{port}/mcp"),
        format!("https://another.test:{port}/mcp"),
        format!("https://127.0.0.1:{port}/mcp"),
        format!("https://{NAME}/mcp"),
    ] {
        let url = url::Url::parse(&url).expect("url");
        let sent = client
            .send(&url, None, None, &cred(TOKEN), &[], &json!({"id": 1}))
            .await;
        assert!(
            matches!(sent, Err(McpTransportError::AddressRefused(_))),
            "{url} must be refused"
        );
    }
    assert!(loopback.seen().is_empty());
}

#[tokio::test]
async fn no_other_source_reaches_its_address_or_takes_its_name() {
    let private = PrivateMcpServer::new(
        "openbao",
        "https://aegis-openbao-mcp:8443/mcp",
        None,
        "10.89.0.53",
        "/etc/aegis/tls/ca.crt",
    )
    .expect("entry");
    let (_, ca) = serve_tls(NAME, Router::new()).await;
    let engine = engine(&private, &ca, &[LOOPBACK]);

    // A person's or a workspace's own server.
    let named = engine
        .call_own_server(
            "openbao",
            "https://93.184.216.34/mcp",
            &cred(TOKEN),
            &[],
            "echo",
            json!({}),
        )
        .await
        .expect_err("the platform's name");
    assert_eq!(code_of(&named), Some(RefusalCode::InvalidArguments));
    for url in [
        "https://10.89.0.53/mcp",
        "https://10.89.0.53:8443/mcp",
        "https://aegis-openbao-mcp:8443/mcp",
    ] {
        let handed = engine
            .call_own_server("mine", url, &cred(TOKEN), &[], "echo", json!({}))
            .await
            .expect_err("a private address");
        assert_eq!(code_of(&handed), Some(RefusalCode::ServiceUnavailable));
    }

    // An API spec.
    let specs = HttpClient::new().expect("client");
    let headers: Vec<(String, SensitiveString)> = Vec::new();
    assert!(specs
        .execute("GET", "https://10.89.0.53:8443/mcp", &headers, None, None)
        .await
        .is_err());

    // An ordinary entry of the gateway's own file.
    let ordinary = RemoteMcpEngine::new(
        vec![RemoteMcpServer::new("other", "https://10.89.0.53/mcp", None).expect("server")],
        McpHttpClient::new(AddressPolicy::PublicOnly).expect("client"),
    );
    let refused = ordinary
        .call_tool("other", &cred(TOKEN), "echo", json!({}))
        .await
        .expect_err("a private address");
    assert_eq!(code_of(&refused), Some(RefusalCode::ServiceUnavailable));
}
