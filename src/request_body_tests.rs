// Copyright (c) 2026 100monkeys.ai
// SPDX-License-Identifier: AGPL-3.0
//! The gateway as it is served takes request bodies within its limits,
//! before it knows who sends them. The limits themselves are tested in
//! `presentation::body_places`.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::infrastructure::test_tokens::gateway_config_trusting_test_keys;
use crate::presentation::grpc::GatewayGrpcService;

/// More than a body may have without a place here, and little enough that the
/// gateway has it all when it refuses it: no answer is lost to a closed socket.
const LARGE: usize = 2048;

/// A request to the public SEAL route whose body stops after ten bytes.
async fn stops(address: std::net::SocketAddr, length: usize, from: &str) -> TcpStream {
    let mut socket = TcpStream::connect(address).await.expect("connect");
    let head = format!(
        "POST /v1/invoke HTTP/1.1\r\nhost: gateway\r\ncontent-type: application/json\r\n\
         cf-connecting-ip: {from}\r\ncontent-length: {length}\r\n\r\n          "
    );
    socket.write_all(head.as_bytes()).await.expect("send");
    socket
}

async fn sends(address: std::net::SocketAddr, from: &str) -> u16 {
    reqwest::Client::new()
        .post(format!("http://{address}/v1/invoke"))
        .header("content-type", "application/json")
        .header("cf-connecting-ip", from)
        .body(vec![b' '; LARGE])
        .send()
        .await
        .expect("an answer")
        .status()
        .as_u16()
}

#[tokio::test]
async fn the_served_gateway_limits_bodies_by_the_address_its_proxy_names() {
    let dir = std::env::temp_dir().join(format!("gw-bodies-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let url = format!("sqlite://{}", dir.join("gateway.db").display());
    let mut config = gateway_config_trusting_test_keys(&url);
    config.trusted_proxies = vec!["127.0.0.1".parse().expect("an address")];
    config.request_bodies.without_place_bytes = 1024;
    config.request_bodies.places_per_address = 1;
    config.request_bodies.place_wait_secs = 0;
    config.request_bodies.complete_within_secs = 3;
    let (state, _jti) = crate::build_state(config).await.expect("build state");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
    let address = listener.local_addr().expect("address");
    let grpc_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind grpc");
    let serving = tokio::spawn(crate::serve_until(
        listener,
        crate::build_http_router(state.clone()),
        grpc_listener,
        crate::grpc_server_builder(None).expect("grpc server"),
        GatewayGrpcService::new(state),
        std::future::pending(),
    ));

    let mut held = stops(address, LARGE, "203.0.113.7").await;
    let refused = tokio::time::timeout(Duration::from_secs(2), async {
        while sends(address, "203.0.113.7").await != 429 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    refused.await.expect("the address has its one place");
    // Another address has places of its own, and its body is read: it is
    // refused for what it says.
    assert_eq!(sends(address, "203.0.113.8").await, 400);

    // The body that stopped is ended in time, and so is a small one.
    let mut small = stops(address, 100, "203.0.113.9").await;
    for socket in [&mut held, &mut small] {
        let mut answer = [0_u8; 12];
        let read = socket.read_exact(&mut answer);
        let read = tokio::time::timeout(Duration::from_secs(10), read).await;
        read.expect("an answer in time").expect("an answer");
        assert_eq!(&answer, b"HTTP/1.1 408");
    }
    assert_eq!(sends(address, "203.0.113.7").await, 400);

    serving.abort();
    let _ = std::fs::remove_dir_all(dir);
}
