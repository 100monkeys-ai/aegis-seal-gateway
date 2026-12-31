// Copyright (c) 2026 100monkeys.ai
// SPDX-License-Identifier: AGPL-3.0
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Request};
use axum::middleware::from_fn_with_state;
use axum::response::Response;
use axum::routing::post;
use axum::Router;
use futures::{stream, StreamExt};
use tokio::sync::Notify;
use tower::ServiceExt;

use super::{hold_large_bodies, BodyPlaces, Sender};
use crate::domain::client_address::parse_trusted_proxies;
use crate::domain::RequestBodyLimits;

/// The sender every test request comes from.
const LOCAL: Sender = Sender::Inside(IpAddr::V4(Ipv4Addr::LOCALHOST));
/// More than a body may have without a place.
const LARGE: usize = 2048;

/// One place, and nobody waits for it.
fn one_place() -> RequestBodyLimits {
    RequestBodyLimits {
        without_place_bytes: 1024,
        places_inside: 1,
        places_per_inside_address: 1,
        place_wait_secs: 0,
        complete_within_secs: 30,
        ..RequestBodyLimits::default()
    }
}

struct Server {
    app: Router,
    places: Arc<BodyPlaces>,
    /// Told when `/work` has read its body.
    working: Arc<Notify>,
}

fn serve(limits: RequestBodyLimits) -> Server {
    let places = Arc::new(BodyPlaces::new(limits, Vec::new()));
    let working = Arc::new(Notify::new());
    let at_work = working.clone();
    let app = Router::new()
        .route(
            "/read",
            post(|body: Bytes| async move { body.len().to_string() }),
        )
        .route(
            "/work",
            post(move |body: Bytes| async move {
                at_work.notify_one();
                tokio::time::sleep(Duration::from_secs(2)).await;
                body.len().to_string()
            }),
        )
        .route(
            "/stream",
            post(|_: Bytes| async { Body::from_stream(two_parts(5, Duration::from_secs(2))) }),
        )
        .layer(from_fn_with_state(places.clone(), hold_large_bodies));
    Server {
        app,
        places,
        working,
    }
}

impl Server {
    async fn send(&self, path: &str, body: Body) -> Response {
        let mut request = Request::post(path).body(body).unwrap();
        let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 4000));
        request.extensions_mut().insert(ConnectInfo(peer));
        self.app.clone().oneshot(request).await.unwrap()
    }
}

fn zeros(len: usize) -> Body {
    vec![0_u8; len].into()
}

/// `len` bytes, then after `pause` as many again.
fn two_parts(
    len: usize,
    pause: Duration,
) -> impl futures::Stream<Item = Result<Vec<u8>, std::io::Error>> + Send + 'static {
    stream::iter([Duration::ZERO, pause]).then(move |wait| async move {
        tokio::time::sleep(wait).await;
        Ok(vec![0_u8; len])
    })
}

/// A body that names no length.
fn in_two_parts(len: usize, pause: Duration) -> Body {
    Body::from_stream(two_parts(len, pause))
}

async fn text(answer: Response) -> String {
    let body = axum::body::to_bytes(answer.into_body(), usize::MAX).await;
    String::from_utf8(body.unwrap().to_vec()).unwrap()
}

async fn told(answer: Response) -> (u16, String) {
    let status = answer.status().as_u16();
    let body: serde_json::Value = serde_json::from_str(&text(answer).await).unwrap();
    (status, body["error"].as_str().unwrap().to_string())
}

#[tokio::test]
async fn a_body_that_stops_arriving_is_ended() {
    let server = serve(RequestBodyLimits {
        complete_within_secs: 1,
        ..one_place()
    });
    for first in [10, LARGE] {
        let body = in_two_parts(first, Duration::from_secs(60));
        let answer = told(server.send("/read", body).await).await;
        assert_eq!(answer, (408, "request_body_timeout".to_string()), "{first}");
    }
    assert_eq!(server.places.taken().inside, 0);
}

/// Only the request's body is timed. The gateway has no route that takes a
/// stream; a call that works for longer, or answers bit by bit, is not cut
/// and holds no place.
#[tokio::test]
async fn a_long_call_is_not_cut_and_holds_no_place() {
    let server = serve(RequestBodyLimits {
        complete_within_secs: 1,
        ..one_place()
    });
    let look = async {
        server.working.notified().await;
        server.places.taken().inside
    };
    let (answer, taken) = tokio::join!(server.send("/work", zeros(LARGE)), look);
    assert_eq!(answer.status(), 200);
    assert_eq!(text(answer).await, LARGE.to_string());
    assert_eq!(taken, 0);

    let streamed = server.send("/stream", zeros(LARGE)).await;
    assert_eq!(server.places.taken().inside, 0);
    assert_eq!(text(streamed).await.len(), 10);
}

#[tokio::test]
async fn a_large_body_without_a_place_is_refused_and_a_small_one_is_read() {
    let server = serve(one_place());
    let place = server.places.try_take(LOCAL).expect("the one place");

    let large = server.send("/read", zeros(LARGE)).await;
    assert_eq!(large.headers()["retry-after"], "1");
    let refused = (429, "too_many_large_requests".to_string());
    assert_eq!(told(large).await, refused);

    // One that does not say how long it is, is counted as it arrives.
    let unsaid = in_two_parts(LARGE, Duration::ZERO);
    assert_eq!(told(server.send("/read", unsaid).await).await, refused);

    let small = server.send("/read", zeros(1024)).await;
    assert_eq!(small.status(), 200);

    drop(place);
    let large = server.send("/read", zeros(LARGE)).await;
    assert_eq!(large.status(), 200);
}

#[tokio::test]
async fn a_large_body_waits_for_a_place() {
    let server = serve(RequestBodyLimits {
        place_wait_secs: 10,
        ..one_place()
    });
    let place = server.places.try_take(LOCAL).expect("the one place");
    let free_it = async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        drop(place);
    };
    let (answer, ()) = tokio::join!(server.send("/read", zeros(LARGE)), free_it);
    assert_eq!(answer.status(), 200);
}

#[test]
fn a_sender_is_known_by_an_address_it_cannot_choose() {
    let trusted = parse_trusted_proxies(&["10.89.1.254/32".to_string()]).unwrap();
    let places = BodyPlaces::new(RequestBodyLimits::default(), trusted);
    let sender = |peer: &str, header: Option<&str>| {
        let mut request = Request::new(Body::empty());
        let peer: IpAddr = peer.parse().unwrap();
        let peer = ConnectInfo(SocketAddr::new(peer, 4000));
        request.extensions_mut().insert(peer);
        if let Some(header) = header {
            let header = header.parse().unwrap();
            request.headers_mut().insert("cf-connecting-ip", header);
        }
        places.sender(&request)
    };
    let outside = |address: &str| Sender::Outside(address.parse().unwrap());
    let inside = |address: &str| Sender::Inside(address.parse().unwrap());

    // Our own proxy names the address.
    let named = sender("10.89.1.254", Some("203.0.113.9"));
    assert_eq!(named, outside("203.0.113.9"));
    assert_eq!(sender("10.89.1.254", None), inside("10.89.1.254"));
    let two = sender("10.89.1.254", Some("203.0.113.9, 10.0.0.1"));
    assert_eq!(two, inside("10.89.1.254"));
    // Anyone else's header is not read.
    let forged = sender("198.51.100.20", Some("203.0.113.9"));
    assert_eq!(forged, outside("198.51.100.20"));
    let forged = sender("10.89.1.7", Some("203.0.113.9"));
    assert_eq!(forged, inside("10.89.1.7"));
    assert_eq!(sender("fd00::7", None), inside("fd00::7"));
    assert_eq!(sender("::ffff:10.89.1.7", None), inside("10.89.1.7"));
    // One IPv6 network is one sender.
    let first = sender("10.89.1.254", Some("2001:db8:1:2::1"));
    assert_eq!(first, outside("2001:db8:1:2::"));
    assert_eq!(first, sender("10.89.1.254", Some("2001:db8:1:2:ffff::9")));
}

#[test]
fn no_sender_and_neither_side_takes_every_place() {
    let limits = RequestBodyLimits::default();
    let places = Arc::new(BodyPlaces::new(limits.clone(), Vec::new()));
    let address = |last: usize| IpAddr::V4(Ipv4Addr::new(203, 0, 113, last as u8));
    let mut held = Vec::new();
    for _ in 0..limits.places_per_address {
        held.push(places.try_take(Sender::Outside(address(1))).unwrap());
    }
    assert!(places.try_take(Sender::Outside(address(1))).is_none());

    let mut last = 1;
    while held.len() < limits.places_outside {
        last += 1;
        for _ in 0..limits.places_per_address {
            held.extend(places.try_take(Sender::Outside(address(last))));
        }
    }
    assert!(places.try_take(Sender::Outside(address(200))).is_none());
    assert!(places.try_take(LOCAL).is_some());

    drop(held);
    assert_eq!(places.taken().outside, 0);
    assert!(places.taken().of_one.is_empty());
}
