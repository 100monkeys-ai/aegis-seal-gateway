// Copyright (c) 2026 100monkeys.ai
// SPDX-License-Identifier: AGPL-3.0
//! How request bodies arrive (`spec.request_bodies`), as in the
//! orchestrator's `daemon/body_places.rs`.
//!
//! Every request body has to be complete within a time. One larger than a
//! small size needs a place while it arrives, and there are only so many:
//! some for senders from outside, some for our own network, and in both a
//! limit for one address, so that nobody takes every place.
//!
//! The time and the place begin when a handler first reads the body, and end
//! when the body is complete: a request refused by its headers takes no
//! place, and a handler that works for long holds none.
//!
//! No HTTP route of the gateway takes a stream, so none is left out. The
//! gRPC services have a listener of their own, which this does not touch.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use axum::body::{Body, BodyDataStream, Bytes, HttpBody};
use axum::extract::{ConnectInfo, MatchedPath, Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures::{stream, StreamExt};
use tokio::sync::Notify;
use tokio::time::{timeout_at, Instant};

use crate::domain::client_address::{trusted_client_address, Cidr};
use crate::domain::RequestBodyLimits;

/// Whose body it is, as far as places go.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Sender {
    /// An address our proxy names, or a public one that calls directly. An
    /// IPv6 address stands for its /64, which one sender has whole.
    Outside(IpAddr),
    /// An address of our own network, or our proxy when it names none.
    Inside(IpAddr),
}

#[derive(Default)]
struct Taken {
    outside: usize,
    inside: usize,
    of_one: HashMap<Sender, usize>,
}

impl Taken {
    fn side(&mut self, sender: Sender) -> &mut usize {
        match sender {
            Sender::Outside(_) => &mut self.outside,
            Sender::Inside(_) => &mut self.inside,
        }
    }
}

/// The places for large request bodies.
pub struct BodyPlaces {
    limits: RequestBodyLimits,
    /// The peers whose `CF-Connecting-IP` is believed.
    trusted: Vec<Cidr>,
    taken: Mutex<Taken>,
    freed: Notify,
}

/// A place, given back when it is dropped.
struct Place {
    places: Arc<BodyPlaces>,
    sender: Sender,
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut taken = self.places.taken();
        *taken.side(self.sender) -= 1;
        if let Some(of_one) = taken.of_one.get_mut(&self.sender) {
            *of_one -= 1;
            if *of_one == 0 {
                taken.of_one.remove(&self.sender);
            }
        }
        drop(taken);
        self.places.freed.notify_waiters();
    }
}

impl BodyPlaces {
    pub fn new(limits: RequestBodyLimits, trusted: Vec<Cidr>) -> Self {
        Self {
            limits,
            trusted,
            taken: Mutex::default(),
            freed: Notify::new(),
        }
    }

    /// The counts stay right even where a holder of the lock panicked: none
    /// of them can stop half way.
    fn taken(&self) -> MutexGuard<'_, Taken> {
        self.taken.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn sender(&self, request: &Request) -> Sender {
        let peer = request.extensions().get::<ConnectInfo<SocketAddr>>();
        let peer = peer.map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |peer| {
            peer.0.ip().to_canonical()
        });
        let named = request.headers().get("cf-connecting-ip");
        let named = named.and_then(|value| value.to_str().ok());
        let address = trusted_client_address(peer, named, &self.trusted);
        if address == peer && is_ours(peer) {
            Sender::Inside(peer)
        } else {
            Sender::Outside(network_of(address))
        }
    }

    fn try_take(self: &Arc<Self>, sender: Sender) -> Option<Place> {
        let limits = &self.limits;
        let (places, for_one) = match sender {
            Sender::Outside(_) => (limits.places_outside, limits.places_per_address),
            Sender::Inside(_) => (limits.places_inside, limits.places_per_inside_address),
        };
        let mut taken = self.taken();
        let of_one = taken.of_one.get(&sender).copied().unwrap_or(0);
        if of_one >= for_one || *taken.side(sender) >= places {
            return None;
        }
        *taken.side(sender) += 1;
        taken.of_one.insert(sender, of_one + 1);
        Some(Place {
            places: self.clone(),
            sender,
        })
    }

    /// A place for `sender`, or `None` when none became free in time.
    async fn take(self: &Arc<Self>, sender: Sender) -> Option<Place> {
        let until = Instant::now() + Duration::from_secs(self.limits.place_wait_secs);
        loop {
            // Listening before it looks, so no freed place is missed.
            let freed = self.freed.notified();
            tokio::pin!(freed);
            freed.as_mut().enable();
            if let Some(place) = self.try_take(sender) {
                return Some(place);
            }
            if timeout_at(until, freed).await.is_err() {
                return None;
            }
        }
    }
}

/// An address of a private network or of this machine.
fn is_ours(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => {
            v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            let is_local = first & 0xfe00 == 0xfc00 || first & 0xffc0 == 0xfe80;
            is_local || v6.is_loopback() || v6.is_unspecified()
        }
    }
}

fn network_of(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(v6) => {
            let [a, b, c, d, ..] = v6.segments();
            Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0).into()
        }
        v4 => v4,
    }
}

/// Why a body was not read to its end.
#[derive(Debug, Clone, Copy)]
enum Refusal {
    NoPlace,
    TooSlow,
}

impl Refusal {
    fn answer(self, limits: &RequestBodyLimits) -> Response {
        match self {
            Refusal::NoPlace => (
                StatusCode::TOO_MANY_REQUESTS,
                [(
                    header::RETRY_AFTER,
                    limits.place_wait_secs.max(1).to_string(),
                )],
                Json(serde_json::json!({
                    "error": "too_many_large_requests",
                    "message": "Too many large requests are arriving right now. Try again in a \
                                few seconds.",
                })),
            )
                .into_response(),
            Refusal::TooSlow => (
                StatusCode::REQUEST_TIMEOUT,
                Json(serde_json::json!({
                    "error": "request_body_timeout",
                    "message": "The request body did not arrive in time. Send it again.",
                })),
            )
                .into_response(),
        }
    }
}

/// The layer every route sits behind.
pub async fn hold_large_bodies(
    State(places): State<Arc<BodyPlaces>>,
    request: Request,
    next: Next,
) -> Response {
    if request.body().is_end_stream() {
        return next.run(request).await;
    }
    let route = request.extensions().get::<MatchedPath>().cloned();
    let sender = places.sender(&request);
    let refused = Arc::new(OnceLock::new());
    let (parts, body) = request.into_parts();
    let length = parts.headers.get(header::CONTENT_LENGTH);
    let length = length.and_then(|length| length.to_str().ok()?.parse().ok());
    let arriving = Arriving {
        pieces: body.into_data_stream(),
        length: length.unwrap_or(0),
        arrived: 0,
        until: None,
        place: None,
        places: places.clone(),
        sender,
        refused: refused.clone(),
        ended: false,
    };
    let body = Body::from_stream(stream::unfold(arriving, Arriving::next));
    let answer = next.run(Request::from_parts(parts, body)).await;
    // The handler answered a body that broke off; its sender is told why.
    match refused.get() {
        Some(refusal) => {
            let route = route.as_ref().map_or("", MatchedPath::as_str);
            tracing::warn!(route, ?sender, ?refusal, "a request body was not taken");
            refusal.answer(&places.limits)
        }
        None => answer,
    }
}

/// A body as its handler reads it. Dropped when the body is complete or its
/// handler lets go of it, and its place with it.
struct Arriving {
    pieces: BodyDataStream,
    /// How long its headers say it is; 0 when they do not.
    length: u64,
    arrived: u64,
    /// When it has to be complete; set at the first read.
    until: Option<Instant>,
    place: Option<Place>,
    places: Arc<BodyPlaces>,
    sender: Sender,
    refused: Arc<OnceLock<Refusal>>,
    ended: bool,
}

impl Arriving {
    async fn next(mut self) -> Option<(Result<Bytes, axum::Error>, Self)> {
        if self.ended {
            return None;
        }
        let piece = match self.piece().await {
            Ok(piece) => piece?,
            Err(refusal) => {
                let _ = self.refused.set(refusal);
                let broken_off = std::io::Error::other("the request body broke off");
                Err(axum::Error::new(broken_off))
            }
        };
        match &piece {
            Ok(piece) => self.arrived += piece.len() as u64,
            Err(_) => {
                self.ended = true;
                self.place = None;
            }
        }
        Some((piece, self))
    }

    async fn piece(&mut self) -> Result<Option<Result<Bytes, axum::Error>>, Refusal> {
        let limits = &self.places.limits;
        let mut until = self
            .until
            .unwrap_or_else(|| Instant::now() + Duration::from_secs(limits.complete_within_secs));
        if self.place.is_none() && self.length.max(self.arrived) > limits.without_place_bytes {
            let asked = Instant::now();
            let place = self.places.take(self.sender).await;
            self.place = Some(place.ok_or(Refusal::NoPlace)?);
            // The wait was ours, not the sender's.
            until += asked.elapsed();
        }
        self.until = Some(until);
        timeout_at(until, self.pieces.next())
            .await
            .map_err(|_| Refusal::TooSlow)
    }
}

#[cfg(test)]
#[path = "body_places_tests.rs"]
mod tests;
