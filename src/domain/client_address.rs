// Copyright (c) 2026 100monkeys.ai
// SPDX-License-Identifier: AGPL-3.0
//! # The client address the gateway can trust
//!
//! A limit for one address counts only by an address its caller cannot
//! choose, as in the orchestrator's `domain/client_address.rs`:
//!
//! - the address the edge sets, `CF-Connecting-IP`, believed only when the
//!   request's socket peer is a trusted proxy (`spec.network.trusted_proxies`);
//! - otherwise the socket peer itself.
//!
//! `X-Forwarded-For` is never read: any client can send one.

use std::net::IpAddr;
use std::str::FromStr;

/// One CIDR block, e.g. `10.0.0.0/8` or `fd00::/8`. A bare address is a
/// block of one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    network: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// Whether `ip` is inside this block. An IPv4-mapped IPv6 address is
    /// compared as its IPv4 address.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip.to_canonical()) {
            (IpAddr::V4(network), IpAddr::V4(ip)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(network) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(network), IpAddr::V6(ip)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(network) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

impl FromStr for Cidr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (address, prefix) = match s.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (s, None),
        };
        let network: IpAddr = address
            .trim()
            .parse()
            .map_err(|_| format!("{s:?} is not an address or a CIDR block"))?;
        let max = if network.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => max,
            Some(prefix) => prefix
                .trim()
                .parse::<u8>()
                .ok()
                .filter(|prefix| *prefix <= max)
                .ok_or_else(|| format!("{s:?} has a prefix length outside 0 to {max}"))?,
        };
        Ok(Self { network, prefix })
    }
}

/// Parse every entry of `spec.network.trusted_proxies`.
pub fn parse_trusted_proxies(entries: &[String]) -> Result<Vec<Cidr>, String> {
    entries
        .iter()
        .map(|entry| {
            entry
                .parse::<Cidr>()
                .map_err(|why| format!("spec.network.trusted_proxies: {why}"))
        })
        .collect()
}

/// The client address of a request whose socket peer is `peer` and which
/// carried `named` (the `CF-Connecting-IP` header, if any).
///
/// The header is believed only when `peer` is inside `trusted` and the
/// header is one well-formed address; otherwise the answer is `peer`.
pub fn trusted_client_address(peer: IpAddr, named: Option<&str>, trusted: &[Cidr]) -> IpAddr {
    let peer = peer.to_canonical();
    if !trusted.iter().any(|block| block.contains(peer)) {
        return peer;
    }
    named
        .and_then(|address| address.trim().parse::<IpAddr>().ok())
        .map_or(peer, |address| address.to_canonical())
}
