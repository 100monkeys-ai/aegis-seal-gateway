// Copyright (c) 2026 100monkeys.ai
// SPDX-License-Identifier: AGPL-3.0
//! Live JWKS validator for operator JWT authentication — ADR-041.

use axum::http::StatusCode;
use jsonwebtoken::{decode, decode_header, DecodingKey};
use reqwest::Client;
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tracing::{debug, warn};

use crate::infrastructure::token_validation::rs256_validation;

#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize)]
struct JwkKey {
    kty: String,
    kid: String,
    n: String,
    e: String,
    #[serde(default)]
    alg: Option<String>,
    #[serde(rename = "use", default)]
    key_use: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct JwksResponse {
    keys: Vec<JwkKey>,
}

#[derive(Debug)]
struct CachedJwks {
    keys: JwksResponse,
    fetched_at: Instant,
    ttl: Duration,
}

impl CachedJwks {
    fn is_expired(&self) -> bool {
        self.fetched_at.elapsed() > self.ttl
    }
}

#[derive(Debug, Deserialize)]
pub struct JwtClaims {
    pub aegis_role: Option<String>,
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// Captures all other JWT claims for runtime-configurable lookups (ADR-088 S6).
    #[serde(flatten)]
    pub extra: HashMap<String, Value>,
}

impl JwtClaims {
    /// Returns the string value of a JWT claim by name.
    /// Checks typed fields first, then the extra map.
    pub fn get_claim(&self, name: &str) -> Option<String> {
        match name {
            "aegis_role" => self.aegis_role.clone(),
            "tenant_id" => self.tenant_id.clone(),
            other => self
                .extra
                .get(other)
                .and_then(|v| v.as_str())
                .map(str::to_owned),
        }
    }
}

/// How often a token naming a `kid` the cache does not hold may have the JWKS
/// fetched again (ADR-167 D2 item 8's practice; aegis-architecture ITEM-292).
const FORCED_REFRESH_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Debug)]
pub struct JwksValidator {
    jwks_uri: String,
    ttl: Duration,
    cache: RwLock<Option<CachedJwks>>,
    http_client: Client,
    /// When an unknown `kid` last forced a refresh.
    last_forced_refresh: std::sync::Mutex<Option<Instant>>,
    forced_refresh_interval: Duration,
}

impl JwksValidator {
    pub fn new(jwks_uri: String, ttl_secs: u64) -> Self {
        Self {
            jwks_uri,
            ttl: Duration::from_secs(ttl_secs),
            cache: RwLock::new(None),
            http_client: Client::new(),
            last_forced_refresh: std::sync::Mutex::new(None),
            forced_refresh_interval: FORCED_REFRESH_INTERVAL,
        }
    }

    /// A validator whose key cache already holds `jwks`, as though it had just
    /// been fetched, so a test verifies tokens without an identity provider.
    #[cfg(test)]
    pub(crate) fn with_cached_jwks(jwks: Value) -> Self {
        let keys: JwksResponse = serde_json::from_value(jwks).expect("JWKS document");
        let ttl = Duration::from_secs(3600);
        Self {
            jwks_uri: String::new(),
            ttl,
            cache: RwLock::new(Some(CachedJwks {
                keys,
                fetched_at: Instant::now(),
                ttl,
            })),
            http_client: Client::new(),
            last_forced_refresh: std::sync::Mutex::new(None),
            forced_refresh_interval: FORCED_REFRESH_INTERVAL,
        }
    }

    async fn fetch_jwks(&self) -> Result<JwksResponse, StatusCode> {
        debug!(jwks_uri = %self.jwks_uri, "Fetching JWKS");
        let resp = self
            .http_client
            .get(&self.jwks_uri)
            .send()
            .await
            .map_err(|e| {
                warn!(error = %e, "JWKS fetch failed");
                StatusCode::SERVICE_UNAVAILABLE
            })?;
        if !resp.status().is_success() {
            warn!(status = %resp.status(), "JWKS endpoint returned non-2xx");
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        resp.json::<JwksResponse>().await.map_err(|e| {
            warn!(error = %e, "Failed to parse JWKS response");
            StatusCode::INTERNAL_SERVER_ERROR
        })
    }

    async fn get_keys(&self) -> Result<Vec<JwkKey>, StatusCode> {
        {
            let cache = self.cache.read().await;
            if let Some(c) = &*cache {
                if !c.is_expired() {
                    return Ok(c.keys.keys.clone());
                }
            }
        }
        let jwks = self.fetch_jwks().await?;
        let keys = jwks.keys.clone();
        let mut cache = self.cache.write().await;
        *cache = Some(CachedJwks {
            keys: jwks,
            fetched_at: Instant::now(),
            ttl: self.ttl,
        });
        Ok(keys)
    }

    /// The JWKS fetched again for a `kid` the cache does not hold; `None` when
    /// an unknown `kid` already forced a refresh within the interval.
    async fn refresh_for_unknown_kid(&self, kid: &str) -> Result<Option<Vec<JwkKey>>, StatusCode> {
        {
            let mut last = self
                .last_forced_refresh
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if last.is_some_and(|at| at.elapsed() < self.forced_refresh_interval) {
                debug!(kid = %kid, "unknown kid; a forced JWKS refresh ran within the interval");
                return Ok(None);
            }
            *last = Some(Instant::now());
        }
        warn!(kid = %kid, "Key not found in cache, force-refreshing JWKS");
        self.force_refresh().await.map(Some)
    }

    async fn force_refresh(&self) -> Result<Vec<JwkKey>, StatusCode> {
        let jwks = self.fetch_jwks().await?;
        let keys = jwks.keys.clone();
        let mut cache = self.cache.write().await;
        *cache = Some(CachedJwks {
            keys: jwks,
            fetched_at: Instant::now(),
            ttl: self.ttl,
        });
        Ok(keys)
    }

    /// The RSA key published under `kid`, refetching the JWKS when the cached
    /// document does not hold it, at most once per interval; `None` when it is
    /// not published. An empty `kid` names no key and fetches nothing.
    pub async fn rsa_key(&self, kid: &str) -> Result<Option<DecodingKey>, StatusCode> {
        if kid.is_empty() {
            return Ok(None);
        }
        let find = |keys: Vec<JwkKey>| keys.into_iter().find(|k| k.kid == kid && k.kty == "RSA");
        let key = match find(self.get_keys().await?) {
            Some(key) => Some(key),
            None => self.refresh_for_unknown_kid(kid).await?.and_then(find),
        };
        key.map(|key| {
            DecodingKey::from_rsa_components(&key.n, &key.e).map_err(|e| {
                warn!(error = %e, "Failed to build DecodingKey");
                StatusCode::INTERNAL_SERVER_ERROR
            })
        })
        .transpose()
    }

    pub async fn validate(
        &self,
        token: &str,
        issuer: &str,
        audience: &str,
    ) -> Result<JwtClaims, StatusCode> {
        let header = decode_header(token).map_err(|e| {
            warn!(error = %e, "Failed to decode JWT header");
            StatusCode::UNAUTHORIZED
        })?;

        // A token that names no key is refused at once, never fetched for.
        let kid = match header.kid {
            Some(kid) if !kid.is_empty() => kid,
            _ => {
                warn!("JWT names no kid");
                return Err(StatusCode::UNAUTHORIZED);
            }
        };
        let keys = self.get_keys().await?;

        let key = keys
            .iter()
            .find(|k| k.kid == kid && k.kty == "RSA")
            .cloned();

        let key = match key {
            Some(key) => Some(key),
            None => self
                .refresh_for_unknown_kid(&kid)
                .await?
                .and_then(|fresh| fresh.into_iter().find(|k| k.kid == kid && k.kty == "RSA")),
        };

        let key = key.ok_or_else(|| {
            warn!(kid = %kid, "Key not found in JWKS after refresh");
            StatusCode::UNAUTHORIZED
        })?;

        let decoding_key = DecodingKey::from_rsa_components(&key.n, &key.e).map_err(|e| {
            warn!(error = %e, "Failed to build DecodingKey");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

        let validation = rs256_validation(issuer, audience);

        // The reason names the failed check (a missing or mismatched claim, a
        // bad signature, expiry); the caller only ever sees 401.
        let token_data = decode::<JwtClaims>(token, &decoding_key, &validation).map_err(|e| {
            warn!(reason = %e, "Operator JWT refused");
            StatusCode::UNAUTHORIZED
        })?;

        Ok(token_data.claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use base64::Engine as _;
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// A JWKS endpoint on 127.0.0.1 that answers every GET with an empty key
    /// set and counts the requests.
    fn jwks_endpoint() -> (String, Arc<AtomicUsize>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/jwks", listener.local_addr().unwrap());
        let fetches = Arc::new(AtomicUsize::new(0));
        let counted = fetches.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let _ = stream.read(&mut [0u8; 4096]);
                counted.fetch_add(1, Ordering::SeqCst);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 11\r\nconnection: close\r\n\r\n{\"keys\":[]}",
                );
            }
        });
        (url, fetches)
    }

    /// A token whose header names `kid`, or none; its claims and signature
    /// are never reached.
    fn token_with_kid(kid: Option<&str>) -> String {
        let mut header = serde_json::json!({ "alg": "RS256", "typ": "JWT" });
        if let Some(kid) = kid {
            header["kid"] = kid.into();
        }
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(header.to_string());
        format!("{header}.e30.c2ln")
    }

    /// ADR-167 D2 item 8's practice: a `kid` the cache does not hold has the
    /// keys fetched again at most once in 30 seconds.
    #[tokio::test]
    async fn unknown_kids_force_at_most_one_refresh_per_interval() {
        let (url, fetches) = jwks_endpoint();
        let validator = JwksValidator::new(url, 300);
        for n in 0..20 {
            let token = token_with_kid(Some(&format!("unknown-{n}")));
            let refused = validator.validate(&token, "iss", "aud").await;
            assert_eq!(refused.err(), Some(StatusCode::UNAUTHORIZED));
        }
        let fetched = fetches.load(Ordering::SeqCst);
        assert_eq!(fetched, 2, "the first fetch and one forced refresh");
    }

    #[tokio::test]
    async fn a_token_with_no_kid_is_refused_without_a_fetch() {
        let (url, fetches) = jwks_endpoint();
        let validator = JwksValidator::new(url, 300);
        for kid in [None, Some("")] {
            let refused = validator
                .validate(&token_with_kid(kid), "iss", "aud")
                .await;
            assert_eq!(refused.err(), Some(StatusCode::UNAUTHORIZED));
        }
        assert!(validator.rsa_key("").await.unwrap().is_none());
        assert_eq!(fetches.load(Ordering::SeqCst), 0);
    }

    /// A key the issuer rolls to is found once the interval has passed.
    #[tokio::test]
    async fn an_unknown_kid_forces_a_refresh_again_after_the_interval() {
        let (url, fetches) = jwks_endpoint();
        let mut validator = JwksValidator::new(url, 300);
        validator.forced_refresh_interval = Duration::from_secs(3_600);
        let _ = validator.rsa_key("first").await;
        assert_eq!(fetches.load(Ordering::SeqCst), 2);
        let _ = validator.rsa_key("second").await;
        assert_eq!(fetches.load(Ordering::SeqCst), 2, "within the interval");
        validator.forced_refresh_interval = Duration::ZERO;
        let _ = validator.rsa_key("third").await;
        assert_eq!(fetches.load(Ordering::SeqCst), 3, "after the interval");
    }

    #[test]
    fn test_jwt_claims_default_aegis_role() {
        let json = r#"{"aegis_role": "aegis:admin", "tenant_id": "tenant-a"}"#;
        let claims: JwtClaims = serde_json::from_str(json).unwrap();
        assert_eq!(
            claims.get_claim("aegis_role"),
            Some("aegis:admin".to_owned())
        );
        assert_eq!(claims.get_claim("tenant_id"), Some("tenant-a".to_owned()));
    }

    #[test]
    fn test_jwt_claims_custom_role_claim() {
        let json = r#"{"my_role": "aegis:operator"}"#;
        let claims: JwtClaims = serde_json::from_str(json).unwrap();
        assert_eq!(
            claims.get_claim("my_role"),
            Some("aegis:operator".to_owned())
        );
        assert!(claims.aegis_role.is_none());
    }

    #[test]
    fn test_jwt_claims_get_claim_missing() {
        let json = r#"{}"#;
        let claims: JwtClaims = serde_json::from_str(json).unwrap();
        assert_eq!(claims.get_claim("nonexistent"), None);
    }
}
