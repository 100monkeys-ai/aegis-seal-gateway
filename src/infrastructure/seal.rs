use base64::Engine;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use jsonwebtoken::{decode, DecodingKey};
use serde::Deserialize;
use serde_json::Value;

use crate::domain::{SealEnvelope, SealToolCall, SealToolParams};
use crate::infrastructure::auth::{identity_kind_of, IdentityKind};
use crate::infrastructure::errors::GatewayError;
use crate::infrastructure::metrics::record_signature_failure;
use crate::infrastructure::token_validation::rs256_validation;

#[derive(Debug, Clone, Deserialize)]
struct SealClaims {
    /// Subject — agent ID bound to the SEAL session (REQUIRED per spec §4.2.3).
    sub: String,
    /// Execution ID — primary lookup key for sessions.
    exec_id: String,
    /// Tenant slug for multi-tenant routing.
    #[serde(default)]
    tenant_id: String,
    /// JWT ID for replay detection (UUID v4).
    #[serde(default)]
    jti: Option<String>,
    /// Security context name (REQUIRED per spec §4.2.2).
    scp: String,
    /// Workload/container ID (REQUIRED per spec §4.2.2).
    wid: String,
    /// The caller's kind, where the issuer states it (`service_account`).
    #[serde(default)]
    identity_kind: Option<String>,
    /// The caller's username, where the issuer states it; a Keycloak
    /// service account's starts `service-account-`.
    #[serde(default)]
    preferred_username: Option<String>,
}

pub struct SealVerifiedCall {
    /// Subject (agent ID) bound to the session — must match session.agent_id.
    pub sub: String,
    pub exec_id: String,
    pub tool_name: String,
    pub arguments: Value,
    /// Tenant slug extracted from the SEAL security token.
    pub tenant_id: String,
    /// JWT ID for replay detection.
    pub jti: Option<String>,
    /// Security context name from the token — validated against the session.
    pub scp: String,
    /// The caller's kind (ADR-100), read from the verified token only.
    pub identity_kind: IdentityKind,
}

/// Whom the gateway trusts to sign a SEAL security token: the
/// orchestrator's JWKS, and the issuer a token verified against it names.
pub struct SealTokenTrust<'a> {
    pub jwks: &'a crate::infrastructure::jwks_validator::JwksValidator,
    pub jwks_issuer: &'a str,
    pub audience: &'a str,
}

/// The key a security token is verified with, and the issuer it must name:
/// the JWKS key its `kid` names, and the JWKS's issuer. A token without a
/// `kid`, or with one the JWKS does not publish, is refused.
async fn trusted_key_for<'a>(
    trust: &SealTokenTrust<'a>,
    security_token: &str,
) -> Result<(DecodingKey, &'a str), GatewayError> {
    let refused = || GatewayError::Seal("security token invalid".to_string());
    let header = jsonwebtoken::decode_header(security_token).map_err(|e| {
        tracing::warn!(reason = %e, "SEAL security token refused");
        refused()
    })?;
    let Some(kid) = header.kid else {
        tracing::warn!("SEAL security token refused: it names no kid");
        return Err(refused());
    };
    match trust.jwks.rsa_key(&kid).await {
        Ok(Some(key)) => Ok((key, trust.jwks_issuer)),
        Ok(None) => {
            tracing::warn!(kid = %kid, "SEAL security token refused: its kid is not published");
            Err(refused())
        }
        Err(status) => {
            tracing::warn!(kid = %kid, %status, "SEAL security token refused: the JWKS could not be read");
            Err(refused())
        }
    }
}

pub async fn verify_and_extract(
    envelope: &SealEnvelope,
    public_key_b64: &str,
    trust: &SealTokenTrust<'_>,
) -> Result<SealVerifiedCall, GatewayError> {
    let pk_bytes = base64::engine::general_purpose::STANDARD
        .decode(public_key_b64)
        .map_err(|e| {
            record_signature_failure();
            GatewayError::Seal(format!("invalid public key b64: {e}"))
        })?;
    let pk_arr: [u8; 32] = pk_bytes.try_into().map_err(|_| {
        record_signature_failure();
        GatewayError::Seal("public key must be 32 bytes".to_string())
    })?;
    let key = VerifyingKey::from_bytes(&pk_arr).map_err(|e| {
        record_signature_failure();
        GatewayError::Seal(format!("invalid public key: {e}"))
    })?;

    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(&envelope.signature)
        .map_err(|e| {
            record_signature_failure();
            GatewayError::Seal(format!("invalid signature b64: {e}"))
        })?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
        record_signature_failure();
        GatewayError::Seal("signature must be 64 bytes".to_string())
    })?;
    let sig = Signature::from_bytes(&sig_arr);

    let message = signed_message(envelope)?;
    key.verify(&message, &sig).map_err(|e| {
        record_signature_failure();
        GatewayError::Seal(format!("signature verify failed: {e}"))
    })?;

    // The envelope's own signature is checked first: a caller who cannot
    // sign one never reaches the key lookup.
    let (jwt_key, issuer) = trusted_key_for(trust, &envelope.security_token).await?;
    let validation = rs256_validation(issuer, trust.audience);
    let claims = decode::<SealClaims>(&envelope.security_token, &jwt_key, &validation)
        .map_err(|e| {
            // The log names the failed check; the caller learns only that the
            // token was refused.
            tracing::warn!(reason = %e, "SEAL security token refused");
            GatewayError::Seal("security token invalid".to_string())
        })?
        .claims;

    // wid is REQUIRED per spec §4.2.2 and must be non-empty (presence is enforced by
    // deserialization; emptiness is an additional validity check).
    if claims.wid.trim().is_empty() {
        return Err(GatewayError::Seal(
            "security token wid claim is empty".to_string(),
        ));
    }
    // Every call is in a tenant: a verified token that names none is refused,
    // never read as a call with no tenant.
    let tenant_id = claims.tenant_id.trim().to_string();
    if tenant_id.is_empty() {
        return Err(GatewayError::Seal(
            "security token names no tenant".to_string(),
        ));
    }
    let identity_kind = identity_kind_of(
        claims.identity_kind.as_deref(),
        claims.preferred_username.as_deref(),
    );

    let tool_call: SealToolCall = serde_json::from_value(envelope.payload.clone())
        .map_err(|e| GatewayError::Seal(format!("invalid payload: {e}")))?;
    if tool_call.method != "tools/call" {
        return Err(GatewayError::Seal(
            "payload method must be tools/call".to_string(),
        ));
    }

    let params: SealToolParams = serde_json::from_value(tool_call.params)
        .map_err(|e| GatewayError::Seal(format!("invalid tools/call params: {e}")))?;

    Ok(SealVerifiedCall {
        sub: claims.sub,
        exec_id: claims.exec_id,
        tool_name: params.name,
        arguments: params.arguments,
        tenant_id,
        jti: claims.jti,
        scp: claims.scp,
        identity_kind,
    })
}

fn signed_message(envelope: &SealEnvelope) -> Result<Vec<u8>, GatewayError> {
    if envelope.protocol != "seal/v1" {
        return Err(GatewayError::Seal(format!(
            "unsupported SEAL protocol '{}'",
            envelope.protocol
        )));
    }
    let age_seconds = (Utc::now() - envelope.timestamp).num_seconds().abs();
    if age_seconds > 30 {
        return Err(GatewayError::Seal(format!(
            "envelope timestamp is outside the 30 second freshness window ({age_seconds}s)"
        )));
    }
    canonical_message(
        &envelope.security_token,
        &envelope.payload,
        envelope.timestamp,
    )
}

/// The largest magnitude an I-JSON number may have (RFC 7493 section 2.2).
const IJSON_LIMIT: u64 = 9_007_199_254_740_991;

/// Refuses a payload outside I-JSON (RFC 7493; SEAL v1 RFC section 7.3): a
/// number that is not finite or whose magnitude exceeds 2^53 - 1. It is
/// refused, never rounded.
fn assert_ijson(value: &Value, path: &str) -> Result<(), GatewayError> {
    match value {
        Value::Number(n) => {
            let within = if let Some(i) = n.as_i64() {
                i.unsigned_abs() <= IJSON_LIMIT
            } else if let Some(u) = n.as_u64() {
                u <= IJSON_LIMIT
            } else {
                n.as_f64()
                    .is_some_and(|f| f.is_finite() && f.abs() <= IJSON_LIMIT as f64)
            };
            if !within {
                return Err(GatewayError::Seal(format!(
                    "{path} is outside I-JSON: {n} is not a finite number within +/-(2^53-1)"
                )));
            }
        }
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                assert_ijson(item, &format!("{path}[{i}]"))?;
            }
        }
        Value::Object(members) => {
            for (k, v) in members {
                assert_ijson(v, &format!("{path}.{k}"))?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// The JSON Canonicalization Scheme (RFC 8785) serialization of a value:
/// names sorted by UTF-16 code units at every level, whatever order they
/// arrived in, ECMAScript number and string serialization, no whitespace.
fn canonicalize(value: &Value) -> Result<Vec<u8>, GatewayError> {
    serde_json_canonicalizer::to_vec(value)
        .map_err(|e| GatewayError::Seal(format!("JCS could not serialize the value: {e}")))
}

/// The bytes a SEAL envelope's signature covers (SEAL v1 RFC section 7.3):
/// the JCS serialization of the payload, the token and the timestamp in Unix
/// seconds. A payload outside I-JSON is refused.
fn canonical_message(
    security_token: &str,
    payload: &Value,
    timestamp: DateTime<Utc>,
) -> Result<Vec<u8>, GatewayError> {
    assert_ijson(payload, "payload")?;
    canonicalize(&serde_json::json!({
        "payload": payload,
        "security_token": security_token,
        "timestamp": timestamp.timestamp(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::infrastructure::test_tokens::{
        assert_claim_matrix, now, sign_rs256, trusted_key, ACCEPTED_AUDIENCE, TRUSTED_ISSUER,
    };
    use ed25519_dalek::{Signer, SigningKey};

    /// A SEAL claim set valid in every respect for a gateway that trusts
    /// [`TRUSTED_ISSUER`] and accepts [`ACCEPTED_AUDIENCE`].
    fn valid_seal_claims() -> Value {
        serde_json::json!({
            "iss": TRUSTED_ISSUER,
            "aud": ACCEPTED_AUDIENCE,
            "exp": now() + 3600,
            "iat": now(),
            "jti": uuid::Uuid::new_v4().to_string(),
            "sub": "agent-1",
            "exec_id": "exec-1",
            "scp": "aegis-system-default",
            "wid": "container-1",
            "tenant_id": "tenant-a",
        })
    }

    /// An envelope carrying `security_token`, signed by a fresh Ed25519 key.
    /// Returns the envelope and that key's public half, base64.
    fn signed_envelope(security_token: String) -> (SealEnvelope, String) {
        let mut seed = [0u8; 32];
        seed[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        seed[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        let signing_key = SigningKey::from_bytes(&seed);
        let payload = serde_json::json!({
            "jsonrpc": "2.0",
            "id": "req-1",
            "method": "tools/call",
            "params": { "name": "echo", "arguments": {} },
        });
        let timestamp = DateTime::from_timestamp(Utc::now().timestamp(), 0).expect("timestamp");
        let message =
            canonical_message(&security_token, &payload, timestamp).expect("canonical message");
        let signature = signing_key.sign(&message);
        let envelope = SealEnvelope {
            protocol: "seal/v1".to_string(),
            security_token,
            signature: base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
            payload,
            container_id: None,
            timestamp,
        };
        let public_key_b64 = base64::engine::general_purpose::STANDARD
            .encode(signing_key.verifying_key().to_bytes());
        (envelope, public_key_b64)
    }

    /// The SEAL v1 vectors every implementation is tested against
    /// (seal-protocol `test-vectors/canonical-json.json`, RFC section 7.3).
    const VECTORS: &str = include_str!("../../tests/fixtures/seal-canonical-json.json");

    fn vectors() -> Value {
        serde_json::from_str(VECTORS).unwrap()
    }

    /// Each shared envelope's canonical message is the vector's (JCS, RFC
    /// 8785), and the vector's signature verifies over it.
    #[test]
    fn each_shared_envelope_is_verified_over_its_vectors_bytes() {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        let envelopes = &vectors()["envelopes"];
        let key = base64::engine::general_purpose::STANDARD
            .decode(envelopes["public_key_base64"].as_str().unwrap())
            .unwrap();
        let key = VerifyingKey::from_bytes(&key.try_into().unwrap()).unwrap();
        for c in envelopes["cases"].as_array().unwrap() {
            let payload: Value = serde_json::from_str(c["payload"].as_str().unwrap()).unwrap();
            let at = DateTime::from_timestamp(c["timestamp_unix"].as_i64().unwrap(), 0).unwrap();
            let message =
                canonical_message(c["security_token"].as_str().unwrap(), &payload, at).unwrap();
            assert_eq!(
                std::str::from_utf8(&message).unwrap(),
                c["canonical"].as_str().unwrap(),
                "{}",
                c["name"]
            );
            let signature = base64::engine::general_purpose::STANDARD
                .decode(c["signature"].as_str().unwrap())
                .unwrap();
            key.verify(&message, &Signature::from_slice(&signature).unwrap())
                .unwrap_or_else(|e| panic!("{}: {e}", c["name"]));
        }
    }

    /// The envelope's `timestamp` is an ISO 8601 UTC string on the wire (SEAL
    /// v1 RFC section 4.1.1), as both SDKs send it; the signature still
    /// covers it in Unix seconds (section 7.3). Each shared envelope, decoded
    /// as it arrives, is verified over its vector's bytes.
    #[test]
    fn an_envelope_on_the_wire_carries_an_iso_8601_timestamp() {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        let envelopes = &vectors()["envelopes"];
        let key = base64::engine::general_purpose::STANDARD
            .decode(envelopes["public_key_base64"].as_str().unwrap())
            .unwrap();
        let key = VerifyingKey::from_bytes(&key.try_into().unwrap()).unwrap();
        for c in envelopes["cases"].as_array().unwrap() {
            let wire = serde_json::json!({
                "protocol": "seal/v1",
                "security_token": c["security_token"],
                "signature": c["signature"],
                "payload": serde_json::from_str::<Value>(c["payload"].as_str().unwrap()).unwrap(),
                "timestamp": c["timestamp"],
            });
            let envelope: SealEnvelope = serde_json::from_value(wire)
                .unwrap_or_else(|e| panic!("{}: the SDKs' envelope is refused: {e}", c["name"]));
            assert_eq!(
                envelope.timestamp.timestamp(),
                c["timestamp_unix"].as_i64().unwrap(),
                "{}",
                c["name"]
            );
            let message = canonical_message(
                &envelope.security_token,
                &envelope.payload,
                envelope.timestamp,
            )
            .unwrap();
            assert_eq!(
                std::str::from_utf8(&message).unwrap(),
                c["canonical"].as_str().unwrap(),
                "{}",
                c["name"]
            );
            let signature = base64::engine::general_purpose::STANDARD
                .decode(&envelope.signature)
                .unwrap();
            key.verify(&message, &Signature::from_slice(&signature).unwrap())
                .unwrap_or_else(|e| panic!("{}: {e}", c["name"]));
        }
    }

    /// Milliseconds, as the SDKs write them, are signed as the whole second.
    #[test]
    fn a_timestamp_with_milliseconds_is_signed_as_its_whole_second() {
        let envelope: SealEnvelope = serde_json::from_value(serde_json::json!({
            "protocol": "seal/v1",
            "security_token": "t",
            "signature": "",
            "payload": {},
            "timestamp": "2026-12-12T12:00:00.999Z",
        }))
        .expect("an ISO 8601 timestamp with milliseconds");
        assert_eq!(envelope.timestamp.timestamp(), 1_797_076_800);
    }

    /// Unix seconds, or any other form, is not the wire form: it is refused.
    #[test]
    fn a_timestamp_that_is_not_iso_8601_is_refused() {
        for timestamp in [
            serde_json::json!(1_797_076_800),
            serde_json::json!("1797076800"),
            serde_json::json!("2026-12-12 12:00:00"),
            serde_json::json!("2026-12-12T12:00:00"),
        ] {
            let decoded = serde_json::from_value::<SealEnvelope>(serde_json::json!({
                "protocol": "seal/v1",
                "security_token": "t",
                "signature": "",
                "payload": {},
                "timestamp": timestamp,
            }));
            assert!(decoded.is_err(), "{timestamp} was accepted");
        }
    }

    /// Wire order is not the canonical order: names are sorted at every
    /// level, whatever order they arrived in.
    #[test]
    fn a_value_is_serialized_as_jcs_for_every_shared_vector() {
        for v in vectors()["canonicalize"].as_array().unwrap() {
            let value: Value = serde_json::from_str(v["input"].as_str().unwrap()).unwrap();
            let bytes = canonicalize(&value).unwrap();
            assert_eq!(
                std::str::from_utf8(&bytes).unwrap(),
                v["expected"].as_str().unwrap(),
                "{}",
                v["name"]
            );
        }
    }

    /// A payload outside I-JSON is refused, never rounded.
    #[test]
    fn a_payload_outside_ijson_is_refused() {
        for r in vectors()["refuse_at_signing_and_verification"]
            .as_array()
            .unwrap()
        {
            let payload: Value = serde_json::from_str(r["payload"].as_str().unwrap()).unwrap();
            let refused = canonical_message("t", &payload, Utc::now()).unwrap_err();
            assert!(
                refused.to_string().contains("I-JSON"),
                "{}: {refused}",
                r["name"]
            );
        }
    }

    fn verify(security_token: String) -> Result<SealVerifiedCall, GatewayError> {
        let (envelope, public_key_b64) = signed_envelope(security_token);
        let jwks = crate::infrastructure::jwks_validator::JwksValidator::with_cached_jwks(
            crate::infrastructure::test_tokens::trusted_jwks(),
        );
        let trust = SealTokenTrust {
            jwks: &jwks,
            jwks_issuer: TRUSTED_ISSUER,
            audience: ACCEPTED_AUDIENCE,
        };
        futures::executor::block_on(verify_and_extract(&envelope, &public_key_b64, &trust))
    }

    /// **The caller's kind is read from the verified token only** (ADR-100):
    /// a service account by `identity_kind` or a `service-account-` username,
    /// anyone else a consumer. Nothing read before verification decides it.
    #[test]
    fn the_callers_kind_is_read_from_the_verified_token() {
        let cases = [
            (serde_json::json!({}), IdentityKind::Consumer),
            (
                serde_json::json!({"preferred_username": "alice"}),
                IdentityKind::Consumer,
            ),
            (
                serde_json::json!({"preferred_username": "service-account-zaru"}),
                IdentityKind::ServiceAccount,
            ),
            (
                serde_json::json!({"identity_kind": "service_account"}),
                IdentityKind::ServiceAccount,
            ),
        ];
        for (extra, expected) in cases {
            let mut claims = valid_seal_claims();
            for (k, v) in extra.as_object().unwrap() {
                claims[k] = v.clone();
            }
            let call = verify(sign_rs256(trusted_key(), &claims)).expect("a valid token");
            assert_eq!(call.identity_kind, expected, "{extra}");
            assert_eq!(call.tenant_id, "tenant-a");
        }
    }

    /// **A token that names no tenant is refused**, absent or blank, never
    /// read as a call with no tenant.
    #[test]
    fn a_token_that_names_no_tenant_is_refused() {
        for tenant in [None, Some(""), Some("   ")] {
            let mut claims = valid_seal_claims();
            match tenant {
                None => {
                    claims.as_object_mut().unwrap().remove("tenant_id");
                }
                Some(t) => claims["tenant_id"] = serde_json::json!(t),
            }
            assert!(
                verify(sign_rs256(trusted_key(), &claims)).is_err(),
                "tenant {tenant:?} was accepted"
            );
        }
    }

    /// **A token the gateway did not verify decides nothing**: one signed by
    /// a key it does not trust, claiming a service account, is refused.
    #[test]
    fn an_untrusted_token_claiming_a_service_account_is_refused() {
        let mut claims = valid_seal_claims();
        claims["identity_kind"] = serde_json::json!("service_account");
        let token = sign_rs256(crate::infrastructure::test_tokens::untrusted_key(), &claims);
        assert!(verify(token).is_err());
    }

    #[tokio::test]
    async fn seal_path_requires_and_validates_exp_iss_aud() {
        assert_claim_matrix("SEAL path", valid_seal_claims(), |token| async move {
            verify(token).is_ok()
        })
        .await;
    }

    // -----------------------------------------------------------------------
    // The orchestrator's JWKS: the only keys a SEAL security token verifies
    // against.
    // -----------------------------------------------------------------------

    /// The orchestrator's origin: the issuer its JWKS-signed tokens name.
    const ORIGIN_ISSUER: &str = "https://aegis.example.test";
    /// The `kid` the orchestrator publishes its signing key under.
    const PUBLISHED_KID: &str = "aegis-seal-2026-12";

    /// Verify `security_token` at a gateway trusting the orchestrator's JWKS
    /// with [`ORIGIN_ISSUER`].
    async fn verify_against_the_published_jwks(
        security_token: String,
    ) -> Result<SealVerifiedCall, GatewayError> {
        use crate::infrastructure::jwks_validator::JwksValidator;
        use crate::infrastructure::test_tokens::{jwks_of, published_key};
        let jwks = JwksValidator::with_cached_jwks(jwks_of(published_key(), PUBLISHED_KID));
        let (envelope, public_key_b64) = signed_envelope(security_token);
        let trust = SealTokenTrust {
            jwks: &jwks,
            jwks_issuer: ORIGIN_ISSUER,
            audience: ACCEPTED_AUDIENCE,
        };
        verify_and_extract(&envelope, &public_key_b64, &trust).await
    }

    fn claims_issued_by(issuer: &str) -> Value {
        let mut claims = valid_seal_claims();
        claims["iss"] = serde_json::json!(issuer);
        claims
    }

    /// **A token carrying a `kid` is verified against the orchestrator's
    /// JWKS** and must name the orchestrator's origin.
    #[tokio::test]
    async fn a_token_with_a_kid_is_verified_against_the_jwks_and_names_the_origin() {
        use crate::infrastructure::test_tokens::{published_key, sign_rs256_kid};
        let token = sign_rs256_kid(
            published_key(),
            Some(PUBLISHED_KID),
            &claims_issued_by(ORIGIN_ISSUER),
        );
        let call = verify_against_the_published_jwks(token)
            .await
            .expect("a token signed with the published key, naming the origin");
        assert_eq!(call.tenant_id, "tenant-a");

        let token = sign_rs256_kid(
            published_key(),
            Some(PUBLISHED_KID),
            &claims_issued_by(TRUSTED_ISSUER),
        );
        assert!(
            verify_against_the_published_jwks(token).await.is_err(),
            "a JWKS-verified token naming another issuer was accepted"
        );
    }

    /// **A `kid` the JWKS does not publish is refused**, whatever key
    /// signed the token.
    #[tokio::test]
    async fn a_kid_the_jwks_does_not_publish_is_refused() {
        use crate::infrastructure::test_tokens::sign_rs256_kid;
        let token = sign_rs256_kid(
            trusted_key(),
            Some("not-published"),
            &claims_issued_by(TRUSTED_ISSUER),
        );
        assert!(
            verify_against_the_published_jwks(token).await.is_err(),
            "a kid the JWKS does not publish was accepted"
        );
    }

    /// **A token without a `kid` is refused**, whoever signed it and
    /// whatever issuer it names: the orchestrator's JWKS is the only key a
    /// SEAL security token verifies against.
    #[tokio::test]
    async fn a_token_without_a_kid_is_refused() {
        use crate::infrastructure::test_tokens::{published_key, sign_rs256_kid};
        for (key, issuer) in [
            (trusted_key(), TRUSTED_ISSUER),
            (published_key(), ORIGIN_ISSUER),
        ] {
            assert!(
                verify_against_the_published_jwks(sign_rs256_kid(
                    key,
                    None,
                    &claims_issued_by(issuer)
                ))
                .await
                .is_err(),
                "a token without a kid, naming {issuer}, was accepted"
            );
        }
    }

    #[test]
    fn seal_path_refusal_does_not_name_the_failed_check() {
        let mut claims = valid_seal_claims();
        claims["aud"] = serde_json::json!("aegis-orchestrator");
        let refusal = verify(sign_rs256(trusted_key(), &claims))
            .err()
            .expect("a token for another audience must be refused");
        assert_eq!(
            refusal.to_string(),
            "seal error: security token invalid",
            "the caller learns the token was refused, not which check refused it"
        );
    }
}
