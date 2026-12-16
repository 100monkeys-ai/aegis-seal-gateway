//! A CLI tool's tenant secret, sealed to the gateway (AEGIS ADR-167 D11.2,
//! Q2 as ruled 2026-12-16).
//!
//! The orchestrator reads the secret a CLI tool's registration names, under
//! the run's tenant, and seals it to this gateway with HPKE (RFC 9180, base
//! mode: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305) under
//! the key the gateway publishes at `GET /v1/seal/credential-key`. The
//! associated data binds the sealed value to one call: its execution, its
//! tool and its tenant. Only this process can open it; a TLS-terminating
//! proxy, a log or another call cannot.
//!
//! The key is made when the process starts and is never stored. A value
//! sealed to an earlier process's key is refused `CREDENTIAL_KEY_STALE`, and
//! the sealer fetches the key again.

use base64::Engine;
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem as _, OpModeR, Serializable};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::infrastructure::errors::{GatewayError, RefusalCode};

type Kem = X25519HkdfSha256;

/// The suite, as the published key names it.
pub const SUITE: &str = "DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305";

/// HPKE `info`: what the sealed value is for.
const INFO: &[u8] = b"aegis-seal-gateway/cli-credential/v1";

/// The call a sealed credential is for. Its fields are the HPKE associated
/// data, so a value sealed for one call opens for no other.
#[derive(Debug, Clone, Copy)]
pub struct CallBinding<'a> {
    pub execution_id: &'a str,
    pub tool_name: &'a str,
    /// The tenant the call acts for; empty for none.
    pub tenant_id: &'a str,
}

impl CallBinding<'_> {
    fn aad(&self) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!([
            "v1",
            self.execution_id,
            self.tool_name,
            self.tenant_id
        ]))
        .expect("a JSON array of strings serializes")
    }
}

/// A credential sealed to the gateway: the HPKE encapsulated key and the
/// ciphertext, each base64 (standard, padded) on the wire.
#[derive(Clone, Serialize, Deserialize)]
pub struct SealedCredential {
    pub enc: String,
    pub ciphertext: String,
}

impl std::fmt::Debug for SealedCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SealedCredential { .. }")
    }
}

/// The key published at `GET /v1/seal/credential-key`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublishedCredentialKey {
    pub suite: String,
    /// The X25519 public key, base64 (standard, padded).
    pub public_key: String,
}

/// This process's credential key.
pub struct CredentialKey {
    private: <Kem as hpke::Kem>::PrivateKey,
    public: <Kem as hpke::Kem>::PublicKey,
}

impl std::fmt::Debug for CredentialKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CredentialKey { .. }")
    }
}

fn stale() -> GatewayError {
    GatewayError::refused(
        RefusalCode::CredentialKeyStale,
        "The credential was not sealed to this gateway's current key, or not for this call; fetch /v1/seal/credential-key and seal it again.",
    )
}

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

impl CredentialKey {
    /// A new key, from the operating system's randomness.
    pub fn generate() -> Self {
        let (private, public) = Kem::gen_keypair(&mut rand_core::UnwrapErr(rand_core::OsRng));
        Self { private, public }
    }

    pub fn published(&self) -> PublishedCredentialKey {
        PublishedCredentialKey {
            suite: SUITE.to_string(),
            public_key: b64().encode(self.public.to_bytes()),
        }
    }

    /// Open `sealed` for `call`. The value is zeroed when dropped.
    pub fn open(
        &self,
        sealed: &SealedCredential,
        call: CallBinding<'_>,
    ) -> Result<Zeroizing<String>, GatewayError> {
        let enc = b64().decode(&sealed.enc).map_err(|_| stale())?;
        let ciphertext = b64().decode(&sealed.ciphertext).map_err(|_| stale())?;
        let enc = <Kem as hpke::Kem>::EncappedKey::from_bytes(&enc).map_err(|_| stale())?;
        let plain = Zeroizing::new(
            hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, Kem>(
                &OpModeR::Base,
                &self.private,
                &enc,
                INFO,
                &ciphertext,
                &call.aad(),
            )
            .map_err(|_| stale())?,
        );
        let text = std::str::from_utf8(&plain).map_err(|_| {
            GatewayError::refused(
                RefusalCode::InvalidArguments,
                "The sealed credential is not UTF-8 text.",
            )
        })?;
        Ok(Zeroizing::new(text.to_string()))
    }
}

/// Seal `value` for `call` to the published `key`: what the orchestrator
/// does (ADR-167 D11.2), here for tests and as the reference.
#[cfg(test)]
pub fn seal(
    key: &PublishedCredentialKey,
    call: CallBinding<'_>,
    value: &str,
) -> Result<SealedCredential, GatewayError> {
    if key.suite != SUITE {
        return Err(GatewayError::Validation(format!(
            "unsupported credential key suite '{}'",
            key.suite
        )));
    }
    let public = b64()
        .decode(&key.public_key)
        .map_err(|e| GatewayError::Validation(format!("credential key is not base64: {e}")))?;
    let public = <Kem as hpke::Kem>::PublicKey::from_bytes(&public)
        .map_err(|_| GatewayError::Validation("credential key is not an X25519 key".into()))?;
    let (enc, ciphertext) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, Kem, _>(
        &hpke::OpModeS::Base,
        &public,
        INFO,
        value.as_bytes(),
        &call.aad(),
        &mut rand_core::UnwrapErr(rand_core::OsRng),
    )
    .map_err(|e| GatewayError::Internal(format!("sealing failed: {e}")))?;
    Ok(SealedCredential {
        enc: b64().encode(enc.to_bytes()),
        ciphertext: b64().encode(ciphertext),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CALL: CallBinding<'static> = CallBinding {
        execution_id: "exec-1",
        tool_name: "wrangler-pages-deploy",
        tenant_id: "tenant-a",
    };

    #[test]
    fn a_value_sealed_to_the_key_opens_for_its_own_call() {
        let key = CredentialKey::generate();
        let sealed = seal(&key.published(), CALL, "canary-value").expect("seal");
        assert_eq!(
            key.open(&sealed, CALL).expect("open").as_str(),
            "canary-value"
        );
    }

    #[test]
    fn a_value_sealed_for_another_call_or_another_key_does_not_open() {
        let key = CredentialKey::generate();
        let sealed = seal(&key.published(), CALL, "canary-value").expect("seal");
        for other in [
            CallBinding {
                execution_id: "exec-2",
                ..CALL
            },
            CallBinding {
                tool_name: "other-tool",
                ..CALL
            },
            CallBinding {
                tenant_id: "tenant-b",
                ..CALL
            },
        ] {
            let err = key.open(&sealed, other).expect_err("another call");
            assert_eq!(err.refusal_code(), Some(RefusalCode::CredentialKeyStale));
        }
        let restarted = CredentialKey::generate();
        let err = restarted.open(&sealed, CALL).expect_err("another key");
        assert_eq!(err.refusal_code(), Some(RefusalCode::CredentialKeyStale));
    }

    #[test]
    fn neither_the_key_nor_a_sealed_value_prints_what_it_holds() {
        let key = CredentialKey::generate();
        let sealed = seal(&key.published(), CALL, "canary-value").expect("seal");
        assert_eq!(format!("{key:?}"), "CredentialKey { .. }");
        assert_eq!(format!("{sealed:?}"), "SealedCredential { .. }");
    }
}
