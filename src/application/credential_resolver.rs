use serde::Deserialize;
use std::collections::HashMap;

use crate::application::remote_mcp::validate_credential_header;
use crate::domain::cli_tool::is_path_segment;
use crate::domain::{CredentialRef, CredentialResolutionPath, SensitiveString};
use crate::infrastructure::config::GatewayConfig;
use crate::infrastructure::errors::{GatewayError, RefusalCode};

#[derive(Clone)]
pub struct CredentialResolver {
    config: GatewayConfig,
    http_client: reqwest::Client,
}

#[derive(Clone)]
pub struct RegistryCredentials {
    pub registry: String,
    pub username: SensitiveString,
    pub password: SensitiveString,
}

#[derive(Debug, Deserialize)]
struct OpenBaoDynamicResponse {
    data: Option<std::collections::HashMap<String, String>>,
}

#[derive(Debug, Deserialize)]
struct OpenBaoKvEnvelope {
    data: Option<OpenBaoKvInner>,
}

#[derive(Debug, Deserialize)]
struct OpenBaoKvInner {
    data: Option<std::collections::HashMap<String, String>>,
}

#[derive(Debug, Deserialize)]
struct OpenBaoTokenCreateResponse {
    auth: Option<OpenBaoTokenAuth>,
}

#[derive(Debug, Deserialize)]
struct OpenBaoTokenAuth {
    client_token: String,
}

/// How long a SystemJit child token, and so every lease read with it, lives
/// (aegis-architecture ITEM-67): an hour, a SEAL security token's own
/// lifetime, so no credential outlives the session that asked for it. A run's
/// own expiry replaces it once calls carry an act token (ADR-167 D3).
pub const SYSTEM_JIT_TOKEN_TTL_SECS: u64 = 3600;

#[derive(Debug, Deserialize)]
struct KeycloakTokenExchangeResponse {
    access_token: String,
}

/// Whose credential a call reads.
#[derive(Debug, Clone, Copy, Default)]
pub struct CredentialScope<'a> {
    /// The tenant the call acts for.
    pub tenant: Option<&'a str>,
    /// The tenant that owns the registration naming the credential; `None`
    /// for a global one.
    pub owner: Option<&'a str>,
    /// The execution the call is of, which a SystemJit credential's child
    /// token names (aegis-architecture ITEM-67).
    pub execution_id: Option<&'a str>,
}

impl CredentialResolver {
    pub fn new(config: GatewayConfig) -> Self {
        Self {
            config,
            http_client: reqwest::Client::new(),
        }
    }

    /// The headers `path` names a credential for, read for `scope`. A path
    /// that climbs is refused before anything is asked for it: a stored
    /// registration may predate the check it registers under (zaru
    /// ITEM-1526).
    pub async fn resolve(
        &self,
        path: &CredentialResolutionPath,
        zaru_user_token: Option<&str>,
        scope: CredentialScope<'_>,
    ) -> Result<Vec<(String, SensitiveString)>, GatewayError> {
        path.validate()?;
        match path {
            CredentialResolutionPath::SystemJit {
                openbao_engine_path,
                role,
            } => {
                let scoped_path = tenant_scoped_path(openbao_engine_path, scope.tenant)?;
                self.resolve_system_jit(&scoped_path, role, scope).await
            }
            CredentialResolutionPath::HumanDelegated { target_service } => {
                self.resolve_human_delegated(target_service, zaru_user_token)
                    .await
            }
            CredentialResolutionPath::Auto {
                system_jit_openbao_engine_path,
                system_jit_role,
                target_service,
            } => {
                if zaru_user_token.is_some() {
                    self.resolve_human_delegated(target_service, zaru_user_token)
                        .await
                } else {
                    let scoped_path =
                        tenant_scoped_path(system_jit_openbao_engine_path, scope.tenant)?;
                    self.resolve_system_jit(&scoped_path, system_jit_role, scope)
                        .await
                }
            }
            CredentialResolutionPath::StaticRef(reference) => {
                self.resolve_static_ref(&reference.key, scope).await
            }
            CredentialResolutionPath::UserBound { provider } => {
                Err(credential_binding_required(provider))
            }
        }
    }

    async fn resolve_system_jit(
        &self,
        openbao_engine_path: &str,
        role: &str,
        scope: CredentialScope<'_>,
    ) -> Result<Vec<(String, SensitiveString)>, GatewayError> {
        let data = self
            .system_jit_data(openbao_engine_path, role, scope)
            .await?;
        let token = data
            .get("token")
            .or_else(|| data.get("password"))
            .ok_or_else(|| {
                GatewayError::Serialization(
                    "OpenBao JIT response missing token/password field".to_string(),
                )
            })?;

        Ok(vec![(
            "Authorization".to_string(),
            SensitiveString::new(format!("Bearer {token}")),
        )])
    }

    /// Read a SystemJit credential (ADR-053 Pillar 5; DEC-53 CLAUSE-580) with
    /// a child of the gateway's token minted for this call
    /// (aegis-architecture ITEM-67). The child names the execution and tenant
    /// in its `meta`, lives [`SYSTEM_JIT_TOKEN_TTL_SECS`] and is not
    /// renewable, so OpenBao revokes the credential's lease when it expires.
    /// The gateway's own token never reads a credential.
    async fn system_jit_data(
        &self,
        openbao_engine_path: &str,
        role: &str,
        scope: CredentialScope<'_>,
    ) -> Result<HashMap<String, String>, GatewayError> {
        let openbao_addr = self.config.openbao_addr.as_deref().ok_or_else(|| {
            GatewayError::Internal("SEAL_GATEWAY_OPENBAO_ADDR is required".to_string())
        })?;
        let openbao_token = self.config.openbao_token.as_deref().ok_or_else(|| {
            GatewayError::Internal("SEAL_GATEWAY_OPENBAO_TOKEN is required".to_string())
        })?;

        let mut meta = serde_json::Map::new();
        meta.insert(
            "issued_by".to_string(),
            serde_json::Value::String("aegis-seal-gateway".to_string()),
        );
        if let Some(tenant) = scope.tenant.filter(|t| !t.trim().is_empty()) {
            meta.insert(
                "tenant".to_string(),
                serde_json::Value::String(tenant.to_string()),
            );
        }
        if let Some(execution) = scope.execution_id.filter(|e| !e.trim().is_empty()) {
            meta.insert(
                "execution_id".to_string(),
                serde_json::Value::String(execution.to_string()),
            );
        }
        let ttl = format!("{SYSTEM_JIT_TOKEN_TTL_SECS}s");
        let created = self
            .http_client
            .post(format!(
                "{}/v1/auth/token/create",
                openbao_addr.trim_end_matches('/')
            ))
            .header("X-Vault-Token", openbao_token)
            .json(&serde_json::json!({
                "meta": meta,
                "ttl": ttl,
                "explicit_max_ttl": ttl,
                "renewable": false,
                "display_name": "seal-system-jit",
            }))
            .send()
            .await
            .map_err(|err| {
                GatewayError::Http(format!("OpenBao JIT child token request failed: {err}"))
            })?;
        if !created.status().is_success() {
            return Err(GatewayError::Http(format!(
                "OpenBao JIT child token request returned {}",
                created.status()
            )));
        }
        let child: OpenBaoTokenCreateResponse = created.json().await.map_err(|err| {
            GatewayError::Serialization(format!("invalid OpenBao token create response: {err}"))
        })?;
        let child_token = child
            .auth
            .map(|auth| SensitiveString::new(auth.client_token))
            .ok_or_else(|| {
                GatewayError::Serialization(
                    "OpenBao token create response missing auth.client_token".to_string(),
                )
            })?;

        let path = format!(
            "{}/v1/{}/creds/{}",
            openbao_addr.trim_end_matches('/'),
            openbao_engine_path.trim_matches('/'),
            role
        );
        let response = self
            .http_client
            .get(path)
            .header("X-Vault-Token", child_token.expose())
            .send()
            .await
            .map_err(|err| GatewayError::Http(format!("OpenBao JIT request failed: {err}")))?;

        if !response.status().is_success() {
            return Err(GatewayError::Http(format!(
                "OpenBao JIT request returned {}",
                response.status()
            )));
        }

        let payload: OpenBaoDynamicResponse = response.json().await.map_err(|err| {
            GatewayError::Serialization(format!("invalid OpenBao JIT response: {err}"))
        })?;

        payload.data.ok_or_else(|| {
            GatewayError::Serialization("OpenBao JIT response missing data".to_string())
        })
    }

    async fn resolve_static_ref(
        &self,
        key: &str,
        scope: CredentialScope<'_>,
    ) -> Result<Vec<(String, SensitiveString)>, GatewayError> {
        let fields = self.fetch_kv_fields(key, scope).await?;
        let token = fields
            .get("token")
            .cloned()
            .or_else(|| fields.get("value").cloned())
            .ok_or_else(|| {
                GatewayError::Serialization(
                    "OpenBao KV response missing token/value field".to_string(),
                )
            })?;
        // An API that wants its credential in a header of its own, or without
        // `Bearer`, has that header's name stored beside it.
        if let Some(header) = fields.get("header") {
            let value = SensitiveString::new(token);
            validate_credential_header(header, &value)?;
            return Ok(vec![(header.clone(), value)]);
        }

        Ok(vec![(
            "Authorization".to_string(),
            SensitiveString::new(format!("Bearer {token}")),
        )])
    }

    /// [`Self::resolve`], for the login of a private registry.
    pub async fn resolve_registry_credentials(
        &self,
        path: &CredentialResolutionPath,
        zaru_user_token: Option<&str>,
        allow_human_delegated_credentials: bool,
        scope: CredentialScope<'_>,
    ) -> Result<RegistryCredentials, GatewayError> {
        path.validate()?;
        match path {
            CredentialResolutionPath::StaticRef(reference) => {
                self.resolve_registry_credentials_from_static_ref(reference, scope)
                    .await
            }
            CredentialResolutionPath::SystemJit {
                openbao_engine_path,
                role,
            } => {
                let scoped_path = tenant_scoped_path(openbao_engine_path, scope.tenant)?;
                self.resolve_registry_credentials_from_system_jit(&scoped_path, role, scope)
                    .await
            }
            CredentialResolutionPath::HumanDelegated { target_service } => {
                if !allow_human_delegated_credentials {
                    return Err(GatewayError::Forbidden);
                }
                let headers = self
                    .resolve_human_delegated(target_service, zaru_user_token)
                    .await?;
                let token_header = headers
                    .into_iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
                    .ok_or_else(|| {
                        GatewayError::Serialization(
                            "human delegated response missing authorization header".to_string(),
                        )
                    })?;
                let token_value = token_header
                    .1
                    .expose()
                    .strip_prefix("Bearer ")
                    .or_else(|| token_header.1.expose().strip_prefix("bearer "))
                    .map(ToString::to_string)
                    .unwrap_or_else(|| token_header.1.expose().to_string());
                Ok(RegistryCredentials {
                    registry: target_service.clone(),
                    username: SensitiveString::new("oauth2accesstoken"),
                    password: SensitiveString::new(token_value),
                })
            }
            CredentialResolutionPath::Auto {
                system_jit_openbao_engine_path,
                system_jit_role,
                target_service,
            } => {
                if zaru_user_token.is_some() {
                    if !allow_human_delegated_credentials {
                        return Err(GatewayError::Forbidden);
                    }
                    let headers = self
                        .resolve_human_delegated(target_service, zaru_user_token)
                        .await?;
                    let token_header = headers
                        .into_iter()
                        .find(|(name, _)| name.eq_ignore_ascii_case("authorization"))
                        .ok_or_else(|| {
                            GatewayError::Serialization(
                                "human delegated response missing authorization header".to_string(),
                            )
                        })?;
                    let token_value = token_header
                        .1
                        .expose()
                        .strip_prefix("Bearer ")
                        .or_else(|| token_header.1.expose().strip_prefix("bearer "))
                        .map(ToString::to_string)
                        .unwrap_or_else(|| token_header.1.expose().to_string());
                    Ok(RegistryCredentials {
                        registry: target_service.clone(),
                        username: SensitiveString::new("oauth2accesstoken"),
                        password: SensitiveString::new(token_value),
                    })
                } else {
                    let scoped_path =
                        tenant_scoped_path(system_jit_openbao_engine_path, scope.tenant)?;
                    self.resolve_registry_credentials_from_system_jit(
                        &scoped_path,
                        system_jit_role,
                        scope,
                    )
                    .await
                }
            }
            CredentialResolutionPath::UserBound { provider } => {
                Err(credential_binding_required(provider))
            }
        }
    }

    async fn resolve_registry_credentials_from_static_ref(
        &self,
        reference: &CredentialRef,
        scope: CredentialScope<'_>,
    ) -> Result<RegistryCredentials, GatewayError> {
        let fields = self.fetch_kv_fields(&reference.key, scope).await?;
        self.registry_credentials_from_map(&fields, Some("index.docker.io"))
    }

    async fn resolve_registry_credentials_from_system_jit(
        &self,
        openbao_engine_path: &str,
        role: &str,
        scope: CredentialScope<'_>,
    ) -> Result<RegistryCredentials, GatewayError> {
        let data = self
            .system_jit_data(openbao_engine_path, role, scope)
            .await?;
        self.registry_credentials_from_map(&data, None)
    }

    fn registry_credentials_from_map(
        &self,
        fields: &HashMap<String, String>,
        default_registry: Option<&str>,
    ) -> Result<RegistryCredentials, GatewayError> {
        let registry = fields
            .get("registry")
            .cloned()
            .or_else(|| fields.get("server").cloned())
            .or_else(|| fields.get("host").cloned())
            .or_else(|| default_registry.map(ToString::to_string))
            .unwrap_or_else(|| "index.docker.io".to_string());
        let username = fields
            .get("username")
            .cloned()
            .or_else(|| fields.get("user").cloned())
            .or_else(|| fields.get("access_key").cloned())
            .ok_or_else(|| {
                GatewayError::Serialization(
                    "registry credential missing username/user/access_key field".to_string(),
                )
            })?;
        let password = fields
            .get("password")
            .cloned()
            .or_else(|| fields.get("secret_key").cloned())
            .or_else(|| fields.get("token").cloned())
            .or_else(|| fields.get("value").cloned())
            .ok_or_else(|| {
                GatewayError::Serialization(
                    "registry credential missing password/secret_key/token/value field".to_string(),
                )
            })?;

        Ok(RegistryCredentials {
            registry,
            username: SensitiveString::new(username),
            password: SensitiveString::new(password),
        })
    }

    /// The fields of a static credential. A tenant's registration reads under
    /// that tenant's prefix, whatever its key names; a global registration's
    /// key is the system's own, for every caller (zaru ITEM-1526).
    async fn fetch_kv_fields(
        &self,
        key: &str,
        scope: CredentialScope<'_>,
    ) -> Result<HashMap<String, String>, GatewayError> {
        let key = tenant_scoped_path(key, scope.owner)?;
        let openbao_addr = self.config.openbao_addr.as_deref().ok_or_else(|| {
            GatewayError::Internal("SEAL_GATEWAY_OPENBAO_ADDR is required".to_string())
        })?;
        let openbao_token = self.config.openbao_token.as_deref().ok_or_else(|| {
            GatewayError::Internal("SEAL_GATEWAY_OPENBAO_TOKEN is required".to_string())
        })?;

        let path = format!(
            "{}/v1/{}/data/{}",
            openbao_addr.trim_end_matches('/'),
            self.config.openbao_kv_mount.trim_matches('/'),
            key
        );

        let response = self
            .http_client
            .get(path)
            .header("X-Vault-Token", openbao_token)
            .send()
            .await
            .map_err(|err| GatewayError::Http(format!("OpenBao KV request failed: {err}")))?;

        if !response.status().is_success() {
            return Err(GatewayError::Http(format!(
                "OpenBao KV request returned {}",
                response.status()
            )));
        }

        let payload: OpenBaoKvEnvelope = response.json().await.map_err(|err| {
            GatewayError::Serialization(format!("invalid OpenBao KV response: {err}"))
        })?;

        payload.data.and_then(|data| data.data).ok_or_else(|| {
            GatewayError::Serialization(
                "OpenBao KV response missing nested data object".to_string(),
            )
        })
    }

    async fn resolve_human_delegated(
        &self,
        target_service: &str,
        zaru_user_token: Option<&str>,
    ) -> Result<Vec<(String, SensitiveString)>, GatewayError> {
        if target_service.trim().is_empty() {
            return Err(GatewayError::Validation(
                "human delegated target_service cannot be empty".to_string(),
            ));
        }
        let subject_token = zaru_user_token.ok_or(GatewayError::Unauthorized)?;

        let exchange_url = self
            .config
            .keycloak_token_exchange_url
            .as_deref()
            .ok_or_else(|| {
                GatewayError::Internal(
                    "SEAL_GATEWAY_KEYCLOAK_TOKEN_EXCHANGE_URL is required".to_string(),
                )
            })?;
        let client_id = self.config.keycloak_client_id.as_deref().ok_or_else(|| {
            GatewayError::Internal("SEAL_GATEWAY_KEYCLOAK_CLIENT_ID is required".to_string())
        })?;
        let client_secret = self
            .config
            .keycloak_client_secret
            .as_deref()
            .ok_or_else(|| {
                GatewayError::Internal(
                    "SEAL_GATEWAY_KEYCLOAK_CLIENT_SECRET is required".to_string(),
                )
            })?;

        let form = [
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ),
            (
                "subject_token_type",
                "urn:ietf:params:oauth:token-type:access_token",
            ),
            (
                "requested_token_type",
                "urn:ietf:params:oauth:token-type:access_token",
            ),
            ("subject_token", subject_token),
            ("audience", target_service),
            ("client_id", client_id),
            ("client_secret", client_secret),
        ];

        let response = self
            .http_client
            .post(exchange_url)
            .form(&form)
            .send()
            .await
            .map_err(|err| GatewayError::Http(format!("Keycloak token exchange failed: {err}")))?;

        if !response.status().is_success() {
            return Err(GatewayError::Http(format!(
                "Keycloak token exchange returned {}",
                response.status()
            )));
        }

        let payload: KeycloakTokenExchangeResponse = response.json().await.map_err(|err| {
            GatewayError::Serialization(format!("invalid Keycloak token exchange response: {err}"))
        })?;

        Ok(vec![(
            "Authorization".to_string(),
            SensitiveString::new(format!("Bearer {}", payload.access_token)),
        )])
    }
}

/// A person's own credential is never read by the gateway: the orchestrator
/// resolves it for the acting user's binding, checks the binding's grant to
/// the acting agent or workflow where it reads the secret, and hands it over
/// on the call (AEGIS ADR-132 G2, G3 as settled by correction C1). A path that
/// asks for one here has none to use.
pub(crate) fn credential_binding_required(provider: &str) -> GatewayError {
    GatewayError::refused(
        RefusalCode::CredentialBindingRequired,
        format!("This tool needs your own '{provider}' credential, granted to this agent."),
    )
}

/// `path` in OpenBao under `tenant-{slug}/` when a tenant slug is given.
///
/// For example, the engine `aws` under tenant `acme` is `tenant-acme/aws`.
/// System-level reads (no tenant) use the path as it is. The slug is one path
/// segment, so it cannot name a place outside its own prefix; the path's own
/// segments are checked by [`CredentialResolutionPath::validate`].
fn tenant_scoped_path(path: &str, tenant: Option<&str>) -> Result<String, GatewayError> {
    let path = path.trim_matches('/');
    match tenant.map(str::trim).filter(|slug| !slug.is_empty()) {
        Some(slug) if is_path_segment(slug) => Ok(format!("tenant-{slug}/{path}")),
        Some(_) => Err(GatewayError::Validation(
            "the tenant is not one a credential path can be read under".to_string(),
        )),
        None => Ok(path.to_string()),
    }
}

#[cfg(test)]
mod tests {
    //! A person's credential is never read here (AEGIS ADR-132 as settled by
    //! correction C1): the orchestrator resolves it, checks its grant and
    //! hands it over on the call. The other credential kinds are unchanged.
    use super::*;
    use crate::infrastructure::test_tokens::gateway_config_trusting_test_keys;
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// Serve `router` on a loopback port; answers its base URL.
    async fn serve(router: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        format!("http://{addr}")
    }

    /// A Keycloak token endpoint that counts the exchanges it is asked for.
    async fn counting_keycloak() -> (String, Arc<AtomicUsize>) {
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = calls.clone();
        let router = Router::new().route(
            "/token",
            post(move || {
                let seen = seen.clone();
                async move {
                    seen.fetch_add(1, Ordering::SeqCst);
                    Json(serde_json::json!({"access_token": "exchanged-token"}))
                }
            }),
        );
        (format!("{}/token", serve(router).await), calls)
    }

    fn resolver_with(keycloak_url: Option<String>, openbao: Option<String>) -> CredentialResolver {
        let mut config = gateway_config_trusting_test_keys("sqlite::memory:");
        config.keycloak_token_exchange_url = keycloak_url;
        config.keycloak_client_id = Some("aegis-seal-gateway".to_string());
        config.keycloak_client_secret = Some("client-secret".to_string());
        config.openbao_addr = openbao;
        config.openbao_token = Some("openbao-test-token".to_string());
        CredentialResolver::new(config)
    }

    /// A call for `tenant` of that tenant's own registration.
    fn scope_of(tenant: &str) -> CredentialScope<'_> {
        CredentialScope {
            tenant: Some(tenant),
            owner: Some(tenant),
            execution_id: None,
        }
    }

    /// A JWT-shaped user token; only its shape matters here.
    fn user_token() -> String {
        use base64::Engine as _;
        let enc = |v: serde_json::Value| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string())
        };
        format!(
            "{}.{}.sig",
            enc(serde_json::json!({"alg": "none"})),
            enc(serde_json::json!({"sub": "user-1"}))
        )
    }

    #[tokio::test]
    async fn a_user_bound_path_is_refused_and_never_falls_back_to_a_token_exchange() {
        let (keycloak, exchanges) = counting_keycloak().await;
        let resolver = resolver_with(Some(keycloak), None);
        let path = CredentialResolutionPath::UserBound {
            provider: "example-provider".to_string(),
        };
        let token = user_token();

        let result = resolver
            .resolve(&path, Some(&token), scope_of("tenant-a"))
            .await;

        match result {
            Err(GatewayError::Refused { code, message, .. }) => {
                assert_eq!(code, RefusalCode::CredentialBindingRequired);
                assert!(message.contains("example-provider"), "{message}");
            }
            other => panic!("expected CREDENTIAL_BINDING_REQUIRED, got {other:?}"),
        }
        assert_eq!(
            exchanges.load(Ordering::SeqCst),
            0,
            "no fallback to HumanDelegated"
        );
    }

    #[tokio::test]
    async fn a_user_bound_registry_credential_is_refused_without_a_lookup() {
        let resolver = resolver_with(None, None);
        let path = CredentialResolutionPath::UserBound {
            provider: "example-registry".to_string(),
        };
        let token = user_token();
        let result = resolver
            .resolve_registry_credentials(&path, Some(&token), true, scope_of("tenant-a"))
            .await;
        assert!(
            matches!(
                result,
                Err(GatewayError::Refused {
                    code: RefusalCode::CredentialBindingRequired,
                    ..
                })
            ),
            "{:?}",
            result.err()
        );
    }

    /// An API that takes its credential in a header of its own, or without
    /// the word `Bearer`: the header's name is stored beside the value.
    #[tokio::test]
    async fn a_static_ref_goes_out_in_the_header_stored_beside_it() {
        let router = Router::new().route(
            "/v1/secret/data/team/api",
            get(|| async {
                Json(serde_json::json!({
                    "data": {"data": {"header": "X-Api-Token", "value": "static-token"}}
                }))
            }),
        );
        let resolver = resolver_with(None, Some(serve(router).await));
        let path = CredentialResolutionPath::StaticRef(CredentialRef {
            key: "team/api".to_string(),
        });
        let headers = resolver
            .resolve(&path, None, CredentialScope::default())
            .await
            .expect("resolved");
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].0, "X-Api-Token");
        assert_eq!(headers[0].1.expose(), "static-token");
    }

    /// A header that says where a request goes or ends is not a credential's.
    #[tokio::test]
    async fn a_static_ref_names_no_header_of_the_request_itself() {
        for name in [
            "Host",
            "Content-Length",
            "Transfer-Encoding",
            "Connection",
            "Upgrade",
            "X-Token: a",
            "",
        ] {
            let router = Router::new().route(
                "/v1/secret/data/team/api",
                get(move || async move {
                    Json(serde_json::json!({
                        "data": {"data": {"header": name, "value": "static-token"}}
                    }))
                }),
            );
            let resolver = resolver_with(None, Some(serve(router).await));
            let path = CredentialResolutionPath::StaticRef(CredentialRef {
                key: "team/api".to_string(),
            });
            let refused = resolver
                .resolve(&path, None, CredentialScope::default())
                .await;
            assert!(
                matches!(
                    refused,
                    Err(GatewayError::Refused {
                        code: RefusalCode::InvalidArguments,
                        ..
                    })
                ),
                "{name:?}: {:?}",
                refused.err()
            );
        }
    }

    #[tokio::test]
    async fn a_static_ref_still_reads_its_token_from_openbao() {
        let router = Router::new().route(
            "/v1/secret/data/team/api",
            get(|| async {
                Json(serde_json::json!({"data": {"data": {"token": "static-token"}}}))
            }),
        );
        let resolver = resolver_with(None, Some(serve(router).await));
        let path = CredentialResolutionPath::StaticRef(CredentialRef {
            key: "team/api".to_string(),
        });
        let headers = resolver
            .resolve(&path, None, CredentialScope::default())
            .await
            .expect("resolved");
        assert_eq!(headers.len(), 1);
        assert_eq!(headers[0].0, "Authorization");
        assert_eq!(headers[0].1.expose(), "Bearer static-token");
    }

    /// A mock OpenBao for SystemJit (aegis-architecture ITEM-67): it records
    /// each `auth/token/create` body and answers the child token
    /// `child-token-1`, and it answers `tenant-tenant-a/aws/creds/deployer`
    /// only to that child token. It refuses the gateway's own token.
    async fn openbao_minting_child_tokens(
    ) -> (String, Arc<std::sync::Mutex<Vec<serde_json::Value>>>) {
        let created = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = created.clone();
        let router = Router::new()
            .route(
                "/v1/auth/token/create",
                post(move |Json(body): Json<serde_json::Value>| {
                    let seen = seen.clone();
                    async move {
                        seen.lock().unwrap().push(body);
                        Json(serde_json::json!({"auth": {"client_token": "child-token-1"}}))
                    }
                }),
            )
            .route(
                "/v1/tenant-tenant-a/aws/creds/deployer",
                get(|headers: axum::http::HeaderMap| async move {
                    if headers.get("X-Vault-Token").and_then(|v| v.to_str().ok())
                        == Some("child-token-1")
                    {
                        (
                            axum::http::StatusCode::OK,
                            Json(serde_json::json!({"data": {"token": "jit-token"}})),
                        )
                    } else {
                        (
                            axum::http::StatusCode::FORBIDDEN,
                            Json(serde_json::json!({"errors": ["permission denied"]})),
                        )
                    }
                }),
            );
        (serve(router).await, created)
    }

    /// aegis-architecture ITEM-67 (DEC-53 CLAUSE-580, "just-in-time OpenBao
    /// credentials scoped to the execution"; practice triage §2.2 and R13):
    /// a SystemJit credential is read with a child token the gateway mints
    /// for the call, carrying its tenant in `meta` and a bounded TTL, so the
    /// credential's lease dies with that token. It is never read with the
    /// gateway's own token. Red first: on trunk the gateway reads it with
    /// its own token, which this OpenBao refuses, and creates no child token.
    #[tokio::test]
    async fn a_system_jit_credential_is_read_with_a_scoped_child_token() {
        let (openbao, created) = openbao_minting_child_tokens().await;
        let resolver = resolver_with(None, Some(openbao));
        let path = CredentialResolutionPath::SystemJit {
            openbao_engine_path: "aws".to_string(),
            role: "deployer".to_string(),
        };
        let headers = resolver
            .resolve(&path, None, scope_of("tenant-a"))
            .await
            .expect("the credential is read with the child token");
        assert_eq!(headers[0].1.expose(), "Bearer jit-token");
        let created = created.lock().unwrap().clone();
        assert_eq!(created.len(), 1, "one child token per call");
        assert_eq!(created[0]["meta"]["tenant"], "tenant-a");
        assert_eq!(created[0]["ttl"], "3600s");
        assert_eq!(created[0]["explicit_max_ttl"], "3600s");
        assert_eq!(created[0]["renewable"], false);
    }

    /// aegis-architecture ITEM-67: the child token names the execution the
    /// credential is read for, for a tool call and for a registry pull.
    #[tokio::test]
    async fn a_system_jit_child_token_names_its_execution() {
        let (openbao, created) = openbao_minting_child_tokens().await;
        let resolver = resolver_with(None, Some(openbao));
        let path = CredentialResolutionPath::SystemJit {
            openbao_engine_path: "aws".to_string(),
            role: "deployer".to_string(),
        };
        resolver
            .resolve(
                &path,
                None,
                CredentialScope {
                    execution_id: Some("exec-67"),
                    ..scope_of("tenant-a")
                },
            )
            .await
            .expect("resolved");
        let created = created.lock().unwrap().clone();
        assert_eq!(created[0]["meta"]["execution_id"], "exec-67");
        assert_eq!(created[0]["meta"]["tenant"], "tenant-a");
    }

    #[tokio::test]
    async fn a_human_delegated_path_still_exchanges_the_users_token() {
        let (keycloak, exchanges) = counting_keycloak().await;
        let resolver = resolver_with(Some(keycloak), None);
        let path = CredentialResolutionPath::HumanDelegated {
            target_service: "example-audience".to_string(),
        };
        let token = user_token();
        let headers = resolver
            .resolve(&path, Some(&token), CredentialScope::default())
            .await
            .expect("exchanged");
        assert_eq!(headers[0].1.expose(), "Bearer exchanged-token");
        assert_eq!(exchanges.load(Ordering::SeqCst), 1);
    }
}
