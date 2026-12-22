use axum::{
    body::Body,
    extract::State,
    http::{Request, StatusCode},
    middleware::Next,
    response::Response,
};

use crate::infrastructure::config::GatewayConfig;
use crate::presentation::state::AppState;

/// Paths served without an operator token. Everything else the HTTP router
/// serves, including a path it does not know, requires one.
///
/// - `/health`: liveness.
/// - `/v1/invoke`, `/v1/seal/invoke`: the agent path, authenticated by the SEAL
///   envelope's signature and its security token instead.
/// - `/`, `/ui/*`, `/api-docs/*`, `/openapi.json`: the static operator console
///   and the API description, which carry no data; every call they make is to
///   an operator route.
pub fn is_public_path(path: &str) -> bool {
    matches!(
        path,
        "/health"
            | "/v1/invoke"
            | "/v1/seal/invoke"
            | "/"
            | "/ui/app.js"
            | "/ui/styles.css"
            | "/openapi.json"
    ) || path == "/api-docs"
        || path.starts_with("/api-docs/")
}

pub async fn require_operator(
    State(app_state): State<AppState>,
    request: Request<Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    if is_public_path(request.uri().path()) {
        return Ok(next.run(request).await);
    }
    if app_state.config.auth_disabled {
        let mut request = request;
        request.extensions_mut().insert(TenantContext::new(None));
        return Ok(next.run(request).await);
    }

    let auth = request
        .headers()
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .ok_or(StatusCode::UNAUTHORIZED)?;

    let token = auth
        .strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))
        .ok_or(StatusCode::UNAUTHORIZED)?;

    let (tenant_id, _) = verify_operator_token(&app_state.config, token).await?;

    // Inject tenant context into request extensions for downstream handlers (ADR-056).
    let mut request = request;
    request
        .extensions_mut()
        .insert(TenantContext::new(tenant_id));

    Ok(next.run(request).await)
}

/// The caller's identity kind from a verified token's `identity_kind` and
/// `preferred_username` claims.
///
/// Per ADR-100, only Keycloak service-account identities may delegate a tenant
/// via request arguments. Service accounts in Keycloak are identifiable by the
/// `service-account-` prefix on `preferred_username` (the canonical Keycloak
/// convention), or by an explicit `identity_kind` claim emitted by
/// upstream IAM mappers.
pub fn identity_kind_of(
    identity_kind: Option<&str>,
    preferred_username: Option<&str>,
) -> IdentityKind {
    if let Some(kind) = identity_kind {
        if kind.eq_ignore_ascii_case("service_account")
            || kind.eq_ignore_ascii_case("service-account")
        {
            return IdentityKind::ServiceAccount;
        }
    }
    if let Some(name) = preferred_username {
        if name.starts_with("service-account-") {
            return IdentityKind::ServiceAccount;
        }
    }
    IdentityKind::Consumer
}

/// The kind of authenticated identity making a request.
///
/// Per ADR-100, `ServiceAccount` identities are permitted to delegate tenant
/// context via request arguments (e.g. `invocation.tenant_id`); `Consumer`
/// identities are bound strictly to their authenticated tenant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityKind {
    Consumer,
    ServiceAccount,
}

/// Extracted tenant identity from an authenticated request (ADR-056).
///
/// `tenant_id` is the authenticated tenant slug derived from the verified
/// JWT (or `None` when authentication is disabled in dev). A SEAL call's
/// identity kind (ADR-100) is read from its verified token
/// (`seal::verify_and_extract`), never from here.
#[derive(Debug, Clone)]
pub struct TenantContext {
    pub tenant_id: Option<String>,
}

impl TenantContext {
    pub fn new(tenant_id: Option<String>) -> Self {
        Self { tenant_id }
    }
}

// Backwards-compatible accessor: many call sites still read `tenant.0`.
// Provide tuple-style access via Index-free helpers without breaking field
// access patterns. New code should use the named fields above.

fn check_operator_role(
    claims: &crate::infrastructure::jwks_validator::JwtClaims,
    claim_name: &str,
) -> Result<(Option<String>, IdentityKind), axum::http::StatusCode> {
    let identity_kind = identity_kind_from_jwt_claims(claims);
    match claims.get_claim(claim_name).as_deref() {
        Some("aegis:admin") | Some("aegis:operator") => {
            Ok((claims.tenant_id.clone(), identity_kind))
        }
        Some(role) => {
            tracing::warn!(role = %role, "Insufficient role for SEAL operator access");
            Err(axum::http::StatusCode::FORBIDDEN)
        }
        None => {
            tracing::warn!("Missing {} claim in operator JWT", claim_name);
            Err(axum::http::StatusCode::FORBIDDEN)
        }
    }
}

fn identity_kind_from_jwt_claims(
    claims: &crate::infrastructure::jwks_validator::JwtClaims,
) -> IdentityKind {
    identity_kind_of(
        claims.get_claim("identity_kind").as_deref(),
        claims.get_claim("preferred_username").as_deref(),
    )
}

pub async fn verify_operator_token(
    config: &GatewayConfig,
    token: &str,
) -> Result<(Option<String>, IdentityKind), StatusCode> {
    let claims = config
        .jwks_validator
        .validate(
            token,
            &config.operator_jwt_issuer,
            &config.operator_jwt_audience,
        )
        .await?;
    let (tenant_id, identity_kind) = check_operator_role(&claims, &config.operator_role_claim)?;
    Ok((
        tenant_id,
        delegating_kind(
            identity_kind,
            claims.get_claim("azp").as_deref(),
            &config.operator_delegating_clients,
        ),
    ))
}

/// The identity kind an operator token delegates with (ADR-100), held to the
/// clients the configuration names: a service account acts for a tenant a
/// request names only when its token's `azp` is one of
/// `operator_delegating_clients`, the orchestrator's client by default. Any
/// other service account the realm issues is bound to its own tenant, as a
/// consumer is (aegis-architecture ITEM-56; ADR-167 D3's act token replaces
/// this with a tenant the issuer attests).
pub fn delegating_kind(
    identity_kind: IdentityKind,
    azp: Option<&str>,
    delegating_clients: &[String],
) -> IdentityKind {
    match (identity_kind, azp) {
        (IdentityKind::ServiceAccount, Some(azp))
            if delegating_clients.iter().any(|client| client == azp) =>
        {
            IdentityKind::ServiceAccount
        }
        _ => IdentityKind::Consumer,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::infrastructure::jwks_validator::JwtClaims;
    use std::collections::HashMap;

    fn claims_with_role(claim_name: &str, role: &str) -> JwtClaims {
        let mut extra = HashMap::new();
        if claim_name != "aegis_role" {
            extra.insert(
                claim_name.to_owned(),
                serde_json::Value::String(role.to_owned()),
            );
            JwtClaims {
                aegis_role: None,
                tenant_id: Some("tenant-x".to_owned()),
                extra,
            }
        } else {
            JwtClaims {
                aegis_role: Some(role.to_owned()),
                tenant_id: Some("tenant-x".to_owned()),
                extra,
            }
        }
    }

    fn claims_without_role() -> JwtClaims {
        JwtClaims {
            aegis_role: None,
            tenant_id: None,
            extra: HashMap::new(),
        }
    }

    #[test]
    fn test_role_check_admin() {
        let claims = claims_with_role("aegis_role", "aegis:admin");
        let result = check_operator_role(&claims, "aegis_role");
        assert!(result.is_ok());
        assert_eq!(result.unwrap().1, IdentityKind::Consumer);
    }

    #[test]
    fn test_role_check_operator() {
        let claims = claims_with_role("aegis_role", "aegis:operator");
        let result = check_operator_role(&claims, "aegis_role");
        assert!(result.is_ok());
    }

    #[test]
    fn test_role_check_wrong_role() {
        let claims = claims_with_role("aegis_role", "aegis:viewer");
        let result = check_operator_role(&claims, "aegis_role");
        assert_eq!(result.unwrap_err(), axum::http::StatusCode::FORBIDDEN);
    }

    #[test]
    fn test_role_check_missing_claim() {
        let claims = claims_without_role();
        let result = check_operator_role(&claims, "aegis_role");
        assert_eq!(result.unwrap_err(), axum::http::StatusCode::FORBIDDEN);
    }

    #[test]
    fn test_role_check_custom_claim_name() {
        let claims = claims_with_role("my_role", "aegis:admin");
        let result = check_operator_role(&claims, "my_role");
        assert!(result.is_ok());
    }

    #[test]
    fn test_role_check_service_account_via_preferred_username() {
        let mut extra = HashMap::new();
        extra.insert(
            "preferred_username".to_string(),
            serde_json::Value::String("service-account-zaru".to_string()),
        );
        let claims = JwtClaims {
            aegis_role: Some("aegis:operator".to_string()),
            tenant_id: Some("tenant-x".to_string()),
            extra,
        };
        let (tenant, kind) = check_operator_role(&claims, "aegis_role").expect("ok");
        assert_eq!(tenant.as_deref(), Some("tenant-x"));
        assert_eq!(kind, IdentityKind::ServiceAccount);
    }

    #[test]
    fn only_a_named_client_delegates() {
        let clients = vec!["aegis-orchestrator".to_string()];
        assert_eq!(
            delegating_kind(
                IdentityKind::ServiceAccount,
                Some("aegis-orchestrator"),
                &clients
            ),
            IdentityKind::ServiceAccount
        );
        for azp in [Some("another-client"), None] {
            assert_eq!(
                delegating_kind(IdentityKind::ServiceAccount, azp, &clients),
                IdentityKind::Consumer,
                "{azp:?} delegated"
            );
        }
        assert_eq!(
            delegating_kind(IdentityKind::Consumer, Some("aegis-orchestrator"), &clients),
            IdentityKind::Consumer
        );
        assert_eq!(
            delegating_kind(
                IdentityKind::ServiceAccount,
                Some("aegis-orchestrator"),
                &[]
            ),
            IdentityKind::Consumer
        );
    }
}
