use crate::domain::SealGatewayConfigManifest;
use crate::infrastructure::container_cli;

#[derive(Debug, Clone)]
pub struct GatewayConfig {
    pub bind_addr: String,
    pub grpc_bind_addr: String,
    pub database_url: String,
    pub jwks_validator: std::sync::Arc<crate::infrastructure::jwks_validator::JwksValidator>,
    pub operator_jwt_issuer: String,
    pub operator_jwt_audience: String,
    pub auth_disabled: bool,
    /// JWT claim name used to determine operator role (ADR-088 S6). Default: "aegis_role".
    pub operator_role_claim: String,
    /// The operator clients, by `azp`, whose service account may act for a
    /// tenant a request names; see `GatewayAuthConfig::operator_delegating_clients`.
    pub operator_delegating_clients: Vec<String>,
    pub seal_jwt_audience: String,
    /// The orchestrator's published SEAL signing keys: the only keys a SEAL
    /// security token is verified against.
    pub seal_jwt_jwks: std::sync::Arc<crate::infrastructure::jwks_validator::JwksValidator>,
    /// The issuer a token verified against [`Self::seal_jwt_jwks`] names.
    pub seal_jwt_jwks_issuer: String,
    pub openbao_addr: Option<String>,
    pub openbao_token: Option<String>,
    pub openbao_kv_mount: String,
    pub keycloak_token_exchange_url: Option<String>,
    pub keycloak_client_id: Option<String>,
    pub keycloak_client_secret: Option<String>,
    pub semantic_judge_url: Option<String>,
    pub ui_enabled: bool,
    pub container_cli: String,
    pub nfs_server_host: String,
    pub nfs_port: u16,
    pub nfs_mount_port: u16,
    /// See `GatewayCliConfig::egress_network`; blank is unset.
    pub cli_egress_network: Option<String>,
    /// See `GatewayCliConfig::egress_internal_network`; blank is unset.
    pub cli_egress_internal_network: Option<String>,
    /// See `GatewayCliConfig::egress_proxy_image`; blank is unset.
    pub cli_egress_proxy_image: Option<String>,
    /// Base URL of the aegis-orchestrator REST API (e.g. `http://orchestrator:8080`).
    /// Required for native tools that proxy volume/file operations.
    pub orchestrator_url: Option<String>,
    /// The gRPC listener's TLS certificate and key, by path (AEGIS ADR-132
    /// H8); `None` serves plaintext.
    pub grpc_tls: Option<crate::domain::GatewayGrpcTlsConfig>,
    /// The largest body a SEAL route reads, in bytes.
    pub seal_body_limit_bytes: usize,
    /// How the bodies of HTTP requests arrive.
    pub request_bodies: crate::domain::RequestBodyLimits,
    /// The peers whose `CF-Connecting-IP` names the client.
    pub trusted_proxies: Vec<crate::domain::client_address::Cidr>,
    /// Remote MCP servers registered as data (AEGIS ADR-132 G1).
    pub mcp_servers: Vec<crate::domain::RemoteMcpServer>,
    /// The global security contexts `spec.security_contexts` declares.
    pub security_contexts: Vec<crate::domain::SecurityContext>,
    /// The REST APIs `spec.apis` declares.
    pub apis: Vec<crate::domain::ApiSpec>,
}

impl GatewayConfig {
    /// Whom this gateway trusts to sign a SEAL security token.
    pub fn seal_token_trust(&self) -> crate::infrastructure::seal::SealTokenTrust<'_> {
        crate::infrastructure::seal::SealTokenTrust {
            jwks: &self.seal_jwt_jwks,
            jwks_issuer: &self.seal_jwt_jwks_issuer,
            audience: &self.seal_jwt_audience,
        }
    }

    pub fn from_manifest(manifest: SealGatewayConfigManifest) -> anyhow::Result<Self> {
        let resolved_cli =
            container_cli::resolve_container_cli(manifest.spec.cli.container_cli.as_deref())?;
        let version = container_cli::validate_container_cli(&resolved_cli)?;
        tracing::info!(binary = %resolved_cli, version = %version, "Container CLI resolved");

        let mut mcp_servers: Vec<crate::domain::RemoteMcpServer> = Vec::new();
        for entry in &manifest.spec.mcp_servers {
            let server = crate::domain::RemoteMcpServer::new(
                &entry.name,
                &entry.url,
                entry.description.clone(),
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;
            if mcp_servers.iter().any(|known| known.name == server.name) {
                anyhow::bail!(
                    "mcp_servers: the name '{}' is registered twice",
                    server.name
                );
            }
            mcp_servers.push(server);
        }

        let security_contexts =
            crate::infrastructure::security_contexts::declared_security_contexts(
                &manifest.spec.security_contexts,
            )
            .map_err(|e| anyhow::anyhow!("security_contexts: {e}"))?;
        let apis = crate::infrastructure::declared_apis::declared_apis(&manifest.spec.apis)
            .map_err(|e| anyhow::anyhow!("apis: {e}"))?;

        let jwks_validator =
            std::sync::Arc::new(crate::infrastructure::jwks_validator::JwksValidator::new(
                manifest.spec.auth.operator_jwks_uri.clone(),
                manifest.spec.auth.jwks_cache_ttl_secs,
            ));

        let seal_jwt_jwks =
            std::sync::Arc::new(crate::infrastructure::jwks_validator::JwksValidator::new(
                manifest.spec.auth.seal_jwt_jwks_uri.trim().to_string(),
                manifest.spec.auth.jwks_cache_ttl_secs,
            ));

        let trusted_proxies = crate::domain::client_address::parse_trusted_proxies(
            &manifest.spec.network.trusted_proxies,
        )
        .map_err(|why| anyhow::anyhow!(why))?;

        Ok(Self {
            bind_addr: manifest.spec.network.bind_addr,
            grpc_bind_addr: manifest.spec.network.grpc_bind_addr,
            database_url: manifest.spec.database.url,
            jwks_validator,
            operator_jwt_issuer: manifest.spec.auth.operator_jwt_issuer,
            operator_jwt_audience: manifest.spec.auth.operator_jwt_audience,
            auth_disabled: manifest.spec.auth.disabled,
            operator_role_claim: manifest
                .spec
                .auth
                .operator_role_claim
                .clone()
                .unwrap_or_else(|| "aegis_role".to_string()),
            seal_jwt_audience: manifest.spec.auth.seal_jwt_audience,
            seal_jwt_jwks,
            seal_jwt_jwks_issuer: manifest.spec.auth.seal_jwt_jwks_issuer,
            operator_delegating_clients: manifest.spec.auth.operator_delegating_clients,
            openbao_addr: manifest
                .spec
                .credentials
                .openbao_addr
                .filter(|value| !value.trim().is_empty()),
            openbao_token: manifest
                .spec
                .credentials
                .openbao_token
                .filter(|value| !value.trim().is_empty()),
            openbao_kv_mount: manifest.spec.credentials.openbao_kv_mount,
            keycloak_token_exchange_url: manifest
                .spec
                .credentials
                .keycloak_token_exchange_url
                .filter(|value| !value.trim().is_empty()),
            keycloak_client_id: manifest
                .spec
                .credentials
                .keycloak_client_id
                .filter(|value| !value.trim().is_empty()),
            keycloak_client_secret: manifest
                .spec
                .credentials
                .keycloak_client_secret
                .filter(|value| !value.trim().is_empty()),
            semantic_judge_url: manifest
                .spec
                .cli
                .semantic_judge_url
                .filter(|value| !value.trim().is_empty()),
            ui_enabled: manifest.spec.ui.enabled,
            container_cli: resolved_cli,
            nfs_server_host: manifest.spec.cli.nfs_server_host,
            nfs_port: manifest.spec.cli.nfs_port,
            nfs_mount_port: manifest.spec.cli.nfs_mount_port,
            cli_egress_network: manifest
                .spec
                .cli
                .egress_network
                .filter(|value| !value.trim().is_empty()),
            cli_egress_internal_network: manifest
                .spec
                .cli
                .egress_internal_network
                .filter(|value| !value.trim().is_empty()),
            cli_egress_proxy_image: manifest
                .spec
                .cli
                .egress_proxy_image
                .filter(|value| !value.trim().is_empty()),
            orchestrator_url: manifest
                .spec
                .cli
                .orchestrator_url
                .filter(|value| !value.trim().is_empty()),
            seal_body_limit_bytes: manifest.spec.network.seal_body_limit_bytes,
            request_bodies: manifest.spec.request_bodies,
            trusted_proxies,
            grpc_tls: manifest.spec.network.grpc_tls,
            mcp_servers,
            security_contexts,
            apis,
        })
    }

    pub fn load_or_default() -> anyhow::Result<Self> {
        let manifest = SealGatewayConfigManifest::load_or_default()?;
        Self::from_manifest(manifest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The gateway does not start on a container CLI that cannot answer
    /// `--version` (ADR-082 section 2). `false` always exits with an error.
    #[test]
    fn a_broken_container_cli_stops_startup() {
        let mut manifest = SealGatewayConfigManifest::default();
        manifest.spec.cli.container_cli = Some("false".to_string());
        let error = GatewayConfig::from_manifest(manifest)
            .expect_err("the gateway started on a broken container CLI");
        assert!(
            error.to_string().contains("'false --version' exited"),
            "startup stopped for another reason: {error}"
        );
    }
}
