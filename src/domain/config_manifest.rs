use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealGatewayConfigManifest {
    #[serde(rename = "apiVersion")]
    pub api_version: String,
    pub kind: String,
    pub metadata: ConfigMetadata,
    pub spec: SealGatewayConfigSpec,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigMetadata {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub labels: Option<HashMap<String, String>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SealGatewayConfigSpec {
    #[serde(default)]
    pub network: GatewayNetworkConfig,
    #[serde(default)]
    pub database: GatewayDatabaseConfig,
    #[serde(default)]
    pub auth: GatewayAuthConfig,
    #[serde(default)]
    pub credentials: GatewayCredentialsConfig,
    #[serde(default)]
    pub cli: GatewayCliConfig,
    #[serde(default)]
    pub ui: GatewayUiConfig,
    /// Remote MCP servers, the gateway's third tool source (AEGIS ADR-132
    /// G1), registered as data.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mcp_servers: Vec<GatewayMcpServerConfig>,
    /// Global security contexts declared as data. The configuration owns
    /// them: they are upserted at startup, removed once no longer declared,
    /// and the management API cannot create or change one of their names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub security_contexts: Vec<GatewaySecurityContextConfig>,
}

/// One security context declared in the gateway's configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewaySecurityContextConfig {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub capabilities: Vec<crate::domain::Capability>,
    #[serde(default)]
    pub deny_list: Vec<String>,
    #[serde(default)]
    pub cli_egress: crate::domain::CliEgress,
}

/// One remote MCP server: its name (the prefix of its tools' names) and its
/// Streamable HTTP endpoint. It carries no credential: the acting user's own
/// comes on each call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayMcpServerConfig {
    pub name: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayNetworkConfig {
    #[serde(default = "default_bind_addr")]
    pub bind_addr: String,
    #[serde(default = "default_grpc_bind_addr")]
    pub grpc_bind_addr: String,
    /// The gRPC listener's certificate and key (AEGIS ADR-132 H8). When set,
    /// gRPC is served over TLS; when absent it is plaintext, and a call that
    /// carries a person's credential is refused there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc_tls: Option<GatewayGrpcTlsConfig>,
    /// The largest body a SEAL route (`/v1/invoke`, `/v1/seal/invoke`)
    /// reads, in bytes; a larger one is refused `413` before it is read
    /// whole. Default 8 MiB.
    #[serde(default = "default_seal_body_limit_bytes")]
    pub seal_body_limit_bytes: usize,
}

/// 8 MiB: room for a tool call's arguments, never the gateway's memory.
pub const DEFAULT_SEAL_BODY_LIMIT_BYTES: usize = 8 * 1024 * 1024;

fn default_seal_body_limit_bytes() -> usize {
    DEFAULT_SEAL_BODY_LIMIT_BYTES
}

/// PEM files, by path, for the gRPC listener's TLS identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayGrpcTlsConfig {
    pub cert_path: String,
    pub key_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayDatabaseConfig {
    #[serde(default = "default_database_url")]
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayAuthConfig {
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub operator_jwks_uri: String,
    #[serde(default = "default_jwks_cache_ttl_secs")]
    pub jwks_cache_ttl_secs: u64,
    /// The one issuer whose operator tokens are trusted, compared as an exact
    /// string. Required: the gateway refuses to start without it.
    #[serde(default)]
    pub operator_jwt_issuer: String,
    /// The audience an operator token must name, compared as an exact string.
    /// Required: the gateway refuses to start without it.
    #[serde(default)]
    pub operator_jwt_audience: String,
    #[serde(default)]
    pub seal_jwt_public_key_pem: String,
    /// The one issuer whose SEAL security tokens are trusted, compared as an
    /// exact string. Required: the gateway refuses to start without it.
    #[serde(default)]
    pub seal_jwt_issuer: String,
    /// The audience a SEAL security token must name, compared as an exact
    /// string. Required: the gateway refuses to start without it.
    #[serde(default)]
    pub seal_jwt_audience: String,
    /// The JWKS a SEAL security token carrying a `kid` is verified against:
    /// the orchestrator's published signing keys. With it, a token with a
    /// `kid` is checked against the JWKS key of that `kid` and
    /// [`Self::seal_jwt_jwks_issuer`]; a token without one against
    /// [`Self::seal_jwt_public_key_pem`] and [`Self::seal_jwt_issuer`], for
    /// the one roll in which the orchestrator moves to its JWKS. Blank: none.
    #[serde(default)]
    pub seal_jwt_jwks_uri: String,
    /// The issuer a SEAL security token verified against
    /// [`Self::seal_jwt_jwks_uri`] must name, compared as an exact string:
    /// the orchestrator's origin. Set exactly when the JWKS is.
    #[serde(default)]
    pub seal_jwt_jwks_issuer: String,
    /// Deployment-defined JWT claim name carrying the operator role (ADR-088 S6).
    /// Defaults to "aegis_role" if absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_role_claim: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayCredentialsConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub openbao_addr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub openbao_token: Option<String>,
    #[serde(default = "default_openbao_kv_mount")]
    pub openbao_kv_mount: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keycloak_token_exchange_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keycloak_client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keycloak_client_secret: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayCliConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_cli: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub semantic_judge_url: Option<String>,
    /// Base URL of the aegis-orchestrator REST API.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub orchestrator_url: Option<String>,
    #[serde(default = "default_nfs_server_host")]
    pub nfs_server_host: String,
    #[serde(default = "default_nfs_port")]
    pub nfs_port: u16,
    #[serde(default = "default_nfs_mount_port")]
    pub nfs_mount_port: u16,
    /// The container network a CLI tool that reaches the network runs on,
    /// under a security context whose `cli_egress` is `open` (ADR-167
    /// D11.3). Unset: such a tool is refused before it runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_network: Option<String>,
    /// The internal network (created `--internal --disable-dns`) a CLI tool
    /// that reaches the network is confined to, with its egress proxy
    /// (ADR-167 D11.8). Unset: such a tool is refused before it runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_internal_network: Option<String>,
    /// The image the per-call egress proxy runs from: this gateway's own
    /// image, run as `aegis-seal-gateway egress-proxy` (ADR-167 D11.8).
    /// Unset: a tool that reaches the network is refused before it runs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_proxy_image: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayUiConfig {
    #[serde(default = "default_ui_enabled")]
    pub enabled: bool,
}

impl Default for SealGatewayConfigManifest {
    fn default() -> Self {
        Self {
            api_version: "seal.100monkeys.ai/v1".to_string(),
            kind: "SealGatewayConfig".to_string(),
            metadata: ConfigMetadata {
                name: "aegis-seal-gateway".to_string(),
                version: Some("1.0.0".to_string()),
                labels: None,
            },
            spec: SealGatewayConfigSpec::default(),
        }
    }
}

impl Default for GatewayNetworkConfig {
    fn default() -> Self {
        Self {
            bind_addr: default_bind_addr(),
            grpc_bind_addr: default_grpc_bind_addr(),
            grpc_tls: None,
            seal_body_limit_bytes: default_seal_body_limit_bytes(),
        }
    }
}

impl Default for GatewayDatabaseConfig {
    fn default() -> Self {
        Self {
            url: default_database_url(),
        }
    }
}

impl Default for GatewayAuthConfig {
    fn default() -> Self {
        Self {
            disabled: false,
            operator_jwks_uri: String::new(),
            jwks_cache_ttl_secs: default_jwks_cache_ttl_secs(),
            operator_jwt_issuer: String::new(),
            operator_jwt_audience: String::new(),
            seal_jwt_public_key_pem: String::new(),
            seal_jwt_issuer: String::new(),
            seal_jwt_audience: String::new(),
            seal_jwt_jwks_uri: String::new(),
            seal_jwt_jwks_issuer: String::new(),
            operator_role_claim: None,
        }
    }
}

impl Default for GatewayCredentialsConfig {
    fn default() -> Self {
        Self {
            openbao_addr: None,
            openbao_token: None,
            openbao_kv_mount: default_openbao_kv_mount(),
            keycloak_token_exchange_url: None,
            keycloak_client_id: None,
            keycloak_client_secret: None,
        }
    }
}

impl Default for GatewayCliConfig {
    fn default() -> Self {
        Self {
            container_cli: None,
            semantic_judge_url: None,
            orchestrator_url: None,
            nfs_server_host: default_nfs_server_host(),
            nfs_port: default_nfs_port(),
            nfs_mount_port: default_nfs_mount_port(),
            egress_network: None,
            egress_internal_network: None,
            egress_proxy_image: None,
        }
    }
}

impl Default for GatewayUiConfig {
    fn default() -> Self {
        Self {
            enabled: default_ui_enabled(),
        }
    }
}

impl SealGatewayConfigManifest {
    pub fn from_yaml_file(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)?;
        let mut config: Self = serde_norway::from_str(&content)?;
        config.resolve_env_refs();
        Ok(config)
    }

    /// Resolve `"env:VAR_NAME"` references in string fields.
    ///
    /// Any config field whose YAML value starts with `env:` is treated as a
    /// reference to an environment variable.  If the variable is set and
    /// non-empty the field is substituted in-place; if it is unset or empty the
    /// field is cleared to `""` / `None`.  `apply_env_overrides` then runs
    /// immediately after and can still fill required fields in from the same
    /// env vars (e.g. `SEAL_GATEWAY_DB` sets `database.url` in both paths).
    ///
    /// This mirrors the `env:` interpolation pattern used by `aegis-config.yaml`.
    pub fn resolve_env_refs(&mut self) {
        resolve_env_string(&mut self.spec.network.bind_addr);
        resolve_env_string(&mut self.spec.network.grpc_bind_addr);
        if let Some(tls) = self.spec.network.grpc_tls.as_mut() {
            resolve_env_string(&mut tls.cert_path);
            resolve_env_string(&mut tls.key_path);
        }
        resolve_env_string(&mut self.spec.database.url);
        resolve_env_string(&mut self.spec.auth.operator_jwks_uri);
        resolve_env_string(&mut self.spec.auth.operator_jwt_issuer);
        resolve_env_string(&mut self.spec.auth.operator_jwt_audience);
        resolve_env_string(&mut self.spec.auth.seal_jwt_public_key_pem);
        resolve_env_string(&mut self.spec.auth.seal_jwt_issuer);
        resolve_env_string(&mut self.spec.auth.seal_jwt_audience);
        resolve_env_string(&mut self.spec.auth.seal_jwt_jwks_uri);
        resolve_env_string(&mut self.spec.auth.seal_jwt_jwks_issuer);
        resolve_env_option(&mut self.spec.credentials.openbao_addr);
        resolve_env_option(&mut self.spec.credentials.openbao_token);
        resolve_env_string(&mut self.spec.credentials.openbao_kv_mount);
        resolve_env_option(&mut self.spec.credentials.keycloak_token_exchange_url);
        resolve_env_option(&mut self.spec.credentials.keycloak_client_id);
        resolve_env_option(&mut self.spec.credentials.keycloak_client_secret);
        resolve_env_option(&mut self.spec.cli.container_cli);
        resolve_env_option(&mut self.spec.cli.semantic_judge_url);
        resolve_env_option(&mut self.spec.cli.orchestrator_url);
        resolve_env_string(&mut self.spec.cli.nfs_server_host);
        for server in &mut self.spec.mcp_servers {
            resolve_env_string(&mut server.url);
        }
    }

    pub fn discover_config() -> Option<PathBuf> {
        if let Ok(path) = std::env::var("SEAL_GATEWAY_CONFIG_PATH") {
            let path = PathBuf::from(path);
            if path.exists() {
                return Some(path);
            }
        }

        let cwd = PathBuf::from("./seal-gateway-config.yaml");
        if cwd.exists() {
            return Some(cwd);
        }

        if let Some(home) = dirs::home_dir() {
            let user_config = home.join(".aegis").join("seal-gateway-config.yaml");
            if user_config.exists() {
                return Some(user_config);
            }
        }

        #[cfg(unix)]
        let system_config = PathBuf::from("/etc/aegis/seal-gateway-config.yaml");
        #[cfg(windows)]
        let system_config = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("Aegis")
            .join("seal-gateway-config.yaml");

        if system_config.exists() {
            return Some(system_config);
        }

        None
    }

    pub fn load_or_default() -> anyhow::Result<Self> {
        let mut manifest = if let Some(path) = Self::discover_config() {
            tracing::info!("Loading SEAL gateway config from {:?}", path);
            Self::from_yaml_file(path)?
        } else {
            tracing::warn!("No seal-gateway-config.yaml found; using defaults");
            Self::default()
        };
        manifest.apply_env_overrides();
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn apply_env_overrides(&mut self) {
        if let Ok(value) = std::env::var("SEAL_GATEWAY_BIND") {
            if !value.trim().is_empty() {
                self.spec.network.bind_addr = value;
            }
        }
        if let Ok(value) = std::env::var("SEAL_GATEWAY_GRPC_BIND") {
            if !value.trim().is_empty() {
                self.spec.network.grpc_bind_addr = value;
            }
        }
        if let Ok(value) = std::env::var("SEAL_GATEWAY_SEAL_BODY_LIMIT_BYTES") {
            if let Ok(limit) = value.trim().parse::<usize>() {
                self.spec.network.seal_body_limit_bytes = limit;
            }
        }
        if let Ok(value) = std::env::var("SEAL_GATEWAY_DB") {
            if !value.trim().is_empty() {
                self.spec.database.url = value;
            }
        }
        if let Ok(value) = std::env::var("SEAL_GATEWAY_AUTH_DISABLED") {
            self.spec.auth.disabled = value.eq_ignore_ascii_case("true");
        }
        if let Ok(v) = std::env::var("SEAL_GATEWAY_OPERATOR_JWKS_URI") {
            self.spec.auth.operator_jwks_uri = v;
        }
        if let Ok(v) = std::env::var("SEAL_GATEWAY_JWKS_CACHE_TTL_SECS") {
            if let Ok(n) = v.parse::<u64>() {
                self.spec.auth.jwks_cache_ttl_secs = n;
            }
        }
        if let Ok(value) = std::env::var("SEAL_GATEWAY_OPERATOR_JWT_ISSUER") {
            if !value.trim().is_empty() {
                self.spec.auth.operator_jwt_issuer = value;
            }
        }
        if let Ok(value) = std::env::var("SEAL_GATEWAY_OPERATOR_ROLE_CLAIM") {
            if !value.trim().is_empty() {
                self.spec.auth.operator_role_claim = Some(value);
            }
        }
        if let Ok(value) = std::env::var("SEAL_GATEWAY_OPERATOR_JWT_AUDIENCE") {
            if !value.trim().is_empty() {
                self.spec.auth.operator_jwt_audience = value;
            }
        }
        if let Ok(value) = std::env::var("SEAL_GATEWAY_SEAL_JWT_PUBLIC_KEY_PEM") {
            self.spec.auth.seal_jwt_public_key_pem = value;
        }
        if let Ok(value) = std::env::var("SEAL_GATEWAY_SEAL_JWT_ISSUER") {
            if !value.trim().is_empty() {
                self.spec.auth.seal_jwt_issuer = value;
            }
        }
        if let Ok(value) = std::env::var("SEAL_GATEWAY_SEAL_JWT_AUDIENCE") {
            if !value.trim().is_empty() {
                self.spec.auth.seal_jwt_audience = value;
            }
        }
        if let Ok(value) = std::env::var("SEAL_GATEWAY_SEAL_JWT_JWKS_URI") {
            if !value.trim().is_empty() {
                self.spec.auth.seal_jwt_jwks_uri = value;
            }
        }
        if let Ok(value) = std::env::var("SEAL_GATEWAY_SEAL_JWT_JWKS_ISSUER") {
            if !value.trim().is_empty() {
                self.spec.auth.seal_jwt_jwks_issuer = value;
            }
        }
        if let Ok(value) = std::env::var("SEAL_GATEWAY_OPENBAO_ADDR") {
            self.spec.credentials.openbao_addr = Some(value);
        }
        if let Ok(value) = std::env::var("SEAL_GATEWAY_OPENBAO_TOKEN") {
            self.spec.credentials.openbao_token = Some(value);
        }
        if let Ok(value) = std::env::var("SEAL_GATEWAY_OPENBAO_KV_MOUNT") {
            if !value.trim().is_empty() {
                self.spec.credentials.openbao_kv_mount = value;
            }
        }
        if let Ok(value) = std::env::var("SEAL_GATEWAY_KEYCLOAK_TOKEN_EXCHANGE_URL") {
            self.spec.credentials.keycloak_token_exchange_url = Some(value);
        }
        if let Ok(value) = std::env::var("SEAL_GATEWAY_KEYCLOAK_CLIENT_ID") {
            self.spec.credentials.keycloak_client_id = Some(value);
        }
        if let Ok(value) = std::env::var("SEAL_GATEWAY_KEYCLOAK_CLIENT_SECRET") {
            self.spec.credentials.keycloak_client_secret = Some(value);
        }
        if let Ok(value) = std::env::var("SEAL_GATEWAY_CONTAINER_CLI") {
            if !value.trim().is_empty() {
                self.spec.cli.container_cli = Some(value);
            }
        }
        if let Ok(value) = std::env::var("SEAL_GATEWAY_SEMANTIC_JUDGE_URL") {
            self.spec.cli.semantic_judge_url = Some(value);
        }
        if let Ok(value) = std::env::var("SEAL_GATEWAY_ORCHESTRATOR_URL") {
            if !value.trim().is_empty() {
                self.spec.cli.orchestrator_url = Some(value);
            }
        }
        if let Ok(value) = std::env::var("SEAL_GATEWAY_NFS_HOST") {
            if !value.trim().is_empty() {
                self.spec.cli.nfs_server_host = value;
            }
        }
        if let Ok(value) = std::env::var("SEAL_GATEWAY_NFS_PORT") {
            if let Ok(parsed) = value.parse::<u16>() {
                self.spec.cli.nfs_port = parsed;
            }
        }
        if let Ok(value) = std::env::var("SEAL_GATEWAY_NFS_MOUNT_PORT") {
            if let Ok(parsed) = value.parse::<u16>() {
                self.spec.cli.nfs_mount_port = parsed;
            }
        }
        if let Ok(value) = std::env::var("SEAL_GATEWAY_CLI_EGRESS_NETWORK") {
            self.spec.cli.egress_network = Some(value);
        }
        if let Ok(value) = std::env::var("SEAL_GATEWAY_CLI_EGRESS_INTERNAL_NETWORK") {
            self.spec.cli.egress_internal_network = Some(value);
        }
        if let Ok(value) = std::env::var("SEAL_GATEWAY_CLI_EGRESS_PROXY_IMAGE") {
            self.spec.cli.egress_proxy_image = Some(value);
        }
        if let Ok(value) = std::env::var("SEAL_GATEWAY_UI_ENABLED") {
            self.spec.ui.enabled = !value.eq_ignore_ascii_case("false");
        }
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.api_version != "seal.100monkeys.ai/v1" {
            anyhow::bail!(
                "Invalid apiVersion: '{}'. Must be 'seal.100monkeys.ai/v1'",
                self.api_version
            );
        }
        if self.kind != "SealGatewayConfig" {
            anyhow::bail!("Invalid kind: '{}'. Must be 'SealGatewayConfig'", self.kind);
        }
        if self.metadata.name.trim().is_empty() {
            anyhow::bail!("metadata.name cannot be empty");
        }
        if self.spec.network.bind_addr.trim().is_empty() {
            anyhow::bail!("spec.network.bind_addr cannot be empty");
        }
        if self.spec.network.grpc_bind_addr.trim().is_empty() {
            anyhow::bail!("spec.network.grpc_bind_addr cannot be empty");
        }
        if self.spec.network.seal_body_limit_bytes == 0 {
            anyhow::bail!("spec.network.seal_body_limit_bytes must be greater than 0");
        }
        if self.spec.database.url.trim().is_empty() {
            anyhow::bail!("spec.database.url cannot be empty");
        }
        if self.spec.auth.disabled && !cfg!(feature = "dev-auth-disabled") {
            anyhow::bail!(
                "spec.auth.disabled (SEAL_GATEWAY_AUTH_DISABLED) would let anyone call every operator route; only a development build, with the cargo feature dev-auth-disabled, may start with authentication off"
            );
        }
        if !self.spec.auth.disabled && self.spec.auth.operator_jwks_uri.trim().is_empty() {
            anyhow::bail!("spec.auth.operator_jwks_uri is required when auth is enabled");
        }
        // Fail closed: a path with no trusted issuer or no accepted audience
        // would have nothing to compare a token's `iss` or `aud` against.
        let auth = &self.spec.auth;
        for (key, env, value) in [
            (
                "operator_jwt_issuer",
                "SEAL_GATEWAY_OPERATOR_JWT_ISSUER",
                &auth.operator_jwt_issuer,
            ),
            (
                "operator_jwt_audience",
                "SEAL_GATEWAY_OPERATOR_JWT_AUDIENCE",
                &auth.operator_jwt_audience,
            ),
            (
                "seal_jwt_issuer",
                "SEAL_GATEWAY_SEAL_JWT_ISSUER",
                &auth.seal_jwt_issuer,
            ),
            (
                "seal_jwt_audience",
                "SEAL_GATEWAY_SEAL_JWT_AUDIENCE",
                &auth.seal_jwt_audience,
            ),
        ] {
            if value.trim().is_empty() {
                anyhow::bail!(
                    "spec.auth.{key} (or {env}) is required: the gateway accepts a token only when its claim matches this value exactly"
                );
            }
        }
        match (
            auth.seal_jwt_jwks_uri.trim().is_empty(),
            auth.seal_jwt_jwks_issuer.trim().is_empty(),
        ) {
            (false, true) => anyhow::bail!(
                "spec.auth.seal_jwt_jwks_uri is set without spec.auth.seal_jwt_jwks_issuer (or SEAL_GATEWAY_SEAL_JWT_JWKS_ISSUER): a token verified against the JWKS would have no issuer to name"
            ),
            (true, false) => anyhow::bail!(
                "spec.auth.seal_jwt_jwks_issuer is set without spec.auth.seal_jwt_jwks_uri (or SEAL_GATEWAY_SEAL_JWT_JWKS_URI): there is no JWKS to verify its tokens against"
            ),
            _ => {}
        }
        Ok(())
    }
}

fn default_bind_addr() -> String {
    "0.0.0.0:8089".to_string()
}
fn default_grpc_bind_addr() -> String {
    "0.0.0.0:50055".to_string()
}
fn default_database_url() -> String {
    "sqlite://gateway.db".to_string()
}
fn default_jwks_cache_ttl_secs() -> u64 {
    300
}
fn default_openbao_kv_mount() -> String {
    "secret".to_string()
}
fn default_nfs_server_host() -> String {
    "127.0.0.1".to_string()
}
fn default_nfs_port() -> u16 {
    2049
}
fn default_nfs_mount_port() -> u16 {
    20048
}
fn default_ui_enabled() -> bool {
    true
}

/// Resolve an `"env:VAR_NAME"` reference inline, modifying `s` in place.
///
/// - If `s` starts with `"env:"` and the variable is set and non-empty: substitute.
/// - If `s` starts with `"env:"` and the variable is unset/empty: clear to `""`
///   so that `apply_env_overrides` (which runs after) can still fill it in from
///   the same variable, and so `validate()` catches genuinely missing required
///   fields with a useful error message.
/// - If `s` does not start with `"env:"`: leave unchanged.
///
/// This mirrors the `env:` interpolation pattern used by `aegis-config.yaml`.
fn resolve_env_string(s: &mut String) {
    if let Some(var_name) = s.strip_prefix("env:") {
        match std::env::var(var_name) {
            Ok(value) if !value.trim().is_empty() => *s = value,
            _ => s.clear(),
        }
    }
}

/// Same as `resolve_env_string` but for `Option<String>` fields.
/// A YAML `"env:VAR_NAME"` value becomes `Some(resolved)` when the variable is
/// set, or `None` when the variable is unset/empty.
fn resolve_env_option(opt: &mut Option<String>) {
    if let Some(s) = opt.as_deref() {
        if let Some(var_name) = s.strip_prefix("env:") {
            match std::env::var(var_name) {
                Ok(value) if !value.trim().is_empty() => *opt = Some(value),
                _ => *opt = None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_manifest_headers() {
        let mut manifest = SealGatewayConfigManifest::default();
        manifest.api_version = "invalid/v1".to_string();
        assert!(manifest.validate().is_err());
    }

    #[test]
    fn declares_security_contexts_as_data() {
        let yaml = r#"
apiVersion: seal.100monkeys.ai/v1
kind: SealGatewayConfig
metadata:
  name: test-gateway
spec:
  security_contexts:
    - name: pages-deploy
      description: "A run that deploys a static site"
      capabilities:
        - tool_pattern: wrangler-pages-deploy
      cli_egress:
        mode: open
"#;
        let manifest: SealGatewayConfigManifest = serde_norway::from_str(yaml).expect("parses");
        let declared = &manifest.spec.security_contexts;
        assert_eq!(declared.len(), 1);
        assert_eq!(declared[0].name, "pages-deploy");
        assert_eq!(
            declared[0].capabilities[0].tool_pattern,
            "wrangler-pages-deploy"
        );
        assert!(declared[0].deny_list.is_empty());
        assert_eq!(
            declared[0].cli_egress.mode,
            crate::domain::CliEgressMode::Open
        );
    }

    #[test]
    fn parses_yaml_manifest() {
        let yaml = r#"
apiVersion: seal.100monkeys.ai/v1
kind: SealGatewayConfig
metadata:
  name: test-gateway
spec:
  network:
    bind_addr: 127.0.0.1:8089
    grpc_bind_addr: 127.0.0.1:50055
  database:
    url: sqlite://gateway.db
  auth:
    disabled: true
    operator_jwks_uri: "https://auth.example.com/realms/aegis/protocol/openid-connect/certs"
    operator_jwt_issuer: issuer
    operator_jwt_audience: audience
    seal_jwt_public_key_pem: ""
    seal_jwt_issuer: seal-issuer
    seal_jwt_audience: seal-audience
  credentials:
    openbao_kv_mount: secret
  cli:
    nfs_server_host: 127.0.0.1
    nfs_port: 2049
    nfs_mount_port: 20048
  ui:
    enabled: true
"#;
        let manifest: SealGatewayConfigManifest =
            serde_norway::from_str(yaml).expect("parse manifest");
        assert_eq!(manifest.kind, "SealGatewayConfig");
        assert_eq!(manifest.metadata.name, "test-gateway");
    }

    /// **A gateway refuses to start with operator authentication off**,
    /// unless it was built for development with the `dev-auth-disabled`
    /// feature. With `spec.auth.disabled` (or `SEAL_GATEWAY_AUTH_DISABLED`)
    /// every operator route answered anyone, as an anonymous caller with no
    /// tenant; one stray environment variable in production did that.
    #[cfg(not(feature = "dev-auth-disabled"))]
    #[test]
    fn refuses_to_start_with_authentication_off_outside_a_development_build() {
        let mut manifest = manifest_without("none");
        assert!(manifest.validate().is_ok(), "authentication on must start");
        manifest.spec.auth.disabled = true;
        let refused = manifest
            .validate()
            .expect_err("a production build started with authentication off");
        assert!(
            refused.to_string().contains("dev-auth-disabled"),
            "the refusal names how to turn authentication off for development: {refused}"
        );
    }

    /// JWKS step 3: a SEAL security token is verified against the
    /// orchestrator's JWKS alone, so its URI and the issuer its tokens name
    /// are required, beside each path's audience and the operator issuer.
    const TOKEN_CLAIM_KEYS: [&str; 5] = [
        "operator_jwt_issuer",
        "operator_jwt_audience",
        "seal_jwt_jwks_uri",
        "seal_jwt_jwks_issuer",
        "seal_jwt_audience",
    ];

    /// A manifest with operator authentication on and every token claim key
    /// set, except `omit`.
    fn manifest_without(omit: &str) -> SealGatewayConfigManifest {
        let mut auth = String::from(
            "    disabled: false\n    operator_jwks_uri: \"https://auth.example.test/realms/aegis-system/protocol/openid-connect/certs\"\n",
        );
        for key in TOKEN_CLAIM_KEYS {
            if key != omit {
                auth.push_str(&format!("    {key}: \"value-for-{key}\"\n"));
            }
        }
        let yaml = format!(
            "apiVersion: seal.100monkeys.ai/v1\nkind: SealGatewayConfig\nmetadata:\n  name: test-gateway\nspec:\n  auth:\n{auth}"
        );
        serde_norway::from_str(&yaml).expect("parse manifest")
    }

    // Security audit 005, fail closed on configuration: a gateway that has not
    // been told which issuer it trusts and which audience it accepts, on either
    // path, refuses to start instead of starting with that check off.
    #[test]
    fn refuses_to_start_without_a_trusted_issuer_or_accepted_audience() {
        assert!(
            manifest_without("none").validate().is_ok(),
            "a manifest with every key set must start"
        );
        let mut started_anyway = Vec::new();
        for key in TOKEN_CLAIM_KEYS {
            match manifest_without(key).validate() {
                Ok(()) => started_anyway.push(key),
                Err(error) => assert!(
                    error.to_string().contains(&format!("spec.auth.{key}")),
                    "the refusal must name the missing key {key}: {error}"
                ),
            }
        }
        assert!(
            started_anyway.is_empty(),
            "the gateway starts with no value for {started_anyway:?}"
        );
    }

    #[test]
    fn reads_remote_mcp_servers() {
        let yaml = "apiVersion: seal.100monkeys.ai/v1\nkind: SealGatewayConfig\nmetadata:\n  name: g\nspec:\n  mcp_servers:\n    - name: notes\n      url: https://mcp.example.test/api/mcp\n      description: A notes server\n";
        let manifest: SealGatewayConfigManifest =
            serde_norway::from_str(yaml).expect("parse manifest");
        assert_eq!(
            manifest.spec.mcp_servers,
            vec![GatewayMcpServerConfig {
                name: "notes".to_string(),
                url: "https://mcp.example.test/api/mcp".to_string(),
                description: Some("A notes server".to_string()),
            }]
        );
    }

    #[test]
    fn reads_the_grpc_listeners_tls_paths() {
        let yaml = "apiVersion: seal.100monkeys.ai/v1\nkind: SealGatewayConfig\nmetadata:\n  name: g\nspec:\n  network:\n    grpc_tls:\n      cert_path: /etc/aegis/tls/seal-gateway.crt\n      key_path: env:GW_TEST_GRPC_TLS_KEY_PATH\n";
        let mut manifest: SealGatewayConfigManifest =
            serde_norway::from_str(yaml).expect("parse manifest");
        std::env::set_var(
            "GW_TEST_GRPC_TLS_KEY_PATH",
            "/etc/aegis/tls/seal-gateway.key",
        );
        manifest.resolve_env_refs();
        assert_eq!(
            manifest.spec.network.grpc_tls,
            Some(GatewayGrpcTlsConfig {
                cert_path: "/etc/aegis/tls/seal-gateway.crt".to_string(),
                key_path: "/etc/aegis/tls/seal-gateway.key".to_string(),
            })
        );
        let plain: SealGatewayConfigManifest = serde_norway::from_str(
            "apiVersion: seal.100monkeys.ai/v1\nkind: SealGatewayConfig\nmetadata:\n  name: g\nspec: {}\n",
        )
        .expect("parse manifest");
        assert_eq!(plain.spec.network.grpc_tls, None);
    }

    #[test]
    fn refuses_to_start_with_a_blank_trusted_issuer() {
        let mut manifest = manifest_without("none");
        manifest.spec.auth.seal_jwt_issuer = "   ".to_string();
        assert!(manifest.validate().is_err());
    }

    /// The SEAL JWKS and the issuer its tokens name come together: a JWKS
    /// with no issuer would have nothing to compare `iss` against, an
    /// issuer with no JWKS no key to verify against.
    #[test]
    fn the_seal_jwks_and_its_issuer_are_set_together() {
        let mut manifest = manifest_without("none");
        assert!(
            manifest.validate().is_ok(),
            "neither set is the pinned PEM alone"
        );
        manifest.spec.auth.seal_jwt_jwks_uri =
            "https://aegis.example.test/.well-known/jwks.json".to_string();
        let refusal = manifest
            .validate()
            .expect_err("a SEAL JWKS with no issuer started");
        assert!(
            refusal.to_string().contains("seal_jwt_jwks_issuer"),
            "{refusal}"
        );
        manifest.spec.auth.seal_jwt_jwks_issuer = "https://aegis.example.test".to_string();
        assert!(manifest.validate().is_ok(), "the JWKS with its issuer");
        manifest.spec.auth.seal_jwt_jwks_uri = "  ".to_string();
        let refusal = manifest
            .validate()
            .expect_err("a SEAL JWKS issuer with no JWKS started");
        assert!(
            refusal.to_string().contains("seal_jwt_jwks_uri"),
            "{refusal}"
        );
    }
}
