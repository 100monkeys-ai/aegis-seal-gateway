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
    /// How the bodies of HTTP requests arrive. Absent: its defaults.
    #[serde(default)]
    pub request_bodies: RequestBodyLimits,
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
    /// The one private platform server (AEGIS ADR-132, DEC-132 clause 13).
    /// A list so that a second entry is refused by name; it holds at most one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub private_mcp_servers: Vec<GatewayPrivateMcpServerConfig>,
    /// Global security contexts declared as data. The configuration owns
    /// them: they are upserted at startup, removed once no longer declared,
    /// and the management API cannot create or change one of their names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub security_contexts: Vec<GatewaySecurityContextConfig>,
    /// REST APIs stored for everybody, which a provider registration of the
    /// platform names by id (AEGIS ADR-157, Update of 2026-12-30, R9).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub apis: Vec<GatewayApiConfig>,
}

/// One REST API declared in the gateway's configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayApiConfig {
    /// It stands for one text: what changes gets a new id and a new name.
    pub id: uuid::Uuid,
    pub name: String,
    /// Its https address.
    pub base_url: String,
    /// As `POST /v1/specs` takes it: `{ UserBound: { provider: NAME } }`.
    pub credential_path: serde_json::Value,
    /// The file with its OpenAPI text, JSON or YAML, which holds only the
    /// operations in use. A relative path starts at the configuration's folder.
    pub openapi: String,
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

/// The private platform server's entry. No value here is read from the
/// environment, and an unknown field is refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayPrivateMcpServerConfig {
    pub name: String,
    /// `https://<name>:<port>/<path>`.
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The one address the name may resolve to.
    pub address: String,
    /// The PEM file of the CA its certificate must verify against.
    pub ca_path: String,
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
    /// The peers whose `CF-Connecting-IP` names the client: our own proxy, as
    /// an address or a CIDR block. Any other peer counts by its own address.
    /// Default: none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusted_proxies: Vec<String>,
}

/// `spec.request_bodies`: how the bodies of HTTP requests arrive, as in the
/// orchestrator's configuration. The gateway has fewer places: with the
/// largest bodies ([`DEFAULT_SEAL_BODY_LIMIT_BYTES`]) in all of them, they
/// hold 256 MiB.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RequestBodyLimits {
    /// The most a body may have without a place. Default 65536.
    pub without_place_bytes: u64,
    /// Places for larger bodies from outside while they arrive. Default 16.
    pub places_outside: usize,
    /// Places for larger bodies from private addresses, our own services
    /// among them. Default 16.
    pub places_inside: usize,
    /// Of `places_outside`, the most one address has at a time. Default 4.
    pub places_per_address: usize,
    /// Of `places_inside`, the most one address has at a time. Default 8.
    pub places_per_inside_address: usize,
    /// How long a body waits for a place before it is refused. Default 5.
    pub place_wait_secs: u64,
    /// How long a body may take to arrive, the wait not counted. Default 60.
    pub complete_within_secs: u64,
}

impl Default for RequestBodyLimits {
    fn default() -> Self {
        Self {
            without_place_bytes: 64 * 1024,
            places_outside: 16,
            places_inside: 16,
            places_per_address: 4,
            places_per_inside_address: 8,
            place_wait_secs: 5,
            complete_within_secs: 60,
        }
    }
}

impl RequestBodyLimits {
    pub fn validate(&self) -> anyhow::Result<()> {
        for (name, for_one, places) in [
            (
                "places_per_address",
                self.places_per_address,
                self.places_outside,
            ),
            (
                "places_per_inside_address",
                self.places_per_inside_address,
                self.places_inside,
            ),
        ] {
            if !(1..=places).contains(&for_one) {
                anyhow::bail!(
                    "spec.request_bodies.{name} must be between 1 and the {places} places there are, got {for_one}"
                );
            }
        }
        if !(1..=600).contains(&self.complete_within_secs) {
            anyhow::bail!(
                "spec.request_bodies.complete_within_secs must be between 1 and 600, got {}",
                self.complete_within_secs
            );
        }
        if self.place_wait_secs > 60 {
            anyhow::bail!(
                "spec.request_bodies.place_wait_secs must be at most 60, got {}",
                self.place_wait_secs
            );
        }
        Ok(())
    }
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
    /// The audience a SEAL security token must name, compared as an exact
    /// string. Required: the gateway refuses to start without it.
    #[serde(default)]
    pub seal_jwt_audience: String,
    /// The orchestrator's published SEAL signing keys. A SEAL security token
    /// is verified against the key its `kid` names here, and a token without
    /// a `kid` is refused. Required: the gateway refuses to start without it.
    #[serde(default)]
    pub seal_jwt_jwks_uri: String,
    /// The issuer a SEAL security token verified against
    /// [`Self::seal_jwt_jwks_uri`] must name, compared as an exact string:
    /// the orchestrator's origin. Required: the gateway refuses to start
    /// without it.
    #[serde(default)]
    pub seal_jwt_jwks_issuer: String,
    /// Deployment-defined JWT claim name carrying the operator role (ADR-088 S6).
    /// Defaults to "aegis_role" if absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_role_claim: Option<String>,
    /// The operator clients, by their token's `azp`, whose service account
    /// may act for the tenant a request names (ADR-100 delegation). Any
    /// other service account acts for its own tenant only (aegis-architecture
    /// ITEM-56, until ADR-167 D3's act token replaces the plain tenant field).
    /// Default: the orchestrator's client, `aegis-orchestrator`.
    #[serde(default = "default_operator_delegating_clients")]
    pub operator_delegating_clients: Vec<String>,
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
            trusted_proxies: Vec::new(),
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
            seal_jwt_audience: String::new(),
            seal_jwt_jwks_uri: String::new(),
            seal_jwt_jwks_issuer: String::new(),
            operator_role_claim: None,
            operator_delegating_clients: default_operator_delegating_clients(),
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
    /// Reads the manifest at `path`. An error names the file and, when it does
    /// not parse, the line and column; the YAML reader's own text is left out,
    /// because it can quote the file's values.
    pub fn from_yaml_file(path: impl AsRef<Path>) -> anyhow::Result<Self> {
        let path = path.as_ref();
        let content = std::fs::read_to_string(path).map_err(|error| {
            anyhow::anyhow!(
                "the configuration file {} cannot be read: {error}",
                path.display()
            )
        })?;
        let mut config: Self = serde_norway::from_str(&content).map_err(|error| {
            let place = error
                .location()
                .map(|at| format!(" at line {}, column {}", at.line(), at.column()))
                .unwrap_or_default();
            anyhow::anyhow!(
                "the configuration file {} is not a valid gateway configuration{place}",
                path.display()
            )
        })?;
        config.resolve_env_refs();
        let folder = path.parent().unwrap_or(Path::new(""));
        for api in &mut config.spec.apis {
            // An absolute path stays as it is.
            api.openapi = folder.join(&api.openapi).to_string_lossy().into_owned();
        }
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

    /// The manifest file to load, or `None` when there is none.
    ///
    /// A file named by `SEAL_GATEWAY_CONFIG_PATH` is the only one considered:
    /// when it cannot be read, that is an error, and no other place is
    /// searched. Unset or blank, the usual places are searched in order.
    pub fn discover_config() -> anyhow::Result<Option<PathBuf>> {
        if let Some(path) = std::env::var_os("SEAL_GATEWAY_CONFIG_PATH") {
            if !path.to_string_lossy().trim().is_empty() {
                let path = PathBuf::from(path);
                ensure_readable_file(&path).map_err(|error| {
                    anyhow::anyhow!(
                        "SEAL_GATEWAY_CONFIG_PATH names {}, which cannot be read as a file: {error}",
                        path.display()
                    )
                })?;
                return Ok(Some(path));
            }
        }

        let cwd = PathBuf::from("./seal-gateway-config.yaml");
        if cwd.exists() {
            return Ok(Some(cwd));
        }

        if let Some(home) = dirs::home_dir() {
            let user_config = home.join(".aegis").join("seal-gateway-config.yaml");
            if user_config.exists() {
                return Ok(Some(user_config));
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
            return Ok(Some(system_config));
        }

        Ok(None)
    }

    pub fn load_or_default() -> anyhow::Result<Self> {
        let mut manifest = if let Some(path) = Self::discover_config()? {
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
        if let Ok(value) = std::env::var("SEAL_GATEWAY_TRUSTED_PROXIES") {
            if !value.trim().is_empty() {
                self.spec.network.trusted_proxies = value
                    .split(',')
                    .map(|proxy| proxy.trim().to_string())
                    .collect();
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
        // `SEAL_GATEWAY_CONTAINER_CLI` is read in `resolve_container_cli`,
        // after the file's value.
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
        crate::domain::client_address::parse_trusted_proxies(&self.spec.network.trusted_proxies)
            .map_err(|why| anyhow::anyhow!(why))?;
        self.spec.request_bodies.validate()?;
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
                "seal_jwt_jwks_uri",
                "SEAL_GATEWAY_SEAL_JWT_JWKS_URI",
                &auth.seal_jwt_jwks_uri,
            ),
            (
                "seal_jwt_jwks_issuer",
                "SEAL_GATEWAY_SEAL_JWT_JWKS_ISSUER",
                &auth.seal_jwt_jwks_issuer,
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
        Ok(())
    }
}

/// Opens `path` for reading and checks that it is no folder, which some
/// systems open without an error.
fn ensure_readable_file(path: &Path) -> std::io::Result<()> {
    if std::fs::File::open(path)?.metadata()?.is_dir() {
        return Err(std::io::Error::other("it is a folder"));
    }
    Ok(())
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
fn default_operator_delegating_clients() -> Vec<String> {
    vec!["aegis-orchestrator".to_string()]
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
        let manifest = SealGatewayConfigManifest {
            api_version: "invalid/v1".to_string(),
            ..Default::default()
        };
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
    seal_jwt_jwks_uri: "https://aegis.example.com/v1/seal/jwks"
    seal_jwt_jwks_issuer: "https://aegis.example.com"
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

    /// The file `SEAL_GATEWAY_CONFIG_PATH` names is the one loaded, or the
    /// gateway does not start. One test holds every case, because they share
    /// the variable. The working directory of a test is this crate's root,
    /// which has a `seal-gateway-config.yaml` of its own to fall back on.
    #[test]
    fn the_file_the_variable_names_is_loaded_or_the_start_is_refused() {
        const VARIABLE: &str = "SEAL_GATEWAY_CONFIG_PATH";
        let folder =
            std::env::temp_dir().join(format!("seal-gateway-named-config-{}", std::process::id()));
        std::fs::create_dir_all(&folder).expect("a folder for the test");

        let named = folder.join("named.yaml");
        let mut manifest = manifest_without("none");
        manifest.metadata.name = "named-by-the-variable".to_string();
        std::fs::write(
            &named,
            serde_norway::to_string(&manifest).expect("write the manifest as YAML"),
        )
        .expect("write the named file");
        std::env::set_var(VARIABLE, &named);
        let loaded = SealGatewayConfigManifest::load_or_default().expect("the named file loads");
        assert_eq!(loaded.metadata.name, "named-by-the-variable");

        // No file there, and a folder where a file should be.
        for path in [folder.join("none.yaml"), folder.clone()] {
            std::env::set_var(VARIABLE, &path);
            let refused = match SealGatewayConfigManifest::load_or_default() {
                Ok(other) => panic!("started on another file: {}", other.metadata.name),
                Err(error) => format!("{error:#}"),
            };
            assert!(
                refused.contains(VARIABLE) && refused.contains(&path.display().to_string()),
                "the refusal names the variable and the path: {refused}"
            );
        }

        // Blank counts as unset, as for the gateway's other variables.
        let outcome = || match SealGatewayConfigManifest::load_or_default() {
            Ok(loaded) => loaded.metadata.name,
            Err(error) => error.to_string(),
        };
        std::env::set_var(VARIABLE, " ");
        let blank = outcome();
        std::env::remove_var(VARIABLE);
        assert_eq!(blank, outcome());

        std::fs::remove_dir_all(&folder).expect("remove the test's folder");
    }

    /// The refusal says which file and where in it, in the gateway's own words.
    #[test]
    fn a_file_that_does_not_parse_is_refused_by_its_path_and_the_place_in_it() {
        const VALUE: &str = "marked-value";
        let folder =
            std::env::temp_dir().join(format!("seal-gateway-parse-place-{}", std::process::id()));
        std::fs::create_dir_all(&folder).expect("a folder for the test");
        let path = folder.join("wrong-type.yaml");
        std::fs::write(
            &path,
            format!(
                "apiVersion: seal.100monkeys.ai/v1\nkind: SealGatewayConfig\nmetadata:\n  name: g\nspec:\n  auth:\n    jwks_cache_ttl_secs: {VALUE}\n"
            ),
        )
        .expect("write the file");

        let error = SealGatewayConfigManifest::from_yaml_file(&path)
            .expect_err("a text where a number belongs is refused");
        // `main` returns the error, which prints it with `{:?}`.
        for refused in [format!("{error:#}"), format!("{error:?}")] {
            assert!(refused.contains(&path.display().to_string()), "{refused}");
            assert!(refused.contains("line 7, column 26"), "{refused}");
            assert!(!refused.contains(VALUE), "{refused}");
        }

        std::fs::remove_dir_all(&folder).expect("remove the test's folder");
    }

    #[test]
    fn a_file_that_cannot_be_read_is_refused_by_its_path() {
        let path = std::env::temp_dir().join(format!(
            "seal-gateway-no-such-file-{}.yaml",
            std::process::id()
        ));
        let refused = SealGatewayConfigManifest::from_yaml_file(&path)
            .expect_err("there is no such file")
            .to_string();
        assert!(refused.contains(&path.display().to_string()), "{refused}");
    }

    /// `cli.container_cli` comes before `SEAL_GATEWAY_CONTAINER_CLI`
    /// (ADR-082 section 1): the variable is read where the binary is
    /// resolved, and only when the file names none.
    #[test]
    fn the_container_cli_variable_does_not_replace_the_files_value() {
        std::env::set_var("SEAL_GATEWAY_CONTAINER_CLI", "from-the-variable");
        let mut manifest = manifest_without("none");
        manifest.spec.cli.container_cli = Some("from-the-file".to_string());
        manifest.apply_env_overrides();
        std::env::remove_var("SEAL_GATEWAY_CONTAINER_CLI");
        assert_eq!(
            manifest.spec.cli.container_cli.as_deref(),
            Some("from-the-file")
        );
    }

    #[test]
    fn a_gateway_can_change_how_it_takes_request_bodies_but_not_turn_it_off() {
        let absent: RequestBodyLimits = serde_norway::from_str("{}").unwrap();
        assert_eq!(SealGatewayConfigSpec::default().request_bodies, absent);
        absent.validate().unwrap();
        // The largest bodies in every place at once.
        let places = absent.places_outside + absent.places_inside;
        assert!(places * DEFAULT_SEAL_BODY_LIMIT_BYTES <= 256 * 1024 * 1024);
        assert!(absent.places_per_address >= 4);
        let more: RequestBodyLimits = serde_norway::from_str("places_outside: 128").unwrap();
        assert_eq!(more.places_outside, 128);
        assert_eq!(more.places_inside, absent.places_inside);
        more.validate().unwrap();
        for wrong in [
            "places_outside: 0",
            "places_inside: 0",
            "places_per_address: 0",
            "places_per_address: 17",
            "places_per_inside_address: 17",
            "complete_within_secs: 0",
            "complete_within_secs: 601",
            "place_wait_secs: 61",
        ] {
            let mut manifest = manifest_without("none");
            manifest.validate().unwrap();
            manifest.spec.request_bodies = serde_norway::from_str(wrong).unwrap();
            assert!(manifest.validate().is_err(), "{wrong}");
        }
        assert!(serde_norway::from_str::<RequestBodyLimits>("places: 9").is_err());
    }

    #[test]
    fn a_trusted_proxy_is_an_address_or_a_block_of_them() {
        let mut manifest = manifest_without("none");
        assert!(manifest.spec.network.trusted_proxies.is_empty());
        manifest.spec.network.trusted_proxies = vec!["10.89.1.254".into(), "fd00::/8".into()];
        manifest.validate().unwrap();
        for wrong in ["edge", "10.0.0.0/33", ""] {
            manifest.spec.network.trusted_proxies = vec![wrong.into()];
            let refused = manifest.validate().unwrap_err().to_string();
            assert!(refused.contains("trusted_proxies"), "{refused}");
        }
    }

    #[test]
    fn refuses_to_start_with_a_blank_trusted_issuer() {
        let mut manifest = manifest_without("none");
        manifest.spec.auth.seal_jwt_jwks_issuer = "   ".to_string();
        assert!(manifest.validate().is_err());
    }
}
