use serde::{Deserialize, Serialize};

use crate::domain::CredentialResolutionPath;
use crate::infrastructure::errors::GatewayError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EphemeralCliTool {
    pub name: String,
    pub description: String,
    pub docker_image: String,
    pub allowed_subcommands: Vec<String>,
    pub require_semantic_judge: bool,
    pub default_timeout_seconds: u32,
    pub registry_credential_path: Option<CredentialResolutionPath>,
    /// The secret the tool's container runs with, if any (ADR-167 D11.2).
    #[serde(default)]
    pub credential: Option<CliToolCredential>,
    /// The hosts the tool's container reaches (ADR-167 D11.3). Empty: none,
    /// and the container runs with no network. Declared and recorded in
    /// each invocation's event; not yet enforced, so a tool that reaches the
    /// network reaches all of it.
    #[serde(default)]
    pub egress_hosts: Vec<String>,
    /// Tenant that owns this CLI tool. `None` = system-global (visible to all tenants).
    pub tenant_id: Option<String>,
}

/// The secret a CLI tool's container runs with (AEGIS ADR-167 D11.2).
///
/// The registration names where the secret is, never its value. For each
/// call the orchestrator reads it under the run's tenant and seals it to the
/// gateway; the gateway sets it as `env` in the one container it starts for
/// the call and scrubs it from the answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub enum CliToolCredential {
    /// `secrets/<path>#<field>` in the calling tenant's vault (ADR-150).
    TenantSecret {
        path: String,
        field: String,
        env: String,
    },
}

impl CliToolCredential {
    /// The environment variable the value is set as.
    pub fn env(&self) -> &str {
        match self {
            Self::TenantSecret { env, .. } => env,
        }
    }

    fn validate(&self) -> Result<(), GatewayError> {
        let Self::TenantSecret { path, field, env } = self;
        if path.split('/').any(|s| !is_path_segment(s)) {
            return Err(GatewayError::Validation(
                "credential.TenantSecret.path must be one or more '/'-separated segments of letters, digits, '-', '_' and '.'".to_string(),
            ));
        }
        if !is_path_segment(field) {
            return Err(GatewayError::Validation(
                "credential.TenantSecret.field must be letters, digits, '-', '_' and '.'"
                    .to_string(),
            ));
        }
        let mut chars = env.chars();
        let env_ok = matches!(chars.next(), Some(c) if c.is_ascii_uppercase() || c == '_')
            && chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
        if !env_ok {
            return Err(GatewayError::Validation(
                "credential.TenantSecret.env must be an environment variable name: A-Z, 0-9 and '_', not starting with a digit".to_string(),
            ));
        }
        Ok(())
    }
}

impl EphemeralCliTool {
    pub fn validate(&self) -> Result<(), GatewayError> {
        if let Some(credential) = &self.credential {
            credential.validate()?;
        }
        if let Some(host) = self.egress_hosts.iter().find(|host| !is_host_name(host)) {
            return Err(GatewayError::Validation(format!(
                "EphemeralCliTool.egress_hosts: '{host}' is not a host name; give a name such as api.cloudflare.com, with no scheme, port or path"
            )));
        }
        if self.name.trim().is_empty() {
            return Err(GatewayError::Validation(
                "EphemeralCliTool.name cannot be empty".to_string(),
            ));
        }
        if self.allowed_subcommands.is_empty() {
            return Err(GatewayError::Validation(
                "EphemeralCliTool.allowed_subcommands cannot be empty".to_string(),
            ));
        }
        if self.default_timeout_seconds > 300 {
            return Err(GatewayError::Validation(
                "EphemeralCliTool.default_timeout_seconds must be <= 300".to_string(),
            ));
        }
        if self.docker_image.trim().is_empty() {
            return Err(GatewayError::Validation(
                "EphemeralCliTool.docker_image cannot be empty".to_string(),
            ));
        }
        Ok(())
    }
}

/// One segment of a storage or secret path: letters, digits, '-', '_' and
/// '.', never `.` or `..`, so a path built of such segments stays where it
/// was built.
pub(crate) fn is_path_segment(segment: &str) -> bool {
    !matches!(segment, "" | "." | "..")
        && segment
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// A DNS host name: dot-separated labels of ASCII letters, digits and '-',
/// none empty, none starting or ending with '-'.
fn is_host_name(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EphemeralCliToolSummary {
    pub name: String,
    pub description: String,
    pub docker_image: String,
    pub allowed_subcommands: Vec<String>,
    pub require_semantic_judge: bool,
    #[serde(default)]
    pub egress_hosts: Vec<String>,
    /// The secret the tool runs with, as registered: where it is, never its
    /// value. The orchestrator reads it to seal the secret for each call.
    #[serde(default)]
    pub credential: Option<CliToolCredential>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_tool_timeout_must_be_bounded() {
        let tool = EphemeralCliTool {
            egress_hosts: vec![],
            name: "terraform".to_string(),
            description: "infra".to_string(),
            docker_image: "mcp/terraform:1.9".to_string(),
            allowed_subcommands: vec!["plan".to_string()],
            require_semantic_judge: true,
            default_timeout_seconds: 301,
            registry_credential_path: None,
            credential: None,
            tenant_id: None,
        };
        assert!(tool.validate().is_err());
    }

    #[test]
    fn cli_tool_requires_subcommands() {
        let tool = EphemeralCliTool {
            egress_hosts: vec![],
            name: "terraform".to_string(),
            description: "infra".to_string(),
            docker_image: "mcp/terraform:1.9".to_string(),
            allowed_subcommands: Vec::new(),
            require_semantic_judge: true,
            default_timeout_seconds: 60,
            registry_credential_path: None,
            credential: None,
            tenant_id: None,
        };
        assert!(tool.validate().is_err());
    }

    fn with_credential(path: &str, field: &str, env: &str) -> EphemeralCliTool {
        EphemeralCliTool {
            egress_hosts: vec![],
            name: "wrangler-pages-deploy".to_string(),
            description: "deploy".to_string(),
            docker_image: "example/wrangler@sha256:00".to_string(),
            allowed_subcommands: vec!["pages".to_string()],
            require_semantic_judge: false,
            default_timeout_seconds: 60,
            registry_credential_path: None,
            credential: Some(CliToolCredential::TenantSecret {
                path: path.to_string(),
                field: field.to_string(),
                env: env.to_string(),
            }),
            tenant_id: Some("tenant-a".to_string()),
        }
    }

    #[test]
    fn a_tenant_secret_names_a_vault_path_a_field_and_an_env_name() {
        assert!(
            with_credential("cloudflare/pages-deploy", "token", "CLOUDFLARE_API_TOKEN")
                .validate()
                .is_ok()
        );
        for (path, field, env) in [
            ("../other-tenant", "token", "TOKEN"),
            ("cloudflare//x", "token", "TOKEN"),
            ("", "token", "TOKEN"),
            ("cloudflare", "", "TOKEN"),
            ("cloudflare", "a/b", "TOKEN"),
            ("cloudflare", "token", "lower"),
            ("cloudflare", "token", "1TOKEN"),
            ("cloudflare", "token", "TO KEN"),
            ("cloudflare", "token", ""),
        ] {
            assert!(
                with_credential(path, field, env).validate().is_err(),
                "accepted {path:?} {field:?} {env:?}"
            );
        }
    }
}
