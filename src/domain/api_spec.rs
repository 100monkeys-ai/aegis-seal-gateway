use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use uuid::Uuid;

use crate::domain::cli_tool::is_path_segment;
use crate::infrastructure::errors::GatewayError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ApiSpecId(pub Uuid);

impl ApiSpecId {
    pub fn new() -> Self {
        Self(Uuid::new_v4())
    }
}

impl Default for ApiSpecId {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperationSpec {
    pub operation_id: String,
    pub method: String,
    pub path: String,
}

impl OperationSpec {
    /// The names of the parameters in its path: each `{name}`.
    pub fn path_parameters(&self) -> Vec<&str> {
        let parts = self.path.split('{').skip(1);
        parts
            .filter_map(|part| part.split_once('}').map(|(name, _)| name))
            .collect()
    }

    /// Refuse `given` unless it names every parameter in the path and nothing
    /// else.
    pub fn check_path_parameters(
        &self,
        given: &HashMap<String, String>,
    ) -> Result<(), GatewayError> {
        let names = self.path_parameters();
        if let Some(missing) = names.iter().find(|name| !given.contains_key(**name)) {
            return Err(self.lacks(missing));
        }
        if let Some(unknown) = given.keys().find(|name| !names.contains(&name.as_str())) {
            return Err(GatewayError::Validation(format!(
                "operation '{}' has no path parameter '{unknown}'",
                self.operation_id
            )));
        }
        Ok(())
    }

    /// This operation at the path `values` name. A value is one part of the
    /// path: whatever a URL reads as its own syntax is encoded, and one that
    /// is empty or makes a `.` or `..` segment is refused.
    pub fn filled(&self, values: &HashMap<String, String>) -> Result<Self, GatewayError> {
        let mut path = self.path.clone();
        for name in self.path_parameters() {
            let value = values
                .get(name)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| self.lacks(name))?;
            path = path.replace(&format!("{{{name}}}"), &encoded(value));
        }
        if path.split('/').any(|segment| matches!(segment, "." | "..")) {
            return Err(GatewayError::Validation(format!(
                "operation '{}': a path parameter may not be '.' or '..'",
                self.operation_id
            )));
        }
        Ok(Self {
            path,
            ..self.clone()
        })
    }

    fn lacks(&self, name: &str) -> GatewayError {
        GatewayError::Validation(format!(
            "operation '{}' needs a value for its path parameter '{name}'",
            self.operation_id
        ))
    }
}

/// `value` with every byte but a URL's unreserved ones percent-encoded.
fn encoded(value: &str) -> String {
    value
        .bytes()
        .map(|byte| match byte {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                char::from(byte).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiSpec {
    pub id: ApiSpecId,
    pub name: String,
    pub base_url: String,
    pub source_url: Option<String>,
    pub raw_spec: Value,
    pub operations: HashMap<String, OperationSpec>,
    pub credential_path: CredentialResolutionPath,
    pub created_at: DateTime<Utc>,
    /// Tenant that owns this spec. `None` = system-global (visible to all tenants).
    pub tenant_id: Option<String>,
}

impl ApiSpec {
    pub fn new(
        name: String,
        base_url: String,
        source_url: Option<String>,
        raw_spec: Value,
        operations: HashMap<String, OperationSpec>,
        credential_path: CredentialResolutionPath,
    ) -> Result<Self, GatewayError> {
        if name.trim().is_empty() {
            return Err(GatewayError::Validation(
                "ApiSpec.name cannot be empty".to_string(),
            ));
        }
        if base_url.trim().is_empty() {
            return Err(GatewayError::Validation(
                "ApiSpec.base_url cannot be empty".to_string(),
            ));
        }
        if !is_https(&base_url) {
            return Err(GatewayError::Validation(
                "base_url must be an https address: an API is called over https only".to_string(),
            ));
        }
        if operations.is_empty() {
            return Err(GatewayError::Validation(
                "ApiSpec.operations cannot be empty".to_string(),
            ));
        }
        credential_path.validate()?;

        Ok(Self {
            id: ApiSpecId::new(),
            name,
            base_url,
            source_url,
            raw_spec,
            operations,
            credential_path,
            created_at: Utc::now(),
            tenant_id: None,
        })
    }
}

impl SpecForCalls {
    /// Why this API cannot be called, when it was stored with an address that
    /// is not https: which API it is and what to change. It does not repeat the
    /// address, whose query may hold a key.
    pub fn address_refusal(&self) -> Option<String> {
        (!is_https(&self.base_url)).then(|| {
            format!(
                "The API '{}' is registered with an address that is not https, and an API is \
                 called over https only. Delete that registration, register the API again with \
                 its https address, and point the tools that use it at the new registration.",
                self.name
            )
        })
    }
}

/// Whether `address` is an absolute https URL.
fn is_https(address: &str) -> bool {
    url::Url::parse(address).is_ok_and(|url| url.scheme() == "https" && url.has_host())
}

/// A stored spec without its document, which may be many megabytes: what a
/// call, a check or a deletion needs of it.
#[derive(Debug, Clone)]
pub struct SpecForCalls {
    pub id: ApiSpecId,
    pub name: String,
    pub base_url: String,
    pub operations: HashMap<String, OperationSpec>,
    pub credential_path: CredentialResolutionPath,
    pub tenant_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiSpecSummary {
    pub id: ApiSpecId,
    pub name: String,
    pub source_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct CredentialRef {
    pub key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub enum CredentialResolutionPath {
    SystemJit {
        openbao_engine_path: String,
        role: String,
    },
    HumanDelegated {
        target_service: String,
    },
    Auto {
        system_jit_openbao_engine_path: String,
        system_jit_role: String,
        target_service: String,
    },
    StaticRef(CredentialRef),
    UserBound {
        /// Matches the provider string stored in `credential_bindings.provider`
        /// (e.g. `"github"`, `"openai"`). Uses `String` to avoid depending on
        /// orchestrator domain types.
        provider: String,
    },
}

impl CredentialResolutionPath {
    /// Whether a call by it acts with a person's own credential, or may. A
    /// workspace's own API never does: whoever stored it chose its address.
    pub fn is_a_persons(&self) -> bool {
        match self {
            Self::UserBound { .. } | Self::HumanDelegated { .. } | Self::Auto { .. } => true,
            Self::SystemJit { .. } | Self::StaticRef(_) => false,
        }
    }

    /// The places in OpenBao it names stay where they are read from (zaru
    /// ITEM-1526): each is one or more '/'-separated names, with no `.` or
    /// `..` segment and nothing a URL reads as its own syntax. Checked where
    /// a registration is made and again before each read.
    pub fn validate(&self) -> Result<(), GatewayError> {
        match self {
            Self::SystemJit {
                openbao_engine_path: engine,
                role,
            }
            | Self::Auto {
                system_jit_openbao_engine_path: engine,
                system_jit_role: role,
                ..
            } => {
                check_openbao_path("openbao_engine_path", engine)?;
                check_openbao_path("role", role)
            }
            Self::StaticRef(reference) => check_openbao_path("StaticRef key", &reference.key),
            Self::HumanDelegated { .. } | Self::UserBound { .. } => Ok(()),
        }
    }
}

fn check_openbao_path(what: &str, path: &str) -> Result<(), GatewayError> {
    if path.trim_matches('/').split('/').all(is_path_segment) {
        Ok(())
    } else {
        Err(GatewayError::Validation(format!(
            "credential path: {what} must be one or more '/'-separated segments of letters, digits, '-', '_' and '.'"
        )))
    }
}
