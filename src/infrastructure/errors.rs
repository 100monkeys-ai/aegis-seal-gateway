use axum::http::StatusCode;
use chrono::Utc;
use serde::Serialize;
use thiserror::Error;

// ── SEAL Error Code Registry (ADR-088 §A5) ──

/// Why the SEAL layer refuses a call. Each refusal names its own kind, and the
/// kind is the numeric code its answer carries, from the registry of ADR-088
/// §A5. The registry's 2005 (rate limit), 3000 and 3002 (attestation) belong
/// to checks this gateway does not make: no refusal carries them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealCode {
    /// The envelope, or the payload in it, is not well formed.
    MalformedEnvelope = 1000,
    /// The signature is not 64 bytes in base64.
    InvalidSignature = 1001,
    /// The signature does not verify with the session's key.
    SignatureVerificationFailed = 1002,
    /// The token is past its `exp`, the envelope is outside the freshness
    /// window, or the message was already received.
    TokenExpired = 1003,
    /// The token's signature or its claims are refused, or its claims are not
    /// its session's.
    TokenVerificationFailed = 1004,
    /// No session for the token's `exec_id`.
    SessionNotFound = 1005,
    /// The session is expired or revoked.
    SessionInactive = 1006,
    /// The tool is outside the session's own tool patterns.
    ToolNotAllowed = 2000,
    ToolDenied = 2001,
    PathNotAllowed = 2002,
    CommandNotAllowed = 2003,
    DomainNotAllowed = 2004,
    /// No capability of the security context grants the call: none matches the
    /// tool, or the response is larger than the one that matches allows.
    NoMatchingCapability = 2006,
    /// The session's security context is not registered.
    SecurityContextNotFound = 3001,
}

impl SealCode {
    pub fn number(self) -> u32 {
        self as u32
    }

    /// The HTTP status a refusal of this kind is answered with.
    pub fn http_status(self) -> StatusCode {
        match self {
            Self::MalformedEnvelope => StatusCode::BAD_REQUEST,
            Self::InvalidSignature
            | Self::SignatureVerificationFailed
            | Self::TokenExpired
            | Self::TokenVerificationFailed
            | Self::SessionNotFound
            | Self::SessionInactive => StatusCode::UNAUTHORIZED,
            Self::ToolNotAllowed
            | Self::ToolDenied
            | Self::PathNotAllowed
            | Self::CommandNotAllowed
            | Self::DomainNotAllowed
            | Self::NoMatchingCapability
            | Self::SecurityContextNotFound => StatusCode::FORBIDDEN,
        }
    }
}

/// Standardized SEAL protocol error response (ADR-088 §A5).
#[derive(Debug, Clone, Serialize)]
pub struct SealErrorResponse {
    pub protocol: &'static str,
    pub status: &'static str,
    pub error: SealErrorDetail,
}

#[derive(Debug, Clone, Serialize)]
pub struct SealErrorDetail {
    pub code: u32,
    pub message: String,
    pub timestamp: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// Optional structured details for richer error context (per spec).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

impl SealErrorResponse {
    pub fn new(code: SealCode, message: impl Into<String>) -> Self {
        Self {
            protocol: "seal/v1",
            status: "error",
            error: SealErrorDetail {
                code: code.number(),
                message: message.into(),
                timestamp: Utc::now().to_rfc3339(),
                request_id: None,
                details: None,
            },
        }
    }

    pub fn with_request_id(mut self, id: String) -> Self {
        self.error.request_id = Some(id);
        self
    }
}

#[derive(Debug, Error)]
pub enum GatewayError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("unauthorized")]
    Unauthorized,
    #[error("forbidden")]
    Forbidden,
    /// Taken: a name already registered in its own namespace (the caller's
    /// tenant, or the global one), or a SEAL session's execution id another
    /// tenant holds. Creating under it is refused, never an overwrite.
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("database error: {0}")]
    Database(String),
    #[error("database pool acquire timeout")]
    PoolTimeout,
    #[error("http error: {0}")]
    Http(String),
    /// The SEAL layer refuses the call: `code` is what the answer's code and
    /// status come from, `message` is for its reader alone.
    #[error("seal error: {message}")]
    Seal { code: SealCode, message: String },
    /// A tool answered more than the capability its call runs under allows
    /// (`max_response_size`). Nothing of the answer is given.
    #[error(
        "the tool's response is larger than the {max_bytes} bytes its security context allows"
    )]
    ResponseTooLarge { max_bytes: u64 },
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("internal error: {0}")]
    Internal(String),
    /// A CLI tool ran longer than its own time limit, and was stopped.
    #[error("cli invocation timeout")]
    CliTimeout,
    /// A refusal the orchestrator relays to its caller in AEGIS ADR-035's
    /// shape: `code` is the R5 code, `message` the caller-facing text (R3),
    /// which never holds a credential.
    #[error("refused ({}): {message}", code.as_str())]
    Refused {
        code: RefusalCode,
        message: String,
        /// The seconds the remote server asked the caller to wait before
        /// asking again, on a `RATE_LIMIT_EXCEEDED` whose server said
        /// (AEGIS ADR-137 R6); relayed in [`RETRY_AFTER_METADATA`].
        retry_after: Option<u64>,
    },
}

/// The ADR-035 R5 codes a gateway refusal carries to the orchestrator in the
/// gRPC metadata [`REFUSAL_CODE_METADATA`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalCode {
    /// The call needs the acting user's own credential and carries none.
    CredentialBindingRequired,
    /// The call carries a credential and the gRPC listener is plaintext
    /// (AEGIS ADR-132 H8): a deployment fault, never the caller's.
    CredentialChannelNotConfidential,
    /// A remote server answered 401 or 403 to the credential it was given.
    CredentialRejected,
    NotFound,
    InvalidArguments,
    /// A remote server answered a JSON-RPC error with no standard meaning;
    /// its own text is the message.
    RemoteToolError,
    RateLimitExceeded,
    UpstreamUnavailable,
    ServiceUnavailable,
    /// A CLI tool's credential was not sealed to the gateway's current key,
    /// or not for this call (ADR-167 D11.2): fetch the key and seal again.
    CredentialKeyStale,
    /// A CLI tool runs with its tenant secret, and the call carries none
    /// (ADR-167 D11.2).
    CredentialMissing,
    /// A CLI tool reaches the network, and the call's security context lets
    /// its tools reach none (ADR-167 D11.3).
    EgressNotAllowed,
    /// A CLI tool reaches the network, and this gateway has no CLI egress
    /// network (ADR-167 D11.3).
    EgressNotConfigured,
    /// The tool answered more than the call's security context allows, as the
    /// orchestrator names a policy limit of its own.
    LimitExceeded,
}

/// The gRPC metadata key holding a refusal's [`RefusalCode`].
pub const REFUSAL_CODE_METADATA: &str = "seal-refusal-code";

/// The gRPC metadata key holding the seconds a rate-limited remote server
/// asked the caller to wait, on a refusal whose server said.
pub const RETRY_AFTER_METADATA: &str = "seal-retry-after";

impl RefusalCode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::CredentialBindingRequired => "CREDENTIAL_BINDING_REQUIRED",
            Self::CredentialChannelNotConfidential => "CREDENTIAL_CHANNEL_NOT_CONFIDENTIAL",
            Self::CredentialRejected => "CREDENTIAL_REJECTED",
            Self::NotFound => "NOT_FOUND",
            Self::InvalidArguments => "INVALID_ARGUMENTS",
            Self::RemoteToolError => "REMOTE_TOOL_ERROR",
            Self::RateLimitExceeded => "RATE_LIMIT_EXCEEDED",
            Self::UpstreamUnavailable => "UPSTREAM_UNAVAILABLE",
            Self::ServiceUnavailable => "SERVICE_UNAVAILABLE",
            Self::CredentialKeyStale => "CREDENTIAL_KEY_STALE",
            Self::CredentialMissing => "CREDENTIAL_MISSING",
            Self::EgressNotAllowed => "EGRESS_NOT_ALLOWED",
            Self::EgressNotConfigured => "EGRESS_NOT_CONFIGURED",
            Self::LimitExceeded => "LIMIT_EXCEEDED",
        }
    }

    pub fn grpc_code(&self) -> tonic::Code {
        match self {
            Self::CredentialBindingRequired
            | Self::CredentialRejected
            | Self::EgressNotAllowed
            | Self::LimitExceeded => tonic::Code::PermissionDenied,
            Self::CredentialChannelNotConfidential
            | Self::UpstreamUnavailable
            | Self::ServiceUnavailable => tonic::Code::Unavailable,
            Self::NotFound => tonic::Code::NotFound,
            Self::InvalidArguments => tonic::Code::InvalidArgument,
            Self::RemoteToolError
            | Self::CredentialKeyStale
            | Self::CredentialMissing
            | Self::EgressNotConfigured => tonic::Code::FailedPrecondition,
            Self::RateLimitExceeded => tonic::Code::ResourceExhausted,
        }
    }
}

impl GatewayError {
    pub fn seal(code: SealCode, message: impl Into<String>) -> Self {
        Self::Seal {
            code,
            message: message.into(),
        }
    }

    /// The refusal of a response over `max_bytes`, counted as the policy
    /// violation it is.
    pub fn response_too_large(max_bytes: u64) -> Self {
        crate::infrastructure::metrics::record_policy_violation(
            &crate::domain::PolicyViolation::OutputSizeLimitExceeded { max_bytes },
        );
        Self::ResponseTooLarge { max_bytes }
    }

    pub fn refused(code: RefusalCode, message: impl Into<String>) -> Self {
        Self::Refused {
            code,
            message: message.into(),
            retry_after: None,
        }
    }

    /// The code of a refusal; `None` for any other error.
    #[cfg(test)]
    pub fn refusal_code(&self) -> Option<RefusalCode> {
        match self {
            Self::Refused { code, .. } => Some(*code),
            _ => None,
        }
    }

    /// This refusal, carrying the seconds its server asked the caller to
    /// wait; any other error unchanged.
    pub fn retrying_after(self, seconds: Option<u64>) -> Self {
        match self {
            Self::Refused { code, message, .. } => Self::Refused {
                code,
                message,
                retry_after: seconds,
            },
            other => other,
        }
    }
}

impl From<sqlx::Error> for GatewayError {
    fn from(value: sqlx::Error) -> Self {
        match value {
            sqlx::Error::PoolTimedOut => Self::PoolTimeout,
            // A unique index refused the write: a name already taken in its
            // own namespace (the caller's tenant, or the global one). Never
            // another tenant's: names are unique per tenant.
            sqlx::Error::Database(db) if db.is_unique_violation() => {
                Self::Conflict("name taken".to_string())
            }
            other => Self::Database(other.to_string()),
        }
    }
}

impl GatewayError {
    /// Returns true if this error was caused by the database connection pool
    /// failing to hand out a connection within `acquire_timeout`. Used by
    /// request handlers to emit a structured `error!` log before propagating —
    /// pool starvation is otherwise invisible in the request path.
    pub fn is_pool_timeout(&self) -> bool {
        matches!(self, Self::PoolTimeout)
    }
}

impl From<reqwest::Error> for GatewayError {
    /// Names the host and leaves out the rest of the address, whose query may
    /// hold a key.
    fn from(value: reqwest::Error) -> Self {
        let host = value
            .url()
            .and_then(|url| url.host_str())
            .map(str::to_string);
        let said = value.without_url();
        Self::Http(match host {
            Some(host) => format!("{said} ({host})"),
            None => said.to_string(),
        })
    }
}

impl From<serde_json::Error> for GatewayError {
    fn from(value: serde_json::Error) -> Self {
        Self::Serialization(value.to_string())
    }
}

impl From<handlebars::RenderError> for GatewayError {
    fn from(value: handlebars::RenderError) -> Self {
        Self::Internal(value.to_string())
    }
}

impl From<handlebars::TemplateError> for GatewayError {
    fn from(value: handlebars::TemplateError) -> Self {
        Self::Validation(value.to_string())
    }
}

impl From<crate::domain::PolicyViolation> for GatewayError {
    fn from(violation: crate::domain::PolicyViolation) -> Self {
        use crate::domain::PolicyViolation;
        let (code, message) = match violation {
            PolicyViolation::OutputSizeLimitExceeded { max_bytes } => {
                return Self::ResponseTooLarge { max_bytes };
            }
            PolicyViolation::ToolDenied { tool_name } => {
                (SealCode::ToolDenied, format!("tool denied: {tool_name}"))
            }
            // A context's evaluation gives this only when no capability
            // matches the tool.
            PolicyViolation::ToolNotAllowed { tool_name, .. } => (
                SealCode::NoMatchingCapability,
                format!("tool not allowed: {tool_name}"),
            ),
            PolicyViolation::PathOutsideBoundary { path, .. } => (
                SealCode::PathNotAllowed,
                format!("path outside boundary: {}", path.display()),
            ),
            PolicyViolation::DomainNotAllowed { domain, .. } => (
                SealCode::DomainNotAllowed,
                format!("domain not allowed: {domain}"),
            ),
            PolicyViolation::CommandNotAllowed { command, .. } => (
                SealCode::CommandNotAllowed,
                format!("command not allowed: {command}"),
            ),
            PolicyViolation::SubcommandNotAllowed {
                base_command,
                subcommand,
                ..
            } => (
                SealCode::CommandNotAllowed,
                format!("subcommand not allowed: {base_command} {subcommand}"),
            ),
        };
        Self::seal(code, message)
    }
}
