//! One operation of a REST API stored at this gateway, called for a provider
//! registration of the orchestrator (AEGIS ADR-157, Update of 2026-12-30).
//!
//! It differs from the explorer in whom it serves. A registration of the
//! platform reaches only an API stored for everybody, which holds no
//! credential: the call carries its person's connection, for that API's
//! provider alone. A workspace's registration reaches only an API stored for
//! that workspace, with the credential stored for it, and never a person's.
//! The connection handed over serves this one call and nothing keeps it.

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::{Map, Value};

use crate::application::credential_resolver::{
    credential_binding_required, CredentialResolver, CredentialScope,
};
use crate::application::remote_mcp::sent::SentValues;
use crate::domain::{
    ApiSpecId, ApiSpecRepository, CredentialResolutionPath, OperationSpec, SensitiveString,
    SpecForCalls,
};
use crate::infrastructure::errors::{GatewayError, RefusalCode};
use crate::infrastructure::http_client::HttpClient;

/// The largest answer of an API that is read: 8 MiB.
pub const MAX_API_ANSWER: u64 = 8 * 1024 * 1024;

/// How much of a provider's own words is relayed, in characters.
const MAX_WORDS: usize = 300;

/// Whose registration a call serves, as the orchestrator stored it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationOwner {
    Platform,
    Workspace,
}

/// A person's connection, and the provider it is for.
pub struct HandedConnection {
    pub provider: String,
    pub token: SensitiveString,
}

pub struct ApiOperationCall {
    pub execution_id: String,
    /// The tenant the call acts for.
    pub tenant: Option<String>,
    pub api: ApiSpecId,
    pub operation_id: String,
    /// Its path's values by name; the rest is what the call asks or sends.
    pub parameters: Value,
    pub owner: RegistrationOwner,
    /// The call must be one the API lists as a GET or HEAD.
    pub read_only: bool,
    pub connection: Option<HandedConnection>,
    /// The path parameters whose value may hold a slash.
    pub slash_parameters: Vec<String>,
}

#[derive(Debug)]
pub struct ApiAnswer {
    /// As the API answered it, a redirect's included.
    pub status: u16,
    /// The JSON of a 2xx; `None` when it had no body.
    pub body: Option<Value>,
    /// The provider's own words on any other status; empty when it gave none.
    pub message: String,
}

#[derive(Debug)]
pub struct DescribedOperation {
    pub id: String,
    pub method: String,
    pub path_parameters: Vec<String>,
}

#[derive(Debug)]
pub struct DescribedApi {
    pub operations: Vec<DescribedOperation>,
    /// The provider whose connection a call must carry; `None` for a
    /// workspace's own API.
    pub provider: Option<String>,
}

#[derive(Clone)]
pub struct ApiOperationService {
    specs: Arc<dyn ApiSpecRepository>,
    http_client: HttpClient,
    credential_resolver: CredentialResolver,
}

impl ApiOperationService {
    pub fn new(
        specs: Arc<dyn ApiSpecRepository>,
        http_client: HttpClient,
        credential_resolver: CredentialResolver,
    ) -> Self {
        Self {
            specs,
            http_client,
            credential_resolver,
        }
    }

    pub async fn call(&self, call: ApiOperationCall) -> Result<ApiAnswer, GatewayError> {
        let tenant = call.tenant.as_deref();
        let spec = self.reached(call.api, call.owner, tenant).await?;
        let provider = provider_of(&spec, call.owner)?;
        let operation = spec.operations.get(&call.operation_id).ok_or_else(|| {
            GatewayError::refused(
                RefusalCode::NotFound,
                format!(
                    "The API '{}' has no operation '{}'.",
                    spec.name, call.operation_id
                ),
            )
        })?;
        if call.read_only && !matches!(operation.method.as_str(), "GET" | "HEAD") {
            return Err(invalid(format!(
                "'{}' is a {} of the API '{}', and this call may only read.",
                call.operation_id, operation.method, spec.name
            )));
        }
        let (operation, rest) = placed(operation, call.parameters, &call.slash_parameters)?;
        // Last, so that no credential is read for a call that is not made.
        let headers = match (provider, call.connection) {
            (Some(provider), None) => return Err(credential_binding_required(provider)),
            (Some(provider), Some(connection)) if connection.provider == provider => vec![(
                "Authorization".to_string(),
                SensitiveString::new(format!("Bearer {}", connection.token.expose())),
            )],
            (Some(provider), Some(_)) => {
                return Err(invalid(format!(
                    "The API '{}' takes a connection of '{provider}', and this one is of another provider.",
                    spec.name
                )));
            }
            (None, Some(_)) => {
                return Err(invalid(format!(
                    "The API '{}' is a workspace's own and is never sent a person's connection.",
                    spec.name
                )));
            }
            (None, None) => {
                let scope = CredentialScope {
                    tenant,
                    owner: spec.tenant_id.as_deref(),
                    execution_id: Some(&call.execution_id),
                };
                self.credential_resolver
                    .resolve(&spec.credential_path, None, scope)
                    .await?
            }
        };

        let url = format!("{}{}", spec.base_url.trim_end_matches('/'), operation.path);
        let (status, body) = self
            .http_client
            .answer(
                &operation.method,
                &url,
                &headers,
                Some(rest),
                Some(MAX_API_ANSWER),
                answer_too_large,
            )
            .await
            .map_err(|err| not_answered(&spec, err))?;
        read_answer(&spec, status, &body, &SentValues::of_headers(&headers))
    }

    /// The operations of an API, for a registration that is about to be
    /// stored: refused as a call would be.
    pub async fn describe(
        &self,
        api: ApiSpecId,
        owner: RegistrationOwner,
        tenant: Option<&str>,
    ) -> Result<DescribedApi, GatewayError> {
        let spec = self.reached(api, owner, tenant).await?;
        let provider = provider_of(&spec, owner)?.map(str::to_string);
        let operations = spec
            .operations
            .iter()
            .map(|(id, operation)| DescribedOperation {
                id: id.clone(),
                method: operation.method.clone(),
                path_parameters: operation
                    .path_parameters()
                    .into_iter()
                    .map(str::to_string)
                    .collect(),
            })
            .collect();
        Ok(DescribedApi {
            operations,
            provider,
        })
    }

    /// The API as it is stored now, when `owner`'s registration may name it.
    /// Any other reads as one that does not exist.
    async fn reached(
        &self,
        api: ApiSpecId,
        owner: RegistrationOwner,
        tenant: Option<&str>,
    ) -> Result<SpecForCalls, GatewayError> {
        let spec = self
            .specs
            .find_for_calls(api)
            .await?
            .filter(|spec| match (owner, spec.tenant_id.as_deref()) {
                (RegistrationOwner::Platform, stored_for) => stored_for.is_none(),
                (RegistrationOwner::Workspace, None) => false,
                (RegistrationOwner::Workspace, stored_for) => stored_for == tenant,
            })
            .ok_or_else(|| {
                GatewayError::refused(
                    RefusalCode::NotFound,
                    format!("No API '{}' is stored here.", api.0),
                )
            })?;
        match spec.address_refusal() {
            Some(why) => Err(GatewayError::refused(RefusalCode::ServiceUnavailable, why)),
            None => Ok(spec),
        }
    }
}

/// The provider whose connection a call to `spec` carries, or `None` when it
/// uses the credential stored for its workspace. Checked at each call too: a
/// registration may be older than the check it is stored under.
fn provider_of(
    spec: &SpecForCalls,
    owner: RegistrationOwner,
) -> Result<Option<&str>, GatewayError> {
    match (owner, &spec.credential_path) {
        (RegistrationOwner::Platform, CredentialResolutionPath::UserBound { provider }) => {
            Ok(Some(provider.as_str()))
        }
        (RegistrationOwner::Workspace, path) if !path.is_a_persons() => Ok(None),
        (RegistrationOwner::Platform, _) => Err(GatewayError::refused(
            RefusalCode::ServiceUnavailable,
            format!(
                "The API '{}' is stored for everybody with a credential of its own, so no \
                 provider registration may call it.",
                spec.name
            ),
        )),
        (RegistrationOwner::Workspace, _) => Err(GatewayError::refused(
            RefusalCode::ServiceUnavailable,
            format!(
                "The API '{}' is a workspace's own and is stored to act with a person's \
                 credential, which it is never sent.",
                spec.name
            ),
        )),
    }
}

/// `operation` at the path its values name, and what is left of `parameters`.
fn placed(
    operation: &OperationSpec,
    parameters: Value,
    slash_parameters: &[String],
) -> Result<(OperationSpec, Value), GatewayError> {
    let Value::Object(mut rest) = parameters else {
        return Err(invalid(
            "The parameters of an operation must be an object.".to_string(),
        ));
    };
    let mut values = HashMap::new();
    for name in operation.path_parameters() {
        if let Some(value) = taken(&mut rest, name) {
            let may_hold_slash = slash_parameters.iter().any(|slash| slash == name);
            values.insert(name.to_string(), path_value(name, value, may_hold_slash)?);
        }
    }
    let operation = operation.filled(&values).map_err(as_refusal)?;
    Ok((operation, Value::Object(rest)))
}

fn taken(parameters: &mut Map<String, Value>, name: &str) -> Option<Value> {
    parameters.remove(name).filter(|value| !value.is_null())
}

/// `value` as text that stays one part of the path once it is encoded, also
/// for a server that decodes it before it reads the path.
fn path_value(name: &str, value: Value, may_hold_slash: bool) -> Result<String, GatewayError> {
    let text = match value {
        Value::String(text) => text,
        value @ (Value::Number(_) | Value::Bool(_)) => value.to_string(),
        _ => {
            return Err(invalid(format!(
                "'{name}' stands in the operation's path, so it must be text or a number."
            )));
        }
    };
    let climbs = |part: &str| matches!(part, "" | "." | "..");
    let leaves = if may_hold_slash {
        text.split('/').any(climbs)
    } else {
        climbs(&text) || text.contains('/')
    };
    if leaves || text.chars().any(|c| c.is_control() || c == '\\') {
        return Err(invalid(format!(
            "'{name}' stands in the operation's path and its value cannot: it is empty, is '.' or \
             '..', or holds a slash, a backslash or a control character."
        )));
    }
    Ok(text)
}

fn read_answer(
    spec: &SpecForCalls,
    status: u16,
    body: &[u8],
    sent: &SentValues,
) -> Result<ApiAnswer, GatewayError> {
    if !(200..300).contains(&status) {
        return Ok(ApiAnswer {
            status,
            body: None,
            message: providers_words(body, sent),
        });
    }
    let body = if body.is_empty() {
        None
    } else {
        let mut value: Value = serde_json::from_slice(body).map_err(|_| {
            GatewayError::refused(
                RefusalCode::RemoteToolError,
                format!(
                    "The API '{}' answered {status} with something that is not JSON, or that \
                     ended early.",
                    spec.name
                ),
            )
        })?;
        sent.mask_result(&mut value);
        Some(value)
    };
    Ok(ApiAnswer {
        status,
        body,
        message: String::new(),
    })
}

/// What a provider says of its refusal, where APIs commonly put it. A body
/// that is not JSON is a page for a browser and says nothing here.
fn providers_words(body: &[u8], sent: &SentValues) -> String {
    let body: Value = serde_json::from_slice(body).unwrap_or_default();
    let said = [
        "/message",
        "/error/message",
        "/errors/0/message",
        "/error_description",
        "/error",
        "/detail",
        "/title",
    ]
    .iter()
    .find_map(|place| body.pointer(place).and_then(Value::as_str))
    .unwrap_or_default();
    // The control characters go first: one inside a credential would hide it.
    let plain: String = said.chars().filter(|c| !c.is_control()).collect();
    sent.mask_error(&plain).chars().take(MAX_WORDS).collect()
}

fn invalid(why: String) -> GatewayError {
    GatewayError::refused(RefusalCode::InvalidArguments, why)
}

/// A validation error with the code the orchestrator relays its words by.
fn as_refusal(err: GatewayError) -> GatewayError {
    match err {
        GatewayError::Validation(why) => invalid(why),
        other => other,
    }
}

fn answer_too_large(max: u64) -> GatewayError {
    GatewayError::refused(
        RefusalCode::LimitExceeded,
        format!("The API answered more than {max} bytes, and nothing of it was read."),
    )
}

fn not_answered(spec: &SpecForCalls, err: GatewayError) -> GatewayError {
    let why = match err {
        GatewayError::Http(why) => why,
        other => return as_refusal(other),
    };
    tracing::warn!(api = %spec.id.0, error = %why, "a stored API did not answer");
    GatewayError::refused(
        RefusalCode::UpstreamUnavailable,
        format!(
            "The API '{}' did not answer, or its answer ended early.",
            spec.name
        ),
    )
}
