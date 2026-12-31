use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::Json;
use serde_json::{json, Value};

use crate::application::ApiExplorerRequest;
use crate::domain::SealEnvelope;
use crate::infrastructure::auth::TenantContext;
use crate::infrastructure::errors::{GatewayError, SealCode};
use crate::presentation::control_plane::error_response;
use crate::presentation::state::AppState;

/// The answer to a body that is no SEAL envelope. It repeats nothing of the
/// body, not even the reader's own words, which quote it.
fn unreadable_envelope(rejection: &JsonRejection) -> (StatusCode, Json<Value>) {
    let refused =
        |message: &str| error_response(GatewayError::seal(SealCode::MalformedEnvelope, message));
    if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
        let (_, answer) = refused("the body is larger than this gateway reads");
        return (StatusCode::PAYLOAD_TOO_LARGE, answer);
    }
    refused("the body is not a SEAL envelope in JSON")
}

#[utoipa::path(
    post,
    path = "/v1/invoke",
    tag = "Invocation",
    request_body = SealEnvelope,
    responses(
        (status = 200, description = "Invocation result"),
        (status = 400, description = "Malformed envelope or payload (1000), or a validation error"),
        (status = 401, description = "The signature, the token or the session is refused (1001 to 1006)"),
        (status = 403, description = "The policy refuses the call (2000 to 2006), or its security context is not registered (3001)"),
        (status = 413, description = "The body is over the configured limit (1000)"),
        (status = 500, description = "A fault of the gateway: a sentence, and the request_id its log names the fault by"),
        (status = 503, description = "The run's volumes have not reached the gateway yet: send the same message again in a few seconds"),
    ),
)]
pub async fn invoke_seal(
    State(state): State<AppState>,
    envelope: Result<Json<SealEnvelope>, JsonRejection>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Json(envelope) = envelope.map_err(|rejection| unreadable_envelope(&rejection))?;
    let result = state
        .invocation_service
        .invoke_seal(envelope, None)
        .await
        .map_err(|err| {
            log_pool_timeout("invoke_seal", &err);
            error_response(err)
        })?;
    Ok(Json(json!({"result": result})))
}

#[utoipa::path(
    post,
    path = "/v1/explorer",
    tag = "Explorer",
    request_body = ApiExplorerRequest,
    responses(
        (status = 200, description = "Sliced API exploration response"),
        (status = 400, description = "Validation error"),
        (status = 401, description = "Unauthorized"),
        (status = 404, description = "No spec or operation the caller reads"),
    ),
    security(("bearer_jwt" = [])),
)]
pub async fn explore_api(
    State(state): State<AppState>,
    Extension(tenant): Extension<TenantContext>,
    Json(req): Json<ApiExplorerRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    // The spec resolves in the caller's tenant (ITEM-89).
    let result = state
        .explorer_service
        .explore(req, None, tenant.tenant_id.as_deref())
        .await
        .map_err(|err| {
            log_pool_timeout("explore_api", &err);
            error_response(err)
        })?;
    Ok(Json(json!(result)))
}

/// Emit a structured `error!` log when a request handler fails because the
/// Postgres pool's `acquire_timeout` elapsed. Without this log, pool
/// starvation incidents leave no trace in the request path — the gateway
/// just appears unreachable while every handler hangs on `pool.acquire()`.
fn log_pool_timeout(handler: &'static str, err: &GatewayError) {
    if err.is_pool_timeout() {
        tracing::error!(
            handler = handler,
            error = %err,
            "database pool acquire timed out — request path starved"
        );
    }
}
