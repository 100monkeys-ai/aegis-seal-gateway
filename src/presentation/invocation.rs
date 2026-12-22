use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::Json;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::application::ApiExplorerRequest;
use crate::domain::SealEnvelope;
use crate::infrastructure::auth::TenantContext;
use crate::infrastructure::errors::{classify_seal_error, GatewayError, SealErrorResponse};
use crate::presentation::control_plane::error_response;
use crate::presentation::state::AppState;

/// Convert a `GatewayError` to a SEAL-aware HTTP error tuple.
///
/// `GatewayError::Seal` variants produce a structured `SealErrorResponse`;
/// all other variants fall through to the generic `error_response`.
fn seal_error_response(err: GatewayError) -> (StatusCode, Json<Value>) {
    log_pool_timeout("invoke_seal", &err);
    match err {
        GatewayError::Seal(ref msg) => {
            let code = classify_seal_error(msg);
            let status = match code {
                1001..=1006 => StatusCode::UNAUTHORIZED,
                2000..=2999 => StatusCode::FORBIDDEN,
                _ => StatusCode::BAD_REQUEST,
            };
            let body = SealErrorResponse::new(code, msg.clone())
                .with_request_id(Uuid::new_v4().to_string());
            (
                status,
                Json(serde_json::to_value(body).unwrap_or_else(|_| json!({"error": msg}))),
            )
        }
        other => error_response(other),
    }
}

#[utoipa::path(
    post,
    path = "/v1/invoke",
    tag = "Invocation",
    request_body = SealEnvelope,
    responses(
        (status = 200, description = "Invocation result"),
        (status = 400, description = "Validation / policy error"),
        (status = 401, description = "SEAL signature verification failed"),
    ),
)]
pub async fn invoke_seal(
    State(state): State<AppState>,
    Json(envelope): Json<SealEnvelope>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let result = state
        .invocation_service
        .invoke_seal(envelope, None)
        .await
        .map_err(seal_error_response)?;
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
