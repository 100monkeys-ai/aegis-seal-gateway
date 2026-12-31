//! REST APIs stored for everybody, declared in the gateway's configuration
//! (AEGIS ADR-157, Update of 2026-12-30, R9). A provider registration of the
//! platform names one by its id, and an approval covers that id, so an id
//! stands for one text: a changed API is declared under a new id, and a new
//! name, since a name is taken once.

use crate::domain::{
    ApiSpec, ApiSpecId, ApiSpecRepository, CredentialResolutionPath, GatewayApiConfig, GatewayEvent,
};
use crate::infrastructure::errors::GatewayError;
use crate::infrastructure::openapi::parse_operations;
use crate::infrastructure::persistence::EventStore;

/// The APIs `spec.apis` declares, with their texts read. Refused: one that
/// could not be called by a platform registration, and an id declared twice.
pub fn declared_apis(declared: &[GatewayApiConfig]) -> Result<Vec<ApiSpec>, String> {
    let mut apis: Vec<ApiSpec> = Vec::new();
    for entry in declared {
        let api = read(entry).map_err(|why| format!("'{}': {why}", entry.name))?;
        if apis.iter().any(|known| known.id == api.id) {
            return Err(format!("the id {} is declared twice", entry.id));
        }
        apis.push(api);
    }
    Ok(apis)
}

fn read(entry: &GatewayApiConfig) -> Result<ApiSpec, String> {
    let path: CredentialResolutionPath = serde_json::from_value(entry.credential_path.clone())
        .map_err(|e| format!("credential_path: {e}"))?;
    if !matches!(path, CredentialResolutionPath::UserBound { .. }) {
        return Err(
            "credential_path must be UserBound: an API stored for everybody holds no credential, \
             and each call carries its person's connection"
                .to_string(),
        );
    }
    let text = std::fs::read_to_string(&entry.openapi)
        .map_err(|e| format!("openapi {}: {e}", entry.openapi))?;
    // JSON is YAML too.
    let raw: serde_json::Value =
        serde_norway::from_str(&text).map_err(|e| format!("openapi {}: {e}", entry.openapi))?;
    let operations = parse_operations(&raw).map_err(|e| e.to_string())?;
    let api = ApiSpec::new(
        entry.name.clone(),
        entry.base_url.clone(),
        None,
        raw,
        operations,
        path,
    )
    .map_err(|e| e.to_string())?;
    Ok(ApiSpec {
        id: ApiSpecId(entry.id),
        ..api
    })
}

/// Store each declared API that is not stored yet, and say of each other one
/// why it was not loaded. A stored API is never replaced, and none is removed:
/// a registration may still name it.
pub async fn sync_declared_apis(
    specs: &dyn ApiSpecRepository,
    events: &dyn EventStore,
    declared: &[ApiSpec],
) -> Vec<String> {
    let mut refused = Vec::new();
    for api in declared {
        if let Err(why) = store(specs, events, api).await {
            refused.push(format!(
                "the API '{}' ({}) was not loaded: {why}",
                api.name, api.id.0
            ));
        }
    }
    refused
}

async fn store(
    specs: &dyn ApiSpecRepository,
    events: &dyn EventStore,
    api: &ApiSpec,
) -> Result<(), GatewayError> {
    // Inserted first and compared after: another gateway may start just now
    // and declare another text under this id.
    if !specs.insert(api.clone()).await? {
        let stored = specs.find_by_id(api.id).await?;
        let same = match &stored {
            Some(stored) => content(stored)? == content(api)?,
            None => false,
        };
        if same {
            return Ok(());
        }
        return Err(GatewayError::Conflict(
            "its id is stored with other content; declare what changed under a new id and a new name"
                .to_string(),
        ));
    }
    let event = GatewayEvent::ApiSpecRegistered {
        spec_id: api.id,
        name: api.name.clone(),
        registered_by: "configuration".to_string(),
        registered_at: chrono::Utc::now(),
    };
    events
        .append_event("ApiSpecRegistered", &serde_json::to_value(event)?)
        .await
}

/// All that a call of `api` rests on.
fn content(api: &ApiSpec) -> Result<serde_json::Value, GatewayError> {
    Ok(serde_json::json!([
        api.name,
        api.base_url,
        api.raw_spec,
        serde_json::to_value(&api.operations)?,
        serde_json::to_value(&api.credential_path)?,
        api.tenant_id,
    ]))
}
