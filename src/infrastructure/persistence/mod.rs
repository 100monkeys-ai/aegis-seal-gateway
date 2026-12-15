use async_trait::async_trait;

use crate::infrastructure::errors::GatewayError;

pub mod postgres;
pub mod sqlite;

#[async_trait]
pub trait EventStore: Send + Sync {
    async fn append_event(
        &self,
        event_type: &str,
        payload: &serde_json::Value,
    ) -> Result<(), GatewayError>;
}

/// The `ON CONFLICT` target of a name in `tenant`'s namespace: one of the two
/// partial unique indexes of migration 0004 (and of `schema.sql`), `(tenant_id, name)` over a
/// tenant's rows or `(name)` over the global rows.
pub(crate) fn name_conflict_target(tenant: Option<&str>) -> &'static str {
    match tenant {
        Some(_) => "(tenant_id, name) WHERE tenant_id IS NOT NULL",
        None => "(name) WHERE tenant_id IS NULL",
    }
}
