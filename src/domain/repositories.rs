use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::domain::SecurityContext;
use crate::domain::{
    ApiSpec, ApiSpecId, ApiSpecSummary, EphemeralCliTool, EphemeralCliToolSummary, SpecForCalls,
    ToolWorkflow, ToolWorkflowSummary, WorkflowId,
};
use crate::infrastructure::errors::GatewayError;

#[async_trait]
pub trait ToolWorkflowRepository: Send + Sync {
    async fn save(&self, workflow: ToolWorkflow) -> Result<(), GatewayError>;
    async fn find_by_id(&self, id: WorkflowId) -> Result<Option<ToolWorkflow>, GatewayError>;
    /// The registration `name` names for `tenant`: the tenant's own, else the
    /// global one (`tenant_id IS NULL`). With no tenant, only a global one.
    async fn find_by_name(
        &self,
        tenant: Option<&str>,
        name: &str,
    ) -> Result<Option<ToolWorkflow>, GatewayError>;
    /// List workflows visible to `tenant_id`: the tenant's own rows, and each
    /// global row (`tenant_id IS NULL`) whose name the tenant does not hold
    /// itself, so the list shows what each name resolves to. Pass `None` to
    /// return only global rows.
    async fn list_for_tenant(
        &self,
        tenant_id: Option<&str>,
    ) -> Result<Vec<ToolWorkflowSummary>, GatewayError>;
    async fn delete(&self, id: WorkflowId) -> Result<(), GatewayError>;
}

#[async_trait]
pub trait ApiSpecRepository: Send + Sync {
    async fn save(&self, spec: ApiSpec) -> Result<(), GatewayError>;
    /// Store `spec` where nothing is stored under its id, in one act; whether
    /// it was stored. What is there already is left as it is.
    async fn insert(&self, spec: ApiSpec) -> Result<bool, GatewayError>;
    /// The spec with its document, for the view that shows it and for the
    /// comparison with one the configuration declares. Everything else reads
    /// [`Self::find_for_calls`].
    async fn find_by_id(&self, id: ApiSpecId) -> Result<Option<ApiSpec>, GatewayError>;
    /// The spec without its document, which is not read from the database.
    async fn find_for_calls(&self, id: ApiSpecId) -> Result<Option<SpecForCalls>, GatewayError>;
    /// As [`Self::find_for_calls`], by the URL it was registered from.
    async fn find_by_source_url(&self, url: &str) -> Result<Option<SpecForCalls>, GatewayError>;
    /// List specs visible to `tenant_id`: the tenant's own rows, and each
    /// global row (`tenant_id IS NULL`) whose name the tenant does not hold
    /// itself, so the list shows what each name resolves to. Pass `None` to
    /// return only global rows.
    async fn list_for_tenant(
        &self,
        tenant_id: Option<&str>,
    ) -> Result<Vec<ApiSpecSummary>, GatewayError>;
    async fn delete(&self, id: ApiSpecId) -> Result<(), GatewayError>;
}

#[async_trait]
pub trait EphemeralCliToolRepository: Send + Sync {
    /// Insert or replace the tool named `tool.name` in `tool.tenant_id`'s
    /// namespace.
    async fn save(&self, tool: EphemeralCliTool) -> Result<(), GatewayError>;
    /// The registration `name` names for `tenant`: the tenant's own, else the
    /// global one (`tenant_id IS NULL`). With no tenant, only a global one.
    async fn find_by_name(
        &self,
        tenant: Option<&str>,
        name: &str,
    ) -> Result<Option<EphemeralCliTool>, GatewayError>;
    /// List CLI tools visible to `tenant_id`: the tenant's own rows, and each
    /// global row (`tenant_id IS NULL`) whose name the tenant does not hold
    /// itself, so the list shows what each name resolves to. Pass `None` to
    /// return only global rows.
    async fn list_for_tenant(
        &self,
        tenant_id: Option<&str>,
    ) -> Result<Vec<EphemeralCliToolSummary>, GatewayError>;
    /// Delete the tool named `name` in `tenant`'s own namespace (with no
    /// tenant, the global one); never another namespace's.
    async fn delete(&self, tenant: Option<&str>, name: &str) -> Result<(), GatewayError>;
}

#[async_trait]
pub trait SealSessionRepository: Send + Sync {
    /// Insert or replace the session of `session.execution_id`. One saved with
    /// no volumes named (`None`) keeps those it has.
    async fn save(&self, session: SealSessionRecord) -> Result<(), GatewayError>;
    async fn find_by_execution_id(
        &self,
        execution_id: &str,
    ) -> Result<Option<SealSessionRecord>, GatewayError>;
    /// List active sessions visible to `tenant_id`: status Active and not yet
    /// expired. Pass `None` to return all active sessions.
    async fn list_active_for_tenant(
        &self,
        tenant_id: Option<&str>,
    ) -> Result<Vec<SealSessionRecord>, GatewayError>;
    async fn delete_by_execution_id(&self, execution_id: &str) -> Result<bool, GatewayError>;
    /// How many sessions are Active and unexpired at `now`, counted in the
    /// database: no row leaves it.
    async fn count_active(&self, now: DateTime<Utc>) -> Result<u64, GatewayError>;
    /// Delete at most `limit` sessions, of any status, whose expiry is before
    /// `before`; the number deleted. One batch: [`purge_expired_sessions`]
    /// loops it.
    async fn purge_expired_batch(
        &self,
        before: DateTime<Utc>,
        limit: u32,
    ) -> Result<u64, GatewayError>;
}

/// A session's expiry as the gateway stores it: chrono's RFC 3339 in UTC
/// (`…+00:00`). Both stores keep `expires_at` as this text and compare it as
/// text, byte by byte (SQLite's BINARY, Postgres `COLLATE "C"`). That is
/// chronological for this format: the same width up to the seconds, and a
/// fraction of 0, 3, 6 or 9 digits whose absence sorts first (`+` < `.` <
/// digits).
pub fn session_expiry_text(at: DateTime<Utc>) -> String {
    at.to_rfc3339()
}

/// Rows per batch of [`purge_expired_sessions`].
pub const SESSION_PURGE_BATCH: u32 = 1000;

/// Delete every session whose expiry is before `before`, a batch of
/// [`SESSION_PURGE_BATCH`] at a time with `pause` between batches, so a large
/// first purge never holds a pooled connection for long nor arrives as one
/// burst. Several gateways may run it on one database at once: each batch is
/// a plain `DELETE` of rows already dead, so a row another gateway removed
/// first is simply not counted here. Returns the number this caller deleted.
pub async fn purge_expired_sessions(
    repo: &dyn SealSessionRepository,
    before: DateTime<Utc>,
    pause: std::time::Duration,
) -> Result<u64, GatewayError> {
    let mut total = 0u64;
    loop {
        let removed = repo
            .purge_expired_batch(before, SESSION_PURGE_BATCH)
            .await?;
        total += removed;
        if removed < u64::from(SESSION_PURGE_BATCH) {
            return Ok(total);
        }
        tokio::time::sleep(pause).await;
    }
}

#[async_trait]
pub trait SecurityContextRepository: Send + Sync {
    /// Insert or replace the context named `context.name` in
    /// `context.tenant_id`'s namespace.
    async fn save(&self, context: SecurityContext) -> Result<(), GatewayError>;
    /// The registration `name` names for `tenant`: the tenant's own, else the
    /// global one (`tenant_id IS NULL`). With no tenant, only a global one.
    async fn find_by_name(
        &self,
        tenant: Option<&str>,
        name: &str,
    ) -> Result<Option<SecurityContext>, GatewayError>;
    /// List security contexts visible to `tenant_id`: the tenant's own rows, and each
    /// global row (`tenant_id IS NULL`) whose name the tenant does not hold
    /// itself, so the list shows what each name resolves to. Pass `None` to
    /// return only global rows.
    async fn list_for_tenant(
        &self,
        tenant_id: Option<&str>,
    ) -> Result<Vec<SecurityContext>, GatewayError>;
    /// Remove the context `name` in `tenant`'s namespace (`None`: the
    /// global one), if there is one.
    async fn delete(&self, tenant: Option<&str>, name: &str) -> Result<(), GatewayError>;
    /// Every tenant's own contexts (`tenant_id` set, `source = api`), by
    /// tenant then name, for the operator-only export the orchestrator
    /// imports once (AEGIS DEC-168 C6, C7 step 4). No global row.
    async fn list_tenant_contexts(&self) -> Result<Vec<SecurityContext>, GatewayError>;
}

#[async_trait]
pub trait JtiRepository: Send + Sync {
    /// Record a signed message: the `jti` of the token it was sent under and
    /// the SHA-256 of the bytes its signature covers. Returns `true` for the
    /// first one and `false` for a copy (replay); of copies that arrive
    /// together, one is the first.
    async fn record_message(
        &self,
        jti: &str,
        message_sha256: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<bool, GatewayError>;

    /// Remove expired entries (called by periodic maintenance).
    async fn cleanup_expired(&self) -> Result<u64, GatewayError>;
}

/// A SEAL session as the gateway stores it, its bearer `security_token`
/// included. Not `Serialize`: no response may carry the token, so a session
/// leaves the gateway only as a [`SealSessionView`].
#[derive(Debug, Clone)]
pub struct SealSessionRecord {
    pub execution_id: String,
    pub agent_id: String,
    pub security_context: String,
    pub public_key_b64: String,
    pub security_token: String,
    pub session_status: SealSessionStatus,
    pub expires_at: DateTime<Utc>,
    pub allowed_tool_patterns: Vec<String>,
    /// Tenant slug that owns this session. `None` = system/internal session.
    pub tenant_id: Option<String>,
    /// The volumes its execution holds, the only ones a CLI tool it calls may
    /// mount. `None` until the orchestrator names them.
    pub volumes: Option<Vec<SessionVolume>>,
}

/// A volume an execution holds, as the orchestrator names it when it
/// registers the session (zaru ITEM-1795).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct SessionVolume {
    pub volume_id: String,
    pub mount_path: String,
    pub read_only: bool,
}

impl SealSessionRecord {
    /// Whether an operator bound to `tenant` may see this session: by the
    /// list's own rule, its tenant's sessions and the system's (no tenant).
    /// An operator bound to no tenant sees every session.
    pub fn visible_to(&self, tenant: Option<&str>) -> bool {
        match (tenant, self.tenant_id.as_deref()) {
            (None, _) | (_, None) => true,
            (Some(caller), Some(owner)) => caller == owner,
        }
    }
}

/// A SEAL session as the operator plane answers it: the record without its
/// `security_token`.
#[derive(Debug, Clone, Serialize)]
pub struct SealSessionView {
    pub execution_id: String,
    pub agent_id: String,
    pub security_context: String,
    pub public_key_b64: String,
    pub session_status: SealSessionStatus,
    pub expires_at: DateTime<Utc>,
    pub allowed_tool_patterns: Vec<String>,
    pub tenant_id: Option<String>,
}

impl From<SealSessionRecord> for SealSessionView {
    fn from(record: SealSessionRecord) -> Self {
        Self {
            execution_id: record.execution_id,
            agent_id: record.agent_id,
            security_context: record.security_context,
            public_key_b64: record.public_key_b64,
            session_status: record.session_status,
            expires_at: record.expires_at,
            allowed_tool_patterns: record.allowed_tool_patterns,
            tenant_id: record.tenant_id,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, utoipa::ToSchema)]
pub enum SealSessionStatus {
    Active,
    Expired,
    Revoked,
}

#[cfg(test)]
mod session_expiry_tests {
    use super::session_expiry_text;
    use chrono::{TimeZone, Utc};

    /// **The stores compare `expires_at` as text, so the text must sort as the
    /// time does.** chrono writes a fraction of 0, 3, 6 or 9 digits, so values
    /// one second apart can differ in length; byte order must still be
    /// chronological, and every value must be UTC (`+00:00`).
    #[test]
    fn expiry_text_is_utc_and_sorts_chronologically() {
        let base = Utc.with_ymd_and_hms(2026, 12, 13, 9, 59, 59).unwrap();
        let mut times: Vec<_> = [
            0i64,
            1,
            120,
            500_000,
            999_999_999,
            1_000_000_000,
            1_000_000_001,
            1_500_000_000,
            61_000_000_000,
        ]
        .iter()
        .map(|ns| base + chrono::Duration::nanoseconds(*ns))
        .collect();
        times.push(Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap());
        times.push(Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap());

        for t in &times {
            let text = session_expiry_text(*t);
            assert!(text.ends_with("+00:00"), "{text} is not written in UTC");
        }
        let mut by_time = times.clone();
        by_time.sort();
        let mut by_text = times.clone();
        by_text.sort_by_key(|t| session_expiry_text(*t));
        assert_eq!(
            by_text, by_time,
            "the stored text does not sort as the time does"
        );
    }
}
