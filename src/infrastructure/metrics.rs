// Copyright (c) 2026 100monkeys.ai
// SPDX-License-Identifier: AGPL-3.0
//! Prometheus metrics exporter and shared metric helpers (ADR-058).
//!
//! # Code Quality Principles
//!
//! - Keep metric names stable and label cardinality bounded.
//! - **Never** label metrics with `tenant_id`, `agent_id`, `execution_id`,
//!   `workflow_id`, or `iteration_id` — these are unbounded identifiers and
//!   would explode Prometheus cardinality.
//! - The `tool_name` label MUST be the canonical registered name resolved
//!   from the tool registry, never user-supplied input.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use metrics_exporter_prometheus::{Matcher, PrometheusBuilder};

use crate::domain::{purge_expired_sessions, PolicyViolation, SealSessionRepository};

/// Default bind address for the Prometheus scrape endpoint (loopback only).
///
/// Binding `0.0.0.0` would expose the unauthenticated scrape endpoint to the
/// network and requires an external authenticating reverse proxy.
const DEFAULT_METRICS_BIND: &str = "127.0.0.1";
const DEFAULT_METRICS_PORT: u16 = 9092;

/// Initialize the Prometheus exporter and install the global recorder.
///
/// Binds an HTTP listener at `${METRICS_BIND:-127.0.0.1}:${METRICS_PORT:-9092}`
/// and configures histogram buckets for any metric whose name ends in
/// `_duration_seconds`.
pub fn init_metrics() -> anyhow::Result<()> {
    let bind = std::env::var("METRICS_BIND").unwrap_or_else(|_| DEFAULT_METRICS_BIND.to_string());
    let port: u16 = match std::env::var("METRICS_PORT") {
        Ok(value) => value
            .parse()
            .map_err(|e| anyhow::anyhow!("Invalid METRICS_PORT={value}: {e}"))?,
        Err(_) => DEFAULT_METRICS_PORT,
    };

    let addr: SocketAddr = format!("{bind}:{port}")
        .parse()
        .map_err(|e| anyhow::anyhow!("Invalid metrics bind address {bind}:{port}: {e}"))?;

    PrometheusBuilder::new()
        .with_http_listener(addr)
        .set_buckets_for_metric(
            Matcher::Suffix("_duration_seconds".to_string()),
            &[
                0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
            ],
        )?
        .install()?;

    register_descriptors();

    tracing::info!("Prometheus metrics exporter listening on {}", addr);
    Ok(())
}

/// The commit CI built this executable from (`AEGIS_BUILD_COMMIT` at build
/// time, passed into the image build by docker-publish); absent for a local
/// build.
const BUILD_COMMIT: Option<&str> = option_env!("AEGIS_BUILD_COMMIT");

/// The labels of the `aegis_gateway_build_info` gauge: which build this
/// gateway runs. The commit is `unknown` for a build that names none.
fn build_info_labels(version: &str, commit: Option<&str>) -> Vec<metrics::Label> {
    let commit = commit.filter(|c| !c.is_empty()).unwrap_or("unknown");
    vec![
        metrics::Label::new("version", version.to_string()),
        metrics::Label::new("commit", commit.to_string()),
    ]
}

/// Pre-register metric descriptors so they appear in scrapes before the first
/// event is recorded. The `metrics` crate deduplicates registrations by name,
/// so subsequent emissions reuse the same handles.
fn register_descriptors() {
    metrics::gauge!(
        "aegis_gateway_build_info",
        build_info_labels(env!("CARGO_PKG_VERSION"), BUILD_COMMIT)
    )
    .set(1.0);
    metrics::counter!("aegis_seal_attestations_total", "outcome" => "ok").absolute(0);
    metrics::counter!("aegis_seal_signature_failures_total").absolute(0);
    metrics::gauge!("aegis_seal_sessions_active").set(0.0);
    metrics::counter!("aegis_seal_sessions_purged_total").absolute(0);
}

/// Spawn a background task that polls the active SEAL session count from the
/// repository and exports it as the `aegis_seal_sessions_active` gauge.
///
/// Polling is used (instead of incrementing/decrementing on
/// upsert/delete) so the gauge remains accurate across restarts, expirations,
/// and direct database modifications. It asks for a count: until 2026-12-13 it
/// read every Active row, expired ones included, to take their length, a
/// full read of about 8,700 rows every 15 s on each production member.
pub fn spawn_session_gauge_task(repo: Arc<dyn SealSessionRepository>) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(15));
        loop {
            interval.tick().await;
            match repo.count_active(chrono::Utc::now()).await {
                Ok(active) => {
                    metrics::gauge!("aegis_seal_sessions_active").set(active as f64);
                }
                Err(e) => {
                    tracing::warn!("active session gauge refresh failed: {e}");
                }
            }
        }
    });
}

/// Hold an expired session this long before purging it, so
/// `GET /v1/seal/sessions/{execution_id}` still shows a session that has just
/// expired. Invocation refuses it from its expiry on either way.
pub const SESSION_PURGE_GRACE: chrono::Duration = chrono::Duration::hours(1);
/// How often the purge runs.
const SESSION_PURGE_EVERY: Duration = Duration::from_secs(300);
/// Pause between batches of one purge.
const SESSION_PURGE_PAUSE: Duration = Duration::from_millis(500);

/// Spawn a background task that runs [`run_session_purge`] at once and then
/// every [`SESSION_PURGE_EVERY`]. Nothing removed expired sessions before
/// 2026-12-13.
pub fn spawn_session_purge_task(repo: Arc<dyn SealSessionRepository>) {
    tokio::spawn(async move {
        // `interval`'s first tick completes at once: the first purge runs as
        // the gateway starts, not an interval later.
        let mut interval = tokio::time::interval(SESSION_PURGE_EVERY);
        loop {
            interval.tick().await;
            let _ = run_session_purge(repo.as_ref(), chrono::Utc::now()).await;
        }
    });
}

/// One purge: deletes the sessions expired more than [`SESSION_PURGE_GRACE`]
/// before `now`, adds them to `aegis_seal_sessions_purged_total`, and logs
/// at INFO how many it deleted, none included. Every gateway on a database
/// runs it, so most runs find nothing: the one that started first deletes
/// the backlog, and a run that logged nothing would read as a purge that
/// never ran (2026-12-13: node-1's gateway, started after the VM's, had
/// nothing to delete and said nothing).
pub async fn run_session_purge(
    repo: &dyn SealSessionRepository,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<u64, crate::infrastructure::errors::GatewayError> {
    let before = now - SESSION_PURGE_GRACE;
    match purge_expired_sessions(repo, before, SESSION_PURGE_PAUSE).await {
        Ok(removed) => {
            record_sessions_purged(removed);
            tracing::info!(
                removed,
                "SEAL session purge: deleted {removed} sessions expired before {before}"
            );
            Ok(removed)
        }
        Err(e) => {
            tracing::warn!("SEAL session purge failed: {e}");
            Err(e)
        }
    }
}

/// Add `removed` to the `aegis_seal_sessions_purged_total` counter.
pub fn record_sessions_purged(removed: u64) {
    metrics::counter!("aegis_seal_sessions_purged_total").increment(removed);
}

/// Map a [`PolicyViolation`] to a stable, low-cardinality `violation_type` label
/// value for the `aegis_tool_policy_violations_total` counter.
pub fn policy_violation_type(violation: &PolicyViolation) -> &'static str {
    match violation {
        PolicyViolation::ToolNotAllowed { .. } => "tool_not_allowed",
        PolicyViolation::ToolDenied { .. } => "tool_denied",
        PolicyViolation::PathOutsideBoundary { .. } => "path_outside_boundary",
        PolicyViolation::DomainNotAllowed { .. } => "domain_not_allowed",
        PolicyViolation::CommandNotAllowed { .. } => "command_not_allowed",
        PolicyViolation::SubcommandNotAllowed { .. } => "subcommand_not_allowed",
        PolicyViolation::ConcurrentExecLimitExceeded { .. } => "concurrent_exec_limit_exceeded",
        PolicyViolation::OutputSizeLimitExceeded { .. } => "output_size_limit_exceeded",
    }
}

/// Record a `aegis_tool_policy_violations_total` event.
pub fn record_policy_violation(violation: &PolicyViolation) {
    metrics::counter!(
        "aegis_tool_policy_violations_total",
        "violation_type" => policy_violation_type(violation)
    )
    .increment(1);
}

/// Record an attestation outcome.
///
/// `outcome` MUST be one of: `"ok"`, `"signature_invalid"`, `"replay"`,
/// `"expired"`, `"unauthorized"`, `"context_mismatch"`, `"tool_not_allowed"`,
/// `"forbidden"`, `"malformed"`. Use stable strings only.
pub fn record_attestation(outcome: &'static str) {
    metrics::counter!(
        "aegis_seal_attestations_total",
        "outcome" => outcome
    )
    .increment(1);
}

/// Record a SEAL signature verification failure.
pub fn record_signature_failure() {
    metrics::counter!("aegis_seal_signature_failures_total").increment(1);
}

/// Record a tool invocation outcome and duration.
///
/// `tool_name` MUST be the canonical registered tool name (never raw user
/// input). `path` distinguishes the dispatch path: `"native"`, `"cli"`, or
/// `"workflow"`. `status` is `"ok"` or `"error"`.
pub fn record_tool_invocation(
    tool_name: &str,
    path: &'static str,
    status: &'static str,
    duration_secs: f64,
) {
    metrics::counter!(
        "aegis_tool_invocations_total",
        "tool_name" => tool_name.to_string(),
        "path" => path,
        "status" => status
    )
    .increment(1);

    metrics::histogram!(
        "aegis_tool_invocation_duration_seconds",
        "tool_name" => tool_name.to_string(),
        "path" => path
    )
    .record(duration_secs);
}

#[cfg(test)]
mod session_purge_tests {
    use super::*;
    use crate::domain::{SealSessionRecord, SealSessionStatus};
    use crate::infrastructure::persistence::sqlite::SqliteStore;
    use std::sync::Mutex;

    async fn store_with(
        expired: &[(&str, chrono::Duration)],
    ) -> (Arc<SqliteStore>, std::path::PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("aegis-seal-gateway-purge-{}", uuid::Uuid::new_v4()));
        let url = format!("sqlite://{}", dir.join("gateway.db").display());
        let store = Arc::new(SqliteStore::new(&url).await.expect("a store"));
        for (id, ago) in expired {
            SealSessionRepository::save(
                store.as_ref(),
                SealSessionRecord {
                    execution_id: id.to_string(),
                    agent_id: "agent".to_string(),
                    security_context: "ctx".to_string(),
                    public_key_b64: "AAAA".to_string(),
                    security_token: "token".to_string(),
                    session_status: SealSessionStatus::Active,
                    expires_at: chrono::Utc::now() - *ago,
                    allowed_tool_patterns: vec!["*".to_string()],
                    tenant_id: None,
                },
            )
            .await
            .expect("save");
        }
        (store, dir)
    }

    /// **The purge task runs once as the gateway starts**, not an interval
    /// (five minutes) later: a session expired long ago is gone within two
    /// seconds of spawning it.
    #[tokio::test]
    async fn the_purge_task_runs_as_soon_as_it_is_spawned() {
        let (store, dir) = store_with(&[("old", chrono::Duration::hours(3))]).await;
        spawn_session_purge_task(store.clone());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut gone = false;
        while std::time::Instant::now() < deadline {
            if store
                .find_by_execution_id("old")
                .await
                .expect("find")
                .is_none()
            {
                gone = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            gone,
            "the purge task had not run two seconds after it was spawned"
        );
    }

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// **Every run logs at INFO how many it deleted, none included**, so a
    /// gateway whose purge found nothing (another got there first) still
    /// shows that it ran.
    ///
    /// The log is captured from a subscriber this test sets for its own
    /// thread, while other tests run purges on threads with none (the purge
    /// task's own test does). Whichever thread reaches the purge's log line
    /// first fixes, once per process, whether that line is ever logged, and
    /// a thread with no subscriber fixes "never": this test then captured
    /// nothing, whenever another test's purge got there first. Here a thread
    /// with no subscriber always gets there first, and the test keeps a
    /// second dispatcher registered: with more than one, tracing-core asks
    /// every registered dispatcher, this test's included, not the default of
    /// whichever thread happens to arrive first.
    #[tokio::test]
    async fn every_purge_logs_its_count_at_info_even_when_it_is_zero() {
        let (store, dir) = store_with(&[("old", chrono::Duration::hours(3))]).await;
        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());

        std::thread::spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a runtime")
                .block_on(async {
                    let (elsewhere, dir) = store_with(&[]).await;
                    let purged = run_session_purge(elsewhere.as_ref(), chrono::Utc::now()).await;
                    let _ = std::fs::remove_dir_all(&dir);
                    purged
                })
        })
        .join()
        .expect("the purge on a thread with no subscriber")
        .expect("that purge");

        let first = run_session_purge(store.as_ref(), chrono::Utc::now())
            .await
            .expect("first");
        let second = run_session_purge(store.as_ref(), chrono::Utc::now())
            .await
            .expect("second");
        let _ = std::fs::remove_dir_all(&dir);

        let logged = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
        assert_eq!((first, second), (1, 0));
        assert!(
            logged.contains("INFO") && logged.contains("deleted 1 sessions"),
            "{logged}"
        );
        assert!(
            logged.contains("deleted 0 sessions"),
            "a purge that found nothing logged nothing: {logged}"
        );
    }

    /// **`aegis_seal_sessions_purged_total` counts the sessions purged**, so
    /// the purge is visible in a scrape without the database's credential.
    #[test]
    fn the_purged_counter_adds_what_each_purge_deleted() {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        metrics::with_local_recorder(&recorder, || {
            record_sessions_purged(8_710);
            record_sessions_purged(0);
            record_sessions_purged(3);
        });
        let scraped = handle.render();
        assert!(
            scraped
                .lines()
                .any(|l| l.trim() == "aegis_seal_sessions_purged_total 8713"),
            "{scraped}"
        );
    }
}

#[cfg(test)]
mod session_gauge_tests {
    use super::*;
    use crate::domain::SealSessionRecord;
    use crate::infrastructure::errors::GatewayError;
    use async_trait::async_trait;
    use chrono::{DateTime, Utc};
    use std::sync::Mutex;

    /// A session store that only notes which of its methods were called.
    #[derive(Default)]
    struct Recording(Mutex<Vec<&'static str>>);

    impl Recording {
        fn note(&self, method: &'static str) {
            self.0.lock().expect("calls").push(method);
        }
        fn calls(&self) -> Vec<&'static str> {
            self.0.lock().expect("calls").clone()
        }
    }

    #[async_trait]
    impl SealSessionRepository for Recording {
        async fn save(&self, _session: SealSessionRecord) -> Result<(), GatewayError> {
            self.note("save");
            Ok(())
        }
        async fn find_by_execution_id(
            &self,
            _execution_id: &str,
        ) -> Result<Option<SealSessionRecord>, GatewayError> {
            self.note("find_by_execution_id");
            Ok(None)
        }
        async fn list_active_for_tenant(
            &self,
            _tenant_id: Option<&str>,
        ) -> Result<Vec<SealSessionRecord>, GatewayError> {
            self.note("list_active_for_tenant");
            Ok(Vec::new())
        }
        async fn delete_by_execution_id(&self, _execution_id: &str) -> Result<bool, GatewayError> {
            self.note("delete_by_execution_id");
            Ok(false)
        }
        async fn count_active(&self, _now: DateTime<Utc>) -> Result<u64, GatewayError> {
            self.note("count_active");
            Ok(0)
        }
        async fn purge_expired_batch(
            &self,
            _before: DateTime<Utc>,
            _limit: u32,
        ) -> Result<u64, GatewayError> {
            self.note("purge_expired_batch");
            Ok(0)
        }
    }

    /// **The active-session gauge counts in the database and loads no
    /// session.** Until 2026-12-13 it listed every Active row, token included,
    /// every 15 s on every member: PlanetScale's top query of its week. The
    /// only call the gauge may make is `count_active`.
    #[tokio::test]
    async fn the_session_gauge_counts_and_loads_no_rows() {
        let store = Arc::new(Recording::default());
        spawn_session_gauge_task(store.clone());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while store.calls().is_empty() && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let calls = store.calls();
        assert!(
            !calls.is_empty(),
            "the gauge had not refreshed two seconds after it was spawned"
        );
        assert!(
            calls.iter().all(|method| *method == "count_active"),
            "the gauge called {calls:?}; it may only ask count_active"
        );
    }
}

#[cfg(test)]
mod build_info_tests {
    use super::build_info_labels;

    fn label(commit: Option<&str>, key: &str) -> Option<String> {
        build_info_labels("1.2.0-beta", commit)
            .into_iter()
            .find(|label| label.key() == key)
            .map(|label| label.value().to_string())
    }

    /// A host's gateway commit is read from its metrics:
    /// `aegis_gateway_build_info` names the commit CI built the running
    /// executable from, and the version.
    #[test]
    fn build_info_names_the_commit_the_gateway_runs() {
        let sha = "efbc6aa3e2f127d00f02cc737e1dbe28f6434a27";
        assert_eq!(
            label(Some(sha), "commit").as_deref(),
            Some(sha),
            "aegis_gateway_build_info does not name the commit"
        );
        assert_eq!(label(Some(sha), "version").as_deref(), Some("1.2.0-beta"));
    }

    /// A local build names no commit, and an image built without the build
    /// argument names an empty one: both read `unknown`, never an empty label.
    #[test]
    fn a_build_that_names_no_commit_reads_unknown() {
        assert_eq!(label(None, "commit").as_deref(), Some("unknown"));
        assert_eq!(label(Some(""), "commit").as_deref(), Some("unknown"));
    }
}
