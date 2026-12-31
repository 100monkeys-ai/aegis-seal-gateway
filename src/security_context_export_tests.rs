//! The operator-only export of tenants' security contexts (AEGIS DEC-168 C6
//! and C7 step 4; aegis-architecture ITEM-247).
//!
//! The orchestrator imports the gateway's tenant-created contexts (`source =
//! api`, `tenant_id` set) once, through an export the gateway keeps for one
//! release. Only the system operator (an operator token with no tenant)
//! reads it. It carries every tenant's own contexts, whole, with tenant and
//! name, and no global one (built-ins and the configuration's are mapped by
//! C4, never imported). A tenant's operator is refused.

use crate::domain::{
    Capability, CliEgress, CliEgressMode, SecurityContext, SecurityContextRepository,
    SecurityContextSource,
};
use crate::infrastructure::errors::GatewayError;
use crate::infrastructure::persistence::sqlite::SqliteStore;
use crate::infrastructure::security_contexts::default_security_contexts;
use crate::presentation::control_plane::tenant_context_export;

fn context(name: &str, tenant: Option<&str>, source: SecurityContextSource) -> SecurityContext {
    SecurityContext {
        name: name.to_string(),
        capabilities: vec![Capability {
            tool_pattern: "wrangler-pages-deploy".to_string(),
            path_allowlist: None,
            command_allowlist: None,
            subcommand_allowlist: None,
            domain_allowlist: None,
            max_response_size: None,
            rate_limit: None,
        }],
        deny_list: vec!["fs.delete".to_string()],
        description: format!("{name} of {tenant:?}"),
        tenant_id: tenant.map(str::to_string),
        cli_egress: CliEgress {
            mode: CliEgressMode::Open,
        },
        source,
    }
}

async fn store() -> (SqliteStore, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("gw-export-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let url = format!("sqlite://{}", dir.join("gateway.db").display());
    let store = SqliteStore::new(&url).await.expect("a store");
    for builtin in default_security_contexts() {
        store.save(builtin).await.expect("a built-in");
    }
    store
        .save(context("pages-deploy", None, SecurityContextSource::Config))
        .await
        .expect("a configuration context");
    store
        .save(context(
            "deploy-docs",
            Some("acme"),
            SecurityContextSource::Api,
        ))
        .await
        .expect("acme's context");
    store
        .save(context(
            "deploy-docs",
            Some("globex"),
            SecurityContextSource::Api,
        ))
        .await
        .expect("globex's context of the same name");
    store
        .save(context(
            "scrape",
            Some("globex"),
            SecurityContextSource::Api,
        ))
        .await
        .expect("globex's second context");
    (store, dir)
}

/// The system operator reads every tenant's own contexts, whole, and no
/// global one.
#[tokio::test]
async fn the_system_operator_exports_every_tenants_own_contexts_and_no_global() {
    let (store, dir) = store().await;
    let exported = tenant_context_export(None, &store)
        .await
        .expect("the system operator reads the export");
    let mut keys: Vec<(String, String)> = exported
        .iter()
        .map(|c| (c.tenant_id.clone().expect("a tenant's"), c.name.clone()))
        .collect();
    keys.sort();
    assert_eq!(
        keys,
        vec![
            ("acme".to_string(), "deploy-docs".to_string()),
            ("globex".to_string(), "deploy-docs".to_string()),
            ("globex".to_string(), "scrape".to_string()),
        ]
    );
    let acme = exported
        .iter()
        .find(|c| c.tenant_id.as_deref() == Some("acme"))
        .expect("acme's row");
    assert_eq!(acme.cli_egress.mode, CliEgressMode::Open);
    assert_eq!(acme.capabilities[0].tool_pattern, "wrangler-pages-deploy");
    assert_eq!(acme.deny_list, vec!["fs.delete".to_string()]);
    assert_eq!(acme.source, SecurityContextSource::Api);
    assert!(
        exported.iter().all(|c| c.tenant_id.is_some()),
        "built-ins and the configuration's contexts are never exported"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A tenant's operator is refused, so no tenant reads another's contexts
/// through the export.
#[tokio::test]
async fn a_tenants_operator_is_refused_the_export() {
    let (store, dir) = store().await;
    for tenant in ["acme", "globex"] {
        assert!(
            matches!(
                tenant_context_export(Some(tenant), &store).await,
                Err(GatewayError::Forbidden)
            ),
            "{tenant}'s operator is refused"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
