use crate::domain::config_manifest::GatewaySecurityContextConfig;
use crate::domain::{
    Capability, SecurityContext, SecurityContextRepository, SecurityContextSource,
};
use crate::infrastructure::errors::GatewayError;

pub fn default_security_contexts() -> Vec<SecurityContext> {
    vec![
        SecurityContext {
            source: Default::default(),
            cli_egress: Default::default(),
            name: "aegis-system-default".to_string(),
            capabilities: vec![Capability {
                tool_pattern: "*".to_string(),
                path_allowlist: None,
                command_allowlist: None,
                subcommand_allowlist: None,
                domain_allowlist: None,
                max_response_size: None,
                rate_limit: None,
            }],
            deny_list: vec![],
            description: "Unrestricted default context allowing all tools".to_string(),
            tenant_id: None,
        },
        SecurityContext {
            source: Default::default(),
            cli_egress: Default::default(),
            name: "internal".to_string(),
            capabilities: vec![
                Capability {
                    tool_pattern: "*".to_string(),
                    path_allowlist: None,
                    command_allowlist: None,
                    subcommand_allowlist: None,
                    domain_allowlist: None,
                    max_response_size: None,
                    rate_limit: None,
                },
                Capability {
                    tool_pattern: "credentials.*".to_string(),
                    path_allowlist: None,
                    command_allowlist: None,
                    subcommand_allowlist: None,
                    domain_allowlist: None,
                    max_response_size: None,
                    rate_limit: None,
                },
            ],
            deny_list: vec![],
            description: "Internal platform context with full tool and credential access"
                .to_string(),
            tenant_id: None,
        },
        SecurityContext {
            source: Default::default(),
            cli_egress: Default::default(),
            name: "zaru-free".to_string(),
            capabilities: vec![
                Capability {
                    tool_pattern: "*".to_string(),
                    path_allowlist: None,
                    command_allowlist: None,
                    subcommand_allowlist: None,
                    domain_allowlist: None,
                    max_response_size: None,
                    rate_limit: None,
                },
                Capability {
                    tool_pattern: "credentials.*".to_string(),
                    path_allowlist: None,
                    command_allowlist: None,
                    subcommand_allowlist: None,
                    domain_allowlist: None,
                    max_response_size: None,
                    rate_limit: None,
                },
            ],
            deny_list: vec![],
            description: "Zaru free-tier context with all tools and human-delegated credentials"
                .to_string(),
            tenant_id: None,
        },
    ]
}

/// The global contexts `spec.security_contexts` declares, owned by the
/// configuration. Refused: an empty name, a name declared twice, and the
/// name of a built-in context, which the configuration may not replace.
pub fn declared_security_contexts(
    declared: &[GatewaySecurityContextConfig],
) -> Result<Vec<SecurityContext>, String> {
    let built_in: Vec<String> = default_security_contexts()
        .into_iter()
        .map(|context| context.name)
        .collect();
    let mut contexts: Vec<SecurityContext> = Vec::new();
    for entry in declared {
        let name = entry.name.trim();
        if name.is_empty() {
            return Err("a declared context has no name".to_string());
        }
        if built_in.iter().any(|known| known == name) {
            return Err(format!(
                "'{name}' is a built-in security context; declare it under another name"
            ));
        }
        if contexts.iter().any(|known| known.name == name) {
            return Err(format!("'{name}' is declared twice"));
        }
        contexts.push(SecurityContext {
            name: name.to_string(),
            capabilities: entry.capabilities.clone(),
            deny_list: entry.deny_list.clone(),
            description: entry.description.clone(),
            tenant_id: None,
            cli_egress: entry.cli_egress,
            source: SecurityContextSource::Config,
        });
    }
    Ok(contexts)
}

/// Make the stored global contexts the configuration owns match what it
/// declares: each declared one upserted, each one it declared before and no
/// longer does removed. Contexts made through the API are not touched.
pub async fn sync_declared_security_contexts(
    repository: &dyn SecurityContextRepository,
    declared: &[SecurityContext],
) -> Result<(), GatewayError> {
    for context in declared {
        repository.save(context.clone()).await?;
    }
    let mut removed = Vec::new();
    for stored in repository.list_for_tenant(None).await? {
        if stored.source == SecurityContextSource::Config
            && !declared.iter().any(|context| context.name == stored.name)
        {
            repository.delete(None, &stored.name).await?;
            removed.push(stored.name);
        }
    }
    tracing::info!(
        applied = ?declared.iter().map(|context| context.name.as_str()).collect::<Vec<_>>(),
        removed = ?removed,
        "declared security contexts synced"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{CliEgress, CliEgressMode};
    use crate::infrastructure::persistence::sqlite::SqliteStore;

    fn declared(name: &str) -> GatewaySecurityContextConfig {
        GatewaySecurityContextConfig {
            name: name.to_string(),
            description: "deploys a static site".to_string(),
            capabilities: vec![Capability {
                tool_pattern: "wrangler-pages-deploy".to_string(),
                path_allowlist: None,
                command_allowlist: None,
                subcommand_allowlist: None,
                domain_allowlist: None,
                max_response_size: None,
                rate_limit: None,
            }],
            deny_list: vec![],
            cli_egress: CliEgress {
                mode: CliEgressMode::Open,
            },
        }
    }

    fn made_by_api(name: &str) -> SecurityContext {
        SecurityContext {
            name: name.to_string(),
            capabilities: vec![],
            deny_list: vec![],
            description: "made through the API".to_string(),
            tenant_id: None,
            cli_egress: CliEgress::default(),
            source: SecurityContextSource::Api,
        }
    }

    #[test]
    fn a_declared_context_may_not_take_a_built_in_name() {
        for name in ["internal", "aegis-system-default", "zaru-free"] {
            let err = declared_security_contexts(&[declared(name)])
                .expect_err("a built-in name is refused");
            assert!(err.contains("built-in"), "{name}: {err}");
        }
        assert!(declared_security_contexts(&[declared("a"), declared("a")]).is_err());
        let ok = declared_security_contexts(&[declared("pages-deploy")]).expect("declared");
        assert_eq!(ok[0].source, SecurityContextSource::Config);
        assert_eq!(ok[0].tenant_id, None);
    }

    /// Startup makes the configuration's contexts what it declares: each
    /// declared one upserted, one it no longer declares removed, and the
    /// API's contexts and the built-ins untouched.
    #[tokio::test]
    async fn startup_upserts_what_is_declared_and_removes_what_no_longer_is() {
        let dir = std::env::temp_dir().join(format!("gw-ctx-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let url = format!("sqlite://{}", dir.join("gateway.db").display());
        let store = SqliteStore::new(&url).await.expect("a store");
        for context in default_security_contexts() {
            store.save(context).await.expect("built-in");
        }
        store.save(made_by_api("by-api")).await.expect("api");
        let earlier = declared_security_contexts(&[declared("no-longer-declared")]).unwrap();
        sync_declared_security_contexts(&store, &earlier)
            .await
            .expect("first start");
        assert!(store
            .find_by_name(None, "no-longer-declared")
            .await
            .unwrap()
            .is_some());

        let now = declared_security_contexts(&[declared("pages-deploy")]).unwrap();
        sync_declared_security_contexts(&store, &now)
            .await
            .expect("next start");

        let pages = store
            .find_by_name(None, "pages-deploy")
            .await
            .unwrap()
            .expect("declared context stored");
        assert_eq!(pages.source, SecurityContextSource::Config);
        assert_eq!(pages.cli_egress.mode, CliEgressMode::Open);
        assert!(
            store
                .find_by_name(None, "no-longer-declared")
                .await
                .unwrap()
                .is_none(),
            "a context the configuration no longer declares is kept"
        );
        let api = store
            .find_by_name(None, "by-api")
            .await
            .unwrap()
            .expect("the API's context is kept");
        assert_eq!(api.source, SecurityContextSource::Api);
        assert!(store
            .find_by_name(None, "internal")
            .await
            .unwrap()
            .is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
