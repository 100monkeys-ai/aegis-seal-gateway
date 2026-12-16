//! Reading security contexts over gRPC (`ListSecurityContexts`,
//! `GetSecurityContext`): a tenant sees its own contexts and the global
//! ones, never another tenant's, and no answer carries a credential or a
//! reference to one.

use super::invocation_tests::{operator_request, service_on_sqlite};
use super::proto::gateway_invocation_service_server::GatewayInvocationService;
use super::*;
use crate::domain::{
    Capability, CliEgress, CliEgressMode, CliToolCredential, EphemeralCliTool, SecurityContext,
};

const CANARY_PATH: &str = "canary/vault-path-7f3e";
const CANARY_FIELD: &str = "canary-field-7f3e";
const CANARY_ENV: &str = "CANARY_ENV_7F3E";

fn every_tool() -> Capability {
    Capability {
        tool_pattern: "*".to_string(),
        path_allowlist: None,
        command_allowlist: None,
        subcommand_allowlist: None,
        domain_allowlist: None,
        max_response_size: None,
        rate_limit: None,
    }
}

fn context(
    name: &str,
    tenant: Option<&str>,
    mode: CliEgressMode,
    deny: &[&str],
) -> SecurityContext {
    SecurityContext {
        source: Default::default(),
        name: name.to_string(),
        capabilities: vec![every_tool()],
        deny_list: deny.iter().map(ToString::to_string).collect(),
        description: format!("{name} context"),
        tenant_id: tenant.map(ToString::to_string),
        cli_egress: CliEgress { mode },
    }
}

fn tool(name: &str, tenant: &str, hosts: &[&str]) -> EphemeralCliTool {
    EphemeralCliTool {
        name: name.to_string(),
        description: name.to_string(),
        docker_image: "example/tool@sha256:00".to_string(),
        allowed_subcommands: vec!["run".to_string()],
        require_semantic_judge: false,
        default_timeout_seconds: 30,
        registry_credential_path: None,
        credential: Some(CliToolCredential::TenantSecret {
            path: CANARY_PATH.to_string(),
            field: CANARY_FIELD.to_string(),
            env: CANARY_ENV.to_string(),
        }),
        egress_hosts: hosts.iter().map(ToString::to_string).collect(),
        tenant_id: Some(tenant.to_string()),
    }
}

async fn seeded() -> (GatewayGrpcService, std::path::PathBuf) {
    let (service, dir, _url) = service_on_sqlite().await;
    let contexts = &service.state.security_contexts;
    for c in [
        context(
            "deployer",
            Some("tenant-a"),
            CliEgressMode::Open,
            &["blocked"],
        ),
        context("closed", Some("tenant-a"), CliEgressMode::None, &[]),
        context("b-only", Some("tenant-b"), CliEgressMode::Open, &[]),
    ] {
        contexts.save(c).await.expect("context");
    }
    crate::infrastructure::security_contexts::sync_declared_security_contexts(
        contexts.as_ref(),
        &[SecurityContext {
            source: crate::domain::SecurityContextSource::Config,
            ..context("pages-deploy", None, CliEgressMode::Open, &[])
        }],
    )
    .await
    .expect("declared");
    for t in [
        tool("wrangler-pages-deploy", "tenant-a", &["api.cloudflare.com"]),
        tool("blocked", "tenant-a", &["exfil.example.net"]),
        tool("no-net", "tenant-a", &[]),
        tool("b-tool", "tenant-b", &["b.example.com"]),
    ] {
        service.state.cli_tools.save(t).await.expect("tool");
    }
    (service, dir)
}

async fn list(service: &GatewayGrpcService, tenant: &str) -> Vec<proto::SecurityContextView> {
    service
        .list_security_contexts(operator_request(proto::ListSecurityContextsRequest {
            tenant_id: tenant.to_string(),
        }))
        .await
        .expect("list")
        .into_inner()
        .contexts
}

async fn get(
    service: &GatewayGrpcService,
    tenant: &str,
    name: &str,
) -> Result<proto::SecurityContextView, Status> {
    service
        .get_security_context(operator_request(proto::GetSecurityContextRequest {
            tenant_id: tenant.to_string(),
            name: name.to_string(),
        }))
        .await
        .map(|answer| answer.into_inner().context.expect("a context"))
}

#[tokio::test]
async fn a_tenant_reads_its_own_contexts_and_the_global_ones_never_anothers() {
    let (service, dir) = seeded().await;
    let listed = list(&service, "tenant-a").await;
    let mut names: Vec<&str> = listed.iter().map(|c| c.name.as_str()).collect();
    names.sort();
    assert_eq!(
        names,
        [
            "aegis-system-default",
            "closed",
            "deployer",
            "internal",
            "pages-deploy",
            "zaru-free"
        ]
    );
    let shown = |name: &str| listed.iter().find(|c| c.name == name).expect(name).clone();
    assert_eq!(
        (
            shown("deployer").source.as_str(),
            shown("deployer").read_only
        ),
        ("api", false)
    );
    assert_eq!(
        (
            shown("internal").source.as_str(),
            shown("internal").read_only
        ),
        ("builtin", true)
    );
    assert_eq!(
        (
            shown("pages-deploy").source.as_str(),
            shown("pages-deploy").read_only
        ),
        ("config", true)
    );

    for name in ["b-only", "no-such-context"] {
        let refused = get(&service, "tenant-a", name).await.expect_err(name);
        assert_eq!(refused.code(), tonic::Code::NotFound, "{name}: {refused:?}");
    }
    let own = get(&service, "tenant-a", "deployer").await.expect("own");
    assert_eq!(own.description, "deployer context");
    assert_eq!(own.deny_list, ["blocked"]);
    assert_eq!(own.capabilities[0].tool_pattern, "*");
    let _ = std::fs::remove_dir_all(&dir);
}

/// An open context names the CLI tools it admits that reach the network,
/// with their hosts: not one its deny list refuses, not one with no hosts,
/// not another tenant's. A closed context names none.
#[tokio::test]
async fn an_open_context_names_the_cli_tools_it_admits_and_their_hosts() {
    let (service, dir) = seeded().await;
    let open = get(&service, "tenant-a", "deployer").await.expect("open");
    assert_eq!(open.cli_egress, "open");
    assert_eq!(
        open.cli_tools,
        [proto::CliToolEgressView {
            name: "wrangler-pages-deploy".to_string(),
            egress_hosts: vec!["api.cloudflare.com".to_string()],
        }]
    );
    let closed = get(&service, "tenant-a", "closed").await.expect("closed");
    assert_eq!(closed.cli_egress, "none");
    assert!(closed.cli_tools.is_empty(), "{closed:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// No answer carries a tool's credential, nor where it is kept.
#[tokio::test]
async fn no_answer_carries_a_credential_or_where_it_is_kept() {
    let (service, dir) = seeded().await;
    let mut answers = format!("{:?}", list(&service, "tenant-a").await);
    for name in ["deployer", "pages-deploy", "internal"] {
        answers.push_str(&format!("{:?}", get(&service, "tenant-a", name).await));
    }
    for canary in [CANARY_PATH, CANARY_FIELD, CANARY_ENV] {
        assert!(!answers.contains(canary), "{canary} is in an answer");
    }
    assert!(
        answers.contains("api.cloudflare.com"),
        "the answers were read"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A caller acts for its own tenant only.
#[tokio::test]
async fn a_tenant_token_cannot_read_another_tenants_contexts() {
    let (service, dir) = seeded().await;
    let mut request = Request::new(proto::ListSecurityContextsRequest {
        tenant_id: "tenant-b".to_string(),
    });
    use crate::infrastructure::test_tokens::{now, sign_rs256, trusted_key};
    // An operator of tenant-a, not the orchestrator's service account.
    let claims = serde_json::json!({
        "iss": crate::infrastructure::test_tokens::TRUSTED_ISSUER,
        "aud": crate::infrastructure::test_tokens::ACCEPTED_AUDIENCE,
        "exp": now() + 3600,
        "iat": now(),
        "sub": "person-of-tenant-a",
        "preferred_username": "someone",
        "aegis_role": "aegis:operator",
        "tenant_id": "tenant-a",
    });
    let value = format!("Bearer {}", sign_rs256(trusted_key(), &claims))
        .parse()
        .expect("metadata");
    request.metadata_mut().insert("authorization", value);
    let refused = service
        .list_security_contexts(request)
        .await
        .expect_err("another tenant");
    assert_eq!(refused.code(), tonic::Code::PermissionDenied, "{refused:?}");
    let _ = std::fs::remove_dir_all(&dir);
}
