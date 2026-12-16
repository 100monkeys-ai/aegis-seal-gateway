//! Starting and stopping the per-call CLI egress proxy (ADR-167 D11.8).
//!
//! The proxy runs from the gateway's own image as `aegis-seal-gateway
//! egress-proxy`, on the internal network the tool is confined to and on
//! the egress network, read-only, with every capability dropped, no mount
//! and no credential but the call's proxy token, passed by name. The tool
//! names it by its address on the internal network, so the tool never
//! resolves a name.

use std::net::IpAddr;
use std::process::Stdio;
use std::time::Duration;

use tokio::process::Command;

use crate::infrastructure::egress_proxy::{
    parse_lines, EgressDecision, EgressLine, EgressSummary, PROXY_PORT, PROXY_USER, TOKEN_ENV,
};
use crate::infrastructure::errors::GatewayError;

/// How long the proxy may take to start listening.
const READY_TIMEOUT: Duration = Duration::from_secs(20);

/// Where a tool that reaches the network runs, and through what.
pub struct EgressPlan<'a> {
    pub internal_network: &'a str,
    pub egress_network: &'a str,
    pub proxy_image: &'a str,
}

/// A running proxy.
pub struct RunningProxy {
    container: String,
    /// The proxy URL the tool is given, token included.
    pub url: zeroize::Zeroizing<String>,
    pub token: zeroize::Zeroizing<String>,
}

/// What the proxy decided over the call.
#[derive(Debug, Default)]
pub struct EgressOutcome {
    pub decisions: Vec<EgressDecision>,
    pub summary: EgressSummary,
}

/// Start the call's proxy, admitting `hosts`, and wait until it listens.
pub async fn start(
    container_cli: &str,
    plan: &EgressPlan<'_>,
    execution_id: &str,
    hosts: &[String],
) -> Result<RunningProxy, GatewayError> {
    // Two random v4 UUIDs: 244 random bits.
    let token = zeroize::Zeroizing::new(format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    ));
    let name = format!(
        "aegis-egress-{}-{}",
        execution_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .take(40)
            .collect::<String>(),
        &uuid::Uuid::new_v4().simple().to_string()[..8]
    );
    let mut cmd = Command::new(container_cli);
    cmd.arg("run")
        .arg("-d")
        .arg("--name")
        .arg(&name)
        .arg("--network")
        .arg(plan.internal_network)
        .arg("--network")
        .arg(plan.egress_network)
        .arg("--read-only")
        .arg("--security-opt")
        .arg("no-new-privileges")
        .arg("--cap-drop")
        .arg("ALL")
        .arg("--env")
        .arg(TOKEN_ENV)
        .env(TOKEN_ENV, token.as_str())
        .arg(plan.proxy_image)
        .arg("aegis-seal-gateway")
        .arg("egress-proxy");
    for host in hosts {
        cmd.arg("--allow").arg(host);
    }
    let output = run(cmd).await?;
    let container = String::from_utf8_lossy(&output).trim().to_string();
    if container.is_empty() {
        return Err(GatewayError::Internal(
            "the egress proxy did not start".to_string(),
        ));
    }
    match address_and_ready(container_cli, &container, plan.internal_network).await {
        Ok(address) => {
            let host = match address {
                IpAddr::V4(v4) => v4.to_string(),
                IpAddr::V6(v6) => format!("[{v6}]"),
            };
            Ok(RunningProxy {
                url: zeroize::Zeroizing::new(format!(
                    "http://{PROXY_USER}:{}@{host}:{PROXY_PORT}",
                    token.as_str()
                )),
                token,
                container,
            })
        }
        Err(err) => {
            remove(container_cli, &container).await;
            Err(err)
        }
    }
}

async fn address_and_ready(
    container_cli: &str,
    container: &str,
    internal_network: &str,
) -> Result<IpAddr, GatewayError> {
    let mut cmd = Command::new(container_cli);
    cmd.arg("inspect").arg("--format").arg(format!(
        "{{{{(index .NetworkSettings.Networks \"{internal_network}\").IPAddress}}}}"
    ));
    cmd.arg(container);
    let address: IpAddr = String::from_utf8_lossy(&run(cmd).await?)
        .trim()
        .parse()
        .map_err(|_| {
            GatewayError::Internal(
                "the egress proxy has no address on the internal network".to_string(),
            )
        })?;
    let deadline = tokio::time::Instant::now() + READY_TIMEOUT;
    loop {
        let logs = logs(container_cli, container).await.unwrap_or_default();
        if logs
            .lines()
            .any(|line| serde_json::from_str::<EgressLine>(line).ok() == Some(EgressLine::Ready))
        {
            return Ok(address);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(GatewayError::Internal(
                "the egress proxy did not start listening".to_string(),
            ));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Stop the proxy, read what it decided, and remove it.
pub async fn stop(container_cli: &str, proxy: &RunningProxy) -> EgressOutcome {
    let mut cmd = Command::new(container_cli);
    cmd.arg("stop").arg("-t").arg("5").arg(&proxy.container);
    if let Err(err) = run(cmd).await {
        tracing::warn!("stopping the egress proxy failed: {err}");
    }
    let output = logs(container_cli, &proxy.container)
        .await
        .unwrap_or_default();
    remove(container_cli, &proxy.container).await;
    let (decisions, summary) = parse_lines(&output);
    let summary = summary.unwrap_or_else(|| EgressSummary {
        allowed: decisions.iter().filter(|d| d.allowed).count(),
        denied: decisions.iter().filter(|d| !d.allowed).count(),
        unlogged: 0,
    });
    EgressOutcome { decisions, summary }
}

async fn remove(container_cli: &str, container: &str) {
    let mut cmd = Command::new(container_cli);
    cmd.arg("rm").arg("-f").arg(container);
    if let Err(err) = run(cmd).await {
        tracing::warn!("removing the egress proxy failed: {err}");
    }
}

async fn logs(container_cli: &str, container: &str) -> Result<String, GatewayError> {
    let mut cmd = Command::new(container_cli);
    cmd.arg("logs").arg(container);
    Ok(String::from_utf8_lossy(&run(cmd).await?).to_string())
}

async fn run(mut cmd: Command) -> Result<Vec<u8>, GatewayError> {
    let output = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .map_err(|e| GatewayError::Internal(format!("failed to run the container CLI: {e}")))?;
    if !output.status.success() {
        return Err(GatewayError::Internal(format!(
            "the container CLI failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(output.stdout)
}
