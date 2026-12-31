use std::process::Command;

/// Resolve the container CLI binary path.
///
/// Precedence:
/// 1. Explicit configuration value (if provided and not empty)
/// 2. `SEAL_GATEWAY_CONTAINER_CLI` environment variable
/// 3. Auto-detect (ADR-082 section 1):
///    - `CONTAINER_HOST` is set → `podman`
///    - `DOCKER_HOST` is set → `docker`
///    - Probe `which podman` → use if found
///    - Probe `which docker` → use if found
/// 4. Fail with a clear error if nothing is found
pub fn resolve_container_cli(configured: Option<&str>) -> anyhow::Result<String> {
    resolve_with(configured, |name| std::env::var(name).ok(), binary_exists)
}

/// [`resolve_container_cli`] over a given environment and path probe.
fn resolve_with(
    configured: Option<&str>,
    env: impl Fn(&str) -> Option<String>,
    on_path: impl Fn(&str) -> bool,
) -> anyhow::Result<String> {
    // 1. Explicit config
    if let Some(value) = configured {
        let trimmed = value.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }

    // 2. Environment variable override
    if let Some(value) = env("SEAL_GATEWAY_CONTAINER_CLI") {
        let trimmed = value.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
    }

    // 3. Auto-detect: the CLI whose host variable is set, then whichever is
    // on the path. A blank variable is unset.
    let is_set = |name: &str| env(name).is_some_and(|value| !value.trim().is_empty());
    if is_set("CONTAINER_HOST") {
        return Ok("podman".to_string());
    }
    if is_set("DOCKER_HOST") {
        return Ok("docker".to_string());
    }
    if on_path("podman") {
        return Ok("podman".to_string());
    }
    if on_path("docker") {
        return Ok("docker".to_string());
    }

    anyhow::bail!(
        "No container CLI binary found. Install podman or docker, or set \
         cli.container_cli in seal-gateway-config.yaml"
    )
}

/// Validate the resolved binary by running `<binary> --version`.
///
/// Returns the trimmed stdout of the version command on success, or an error
/// if the binary is not found or exits with a non-zero status.
pub fn validate_container_cli(binary: &str) -> anyhow::Result<String> {
    let output = Command::new(binary)
        .arg("--version")
        .output()
        .map_err(|e| anyhow::anyhow!("failed to execute '{binary} --version': {e}"))?;

    if !output.status.success() {
        anyhow::bail!(
            "'{binary} --version' exited with status {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn binary_exists(name: &str) -> bool {
    Command::new("which")
        .arg(name)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_config_overrides_everything() {
        let result = resolve_container_cli(Some("podman")).unwrap();
        assert_eq!(result, "podman");
    }

    #[test]
    fn explicit_config_with_path() {
        let result = resolve_container_cli(Some("/usr/bin/podman")).unwrap();
        assert_eq!(result, "/usr/bin/podman");
    }

    /// Resolves with `configured`, the environment `vars` and only the
    /// binaries of `path` on the path.
    fn resolved(
        configured: Option<&str>,
        vars: &[(&str, &str)],
        path: &[&str],
    ) -> anyhow::Result<String> {
        resolve_with(
            configured,
            |name| {
                vars.iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| value.to_string())
            },
            |name| path.contains(&name),
        )
    }

    const HOST_VARS: [(&str, &str); 2] = [
        ("CONTAINER_HOST", "unix:///run/podman/podman.sock"),
        ("DOCKER_HOST", "unix:///var/run/docker.sock"),
    ];

    #[test]
    fn the_configured_value_wins_over_every_other_step() {
        let vars = [
            ("SEAL_GATEWAY_CONTAINER_CLI", "docker"),
            HOST_VARS[0],
            HOST_VARS[1],
        ];
        let cli = resolved(Some("/opt/cli/podman"), &vars, &["podman", "docker"]).unwrap();
        assert_eq!(cli, "/opt/cli/podman");
    }

    #[test]
    fn the_gateways_variable_is_read_when_the_configured_value_is_missing_or_blank() {
        let vars = [("SEAL_GATEWAY_CONTAINER_CLI", " docker "), HOST_VARS[0]];
        for configured in [None, Some(""), Some("  ")] {
            let cli = resolved(configured, &vars, &["podman", "docker"]).unwrap();
            assert_eq!(cli, "docker", "configured as {configured:?}");
        }
    }

    #[test]
    fn container_host_prefers_podman() {
        let cli = resolved(None, &HOST_VARS, &["docker"]).unwrap();
        assert_eq!(cli, "podman");
    }

    #[test]
    fn docker_host_prefers_docker_over_a_podman_on_the_path() {
        let cli = resolved(None, &HOST_VARS[1..], &["podman", "docker"]).unwrap();
        assert_eq!(cli, "docker");
    }

    #[test]
    fn a_blank_variable_is_unset() {
        let vars = [
            ("SEAL_GATEWAY_CONTAINER_CLI", " "),
            ("CONTAINER_HOST", ""),
            ("DOCKER_HOST", ""),
        ];
        assert_eq!(resolved(None, &vars, &["podman"]).unwrap(), "podman");
        assert_eq!(resolved(None, &vars, &["docker"]).unwrap(), "docker");
    }

    #[test]
    fn the_path_is_probed_for_podman_then_docker() {
        assert_eq!(
            resolved(None, &[], &["docker", "podman"]).unwrap(),
            "podman"
        );
        assert_eq!(resolved(None, &[], &["docker"]).unwrap(), "docker");
    }

    #[test]
    fn no_binary_found_is_a_clear_error() {
        let error = resolved(None, &[], &[]).expect_err("nothing was there to find");
        let message = error.to_string();
        assert!(
            message.contains("No container CLI binary found")
                && message.contains("cli.container_cli"),
            "the error does not say what to do: {message}"
        );
    }

    /// `false` exits with an error whatever it is asked, `--version` too.
    #[test]
    fn a_binary_whose_version_fails_is_refused() {
        let error = validate_container_cli("false").expect_err("a broken binary passed");
        assert!(
            error.to_string().contains("exited with status"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn a_binary_that_is_not_executable_is_refused() {
        let manifest = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
        for binary in [manifest, "/nonexistent/container-cli"] {
            let error = validate_container_cli(binary).expect_err("it is no program");
            assert!(
                error.to_string().contains("failed to execute"),
                "unexpected error for {binary}: {error}"
            );
        }
    }
}
