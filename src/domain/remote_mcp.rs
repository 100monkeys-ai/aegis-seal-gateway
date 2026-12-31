//! A remote MCP server: the gateway's third tool source (AEGIS ADR-132 G1).
//! Registered as data in the gateway's configuration; its tools are exposed
//! as `<server>.<tool>`, listed and called with the acting user's own
//! credential, which the orchestrator resolves and hands over on the call.

use std::net::{IpAddr, Ipv6Addr};

use super::SensitiveString;
use crate::infrastructure::errors::GatewayError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteMcpServer {
    /// The prefix of its tools' names: lowercase letters, digits and hyphens.
    pub name: String,
    /// The server's MCP Streamable HTTP endpoint.
    pub url: url::Url,
    pub description: Option<String>,
}

impl RemoteMcpServer {
    pub fn new(name: &str, url: &str, description: Option<String>) -> Result<Self, GatewayError> {
        let valid_name = !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        if !valid_name {
            return Err(GatewayError::Validation(format!(
                "mcp_servers: name '{name}' must be lowercase letters, digits and hyphens"
            )));
        }
        let parsed = url::Url::parse(url).map_err(|e| {
            GatewayError::Validation(format!("mcp_servers.{name}: url is not a URL: {e}"))
        })?;
        if parsed.scheme() != "https" && parsed.scheme() != "http" {
            return Err(GatewayError::Validation(format!(
                "mcp_servers.{name}: url must be https or http"
            )));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(GatewayError::Validation(format!(
                "mcp_servers.{name}: url must not carry a user or password; \
                 the acting user's credential comes on each call"
            )));
        }
        if parsed.host_str().is_none() {
            return Err(GatewayError::Validation(format!(
                "mcp_servers.{name}: url has no host"
            )));
        }
        Ok(Self {
            name: name.to_string(),
            url: parsed,
            description,
        })
    }

    pub fn tool_name(&self, tool: &str) -> String {
        format!("{}.{tool}", self.name)
    }
}

/// The only server the private entry may be for.
const PRIVATE_MCP_SERVER: &str = "openbao";

/// The one private platform server (AEGIS ADR-132, DEC-132 clause 13): the
/// OpenBao MCP server on aegis-network. It is dialled only at this name, port
/// and address, over TLS that verifies against the CA at `ca_path`. Only the
/// gateway's own configuration names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateMcpServer {
    pub server: RemoteMcpServer,
    /// The one address its name may resolve to.
    pub address: IpAddr,
    /// The PEM file of the CA its certificate must verify against.
    pub ca_path: String,
}

impl PrivateMcpServer {
    pub fn new(
        name: &str,
        url: &str,
        description: Option<String>,
        address: &str,
        ca_path: &str,
    ) -> Result<Self, GatewayError> {
        let refuse = |why: String| GatewayError::Validation(format!("private_mcp_servers: {why}"));
        if name != PRIVATE_MCP_SERVER {
            return Err(refuse(format!(
                "'{name}' may not be private; only '{PRIVATE_MCP_SERVER}' may"
            )));
        }
        let server = RemoteMcpServer::new(name, url, description)?;
        if server.url.scheme() != "https" {
            return Err(refuse("url must be https".to_string()));
        }
        match server.url.host() {
            Some(url::Host::Domain(host)) if !host.contains('*') => {}
            _ => {
                return Err(refuse(
                    "url must name one host, not an address or a wildcard".to_string(),
                ));
            }
        }
        let address: IpAddr = address.parse().map_err(|_| {
            refuse(format!(
                "address '{address}' is not one IP address; a range, a wildcard and a name are refused"
            ))
        })?;
        if !is_private_network(address) {
            return Err(refuse(format!(
                "address {address} is not on a private network"
            )));
        }
        if ca_path.trim().is_empty() {
            return Err(refuse(
                "ca_path must name the CA's certificate file".to_string(),
            ));
        }
        Ok(Self {
            server,
            address,
            ca_path: ca_path.trim().to_string(),
        })
    }

    pub fn host(&self) -> &str {
        self.server.url.host_str().unwrap_or_default()
    }

    pub fn port(&self) -> u16 {
        self.server.url.port_or_known_default().unwrap_or_default()
    }
}

/// Whether `address` is on a private network a platform server may be on:
/// never loopback, link-local or a cloud's metadata address.
fn is_private_network(address: IpAddr) -> bool {
    /// AWS answers instance metadata here, inside the private IPv6 range.
    const METADATA_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254);
    match address {
        IpAddr::V4(v4) => v4.is_private(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00 && v6 != METADATA_V6,
    }
}

/// One HTTP header the orchestrator substituted for this call (AEGIS ADR-158
/// R15). `value` is a secret. The gateway sends it on that call and drops it
/// with the call; nothing here stores it, and `Debug` does not print it.
#[derive(Clone)]
pub struct CredentialHeader {
    pub name: String,
    pub value: SensitiveString,
}

impl std::fmt::Debug for CredentialHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialHeader")
            .field("name", &self.name)
            .field("value", &self.value)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_is_registered_by_name_and_url() {
        let server = RemoteMcpServer::new("notes-1", "https://mcp.example.test/api/mcp", None)
            .expect("valid");
        assert_eq!(server.tool_name("pages.read"), "notes-1.pages.read");
    }

    const URL: &str = "https://aegis-openbao-mcp:8443/mcp";
    const CA: &str = "/etc/aegis/tls/ca.crt";

    #[test]
    fn the_private_server_is_one_https_name_port_and_address() {
        let private = PrivateMcpServer::new("openbao", URL, None, "10.89.0.53", CA).expect("valid");
        assert_eq!(private.host(), "aegis-openbao-mcp");
        assert_eq!(private.port(), 8443);
        assert_eq!(private.address.to_string(), "10.89.0.53");
    }

    #[test]
    fn a_private_entry_for_anything_wider_is_refused() {
        for address in [
            "10.89.0.0/24",
            "10.89.0.1-10.89.0.9",
            "10.89.0.*",
            "*",
            "",
            "aegis-openbao-mcp",
            "10.89.0.53,10.89.0.54",
            "0.0.0.0",
            "127.0.0.1",
            "169.254.1.1",
            "169.254.169.254",
            "93.184.216.34",
            "::1",
            "fe80::1",
            "fd00:ec2::254",
            "::ffff:10.89.0.53",
        ] {
            assert!(
                PrivateMcpServer::new("openbao", URL, None, address, CA).is_err(),
                "address '{address}' must be refused"
            );
        }
        for url in [
            "http://aegis-openbao-mcp:8443/mcp",
            "https://10.89.0.53:8443/mcp",
            "https://*.aegis.test:8443/mcp",
            "https://user:secret@aegis-openbao-mcp:8443/mcp",
        ] {
            assert!(
                PrivateMcpServer::new("openbao", url, None, "10.89.0.53", CA).is_err(),
                "{url} must be refused"
            );
        }
        assert!(PrivateMcpServer::new("notes", URL, None, "10.89.0.53", CA).is_err());
        assert!(PrivateMcpServer::new("openbao", URL, None, "10.89.0.53", " ").is_err());
    }

    #[test]
    fn a_bad_registration_is_refused() {
        for (name, url) in [
            ("Notes", "https://mcp.example.test/mcp"),
            ("no.dots", "https://mcp.example.test/mcp"),
            ("", "https://mcp.example.test/mcp"),
            ("notes", "ftp://mcp.example.test/mcp"),
            ("notes", "https://user:secret@mcp.example.test/mcp"),
            ("notes", "not a url"),
        ] {
            assert!(
                RemoteMcpServer::new(name, url, None).is_err(),
                "{name} {url} must be refused"
            );
        }
    }
}
