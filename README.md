# aegis-seal-gateway

Standalone SEAL tooling gateway.

## Features

- Workflow-first macro tools (`ToolWorkflow`) backed by OpenAPI operation resolution
- SEAL envelope verification for invocation endpoint
- Control-plane CRUD for API specs, workflows, and ephemeral CLI tools
- API Explorer with JSONPath response slicing
- Ephemeral CLI invocation in Docker with semantic gating
- SQLite-first persistence for standalone deployment

## API

- `POST /v1/specs`
- `GET /v1/specs`
- `GET /v1/specs/{id}`
- `DELETE /v1/specs/{id}`
- `POST /v1/workflows`
- `GET /v1/workflows`
- `GET /v1/workflows/{id}`
- `PUT /v1/workflows/{id}`
- `DELETE /v1/workflows/{id}`
- `POST /v1/cli-tools`
- `GET /v1/cli-tools`
- `DELETE /v1/cli-tools/{name}`
- `POST /v1/seal/sessions`
- `POST /v1/security-contexts`
- `GET /v1/security-contexts`
- `GET /v1/security-contexts/{name}`
- `GET /v1/tools`
- `POST /v1/explorer`
- `POST /v1/invoke`
- `GET /` (optional built-in web UI)

## A person's own remote MCP server

`InvokeTool` and `ListTools` accept `server_url` and `credential_headers` for a
server this gateway does not register. A non-empty `server_url` whose name is
already registered is refused and nothing is dialled. Otherwise the address
must be https on port 443 and a public address, resolved through the
public-only resolver, with no redirect. The gateway sends the headers handed
on that call, speaks MCP `initialize` then the request, and drops the client
when the call returns. It does not read Postgres or OpenBao for the dial, and
it does not keep the URL, the headers, or a session. Audit and metrics carry
`<server>.<tool>` and never the URL or the headers. A `ListTools` of exactly
one such server answers a failure as that refusal, rather than an empty list.

The gateway sends protocol version `2025-11-25` and accepts an answer of
`2025-11-25`, `2025-06-18`, or `2025-03-26`.

## A provider registration mapped to a REST API

`CallApiOperation` calls one operation of an API stored with `POST /v1/specs`,
for a provider registration of the orchestrator, and `DescribeApi` names its
operations so that a registration can be checked when it is stored.

- A registration of the platform reaches only an API stored for everybody,
  whose credential path must be `UserBound`: the call carries its person's
  connection, which is sent only to an API of the same provider. A workspace's
  registration reaches only an API stored for that workspace, with the
  credential stored for it. A call that does not say which it is counts as a
  workspace's.
- An API stored for a workspace may not have the credential path `UserBound`,
  `HumanDelegated` or `Auto`.
- A call that says it only reads is refused unless the API lists the operation
  as GET or HEAD.
- The answer holds the API's status as it came, and no redirect is followed. An
  answer of more than 8 MiB is refused.

## The one private platform server

A registered server is dialled at public addresses only. `private_mcp_servers`
in the gateway's own configuration may name one exception, `openbao`, by an
https name, a port, one address and a CA file. The gateway connects only when
the name resolves to exactly that address and the certificate verifies against
that CA for that name. A second entry, a range, a wildcard, or a loopback,
link-local, metadata or public address refuses the start.

## Configuration

The gateway uses a Kubernetes-style YAML manifest:

- File name: `seal-gateway-config.yaml`
- API version: `seal.100monkeys.ai/v1`
- Kind: `SealGatewayConfig`

Discovery order:

1. `SEAL_GATEWAY_CONFIG_PATH`; when it is set and the file cannot be read, the
   gateway does not start
2. `./seal-gateway-config.yaml`
3. `~/.aegis/seal-gateway-config.yaml`
4. `/etc/aegis/seal-gateway-config.yaml` (Unix) or
   `ProgramData\\Aegis\\seal-gateway-config.yaml` (Windows)

Environment variables are supported as runtime overrides (same names as before).

### Authentication

Every HTTP route requires an operator JWT (`Authorization: Bearer …`) except
`/health`, the agent paths `/v1/invoke` and `/v1/seal/invoke` (authenticated by
the SEAL envelope instead), and the static console and API description (`/`,
`/ui/*`, `/api-docs/*`, `/openapi.json`). A route that is not on that list,
including one added later, requires an operator token. Every gRPC method of
`ToolWorkflowService` and `GatewayInvocationService` requires the same token in
the `authorization` metadata. An operator token is accepted when it is RS256-signed
by a key the JWKS URI publishes, its `iss` equals the configured issuer, its
`aud` names the configured audience, and its role claim is `aegis:operator` or
`aegis:admin`.

### YAML Example

```yaml
apiVersion: seal.100monkeys.ai/v1
kind: SealGatewayConfig
metadata:
  name: aegis-seal-gateway
  version: "1.0.0"
spec:
  network:
    bind_addr: "0.0.0.0:8089"
    grpc_bind_addr: "0.0.0.0:50055"
  database:
    url: "sqlite://gateway.db"
  auth:
    disabled: false
    operator_jwks_uri: "https://auth.example.com/realms/aegis/protocol/openid-connect/certs"
    jwks_cache_ttl_secs: 300
    operator_jwt_issuer: "https://auth.example.com/realms/aegis"
    operator_jwt_audience: "aegis-seal-gateway"
    seal_jwt_audience: "aegis-agents"
    # The orchestrator's published SEAL signing keys, and the issuer (its
    # origin) a token verified against them names.
    seal_jwt_jwks_uri: "https://api.example.com/v1/seal/jwks"
    seal_jwt_jwks_issuer: "https://api.example.com"
  credentials:
    openbao_addr: null
    openbao_token: null
    openbao_kv_mount: "secret"
    keycloak_token_exchange_url: null
    keycloak_client_id: null
    keycloak_client_secret: null
  cli:
    semantic_judge_url: null
    nfs_server_host: "127.0.0.1"
    nfs_port: 2049
    nfs_mount_port: 20048
    egress_network: null
    egress_internal_network: null
    egress_proxy_image: null
  ui:
    enabled: true
```

### Environment Overrides

- `SEAL_GATEWAY_BIND` (default: `0.0.0.0:8089`)
- `SEAL_GATEWAY_GRPC_BIND` (default: `0.0.0.0:50055`)
- `SEAL_GATEWAY_TRUSTED_PROXIES` (default: none; `spec.network.trusted_proxies`)
  — the proxy in front, as addresses or CIDR blocks separated by commas. Only
  a request from there names its client, by `CF-Connecting-IP`; any other
  counts by its own address. The limits on large request bodies
  (`spec.request_bodies`, documented in `seal-gateway-config.yaml`) count by
  that address.
- `SEAL_GATEWAY_DB` (default: `sqlite://gateway.db`)
- `SEAL_GATEWAY_OPERATOR_JWKS_URI` — Keycloak JWKS endpoint URL for operator JWT
  validation (required when auth enabled)
- `SEAL_GATEWAY_JWKS_CACHE_TTL_SECS` — JWKS cache TTL in seconds
  (optional, default: 300)
- `SEAL_GATEWAY_OPERATOR_JWT_ISSUER` (required) — the issuer an operator JWT's
  `iss` must equal exactly (for Keycloak, the realm URL, e.g.
  `https://auth.example.com/realms/aegis`)
- `SEAL_GATEWAY_OPERATOR_JWT_AUDIENCE` (required) — the audience an operator
  JWT's `aud` must name exactly
- `SEAL_GATEWAY_SEAL_JWT_AUDIENCE` (required) — the audience a SEAL security
  token's `aud` must name exactly
- `SEAL_GATEWAY_SEAL_JWT_JWKS_URI` (required) — the orchestrator's published
  SEAL signing keys (`GET /v1/seal/jwks`). A SEAL security token is verified
  against the published key its header's `kid` names; a token without a `kid`,
  or with one not published, is refused.
- `SEAL_GATEWAY_SEAL_JWT_JWKS_ISSUER` (required) — the issuer a SEAL security
  token's `iss` must equal exactly: the orchestrator's origin
- `SEAL_GATEWAY_AUTH_DISABLED` (default: `false`) — development only: a
  gateway built without the cargo feature `dev-auth-disabled` refuses to
  start with it set
- `SEAL_GATEWAY_OPENBAO_ADDR`
  (required for `SystemJit`/`StaticRef` credential paths)
- `SEAL_GATEWAY_OPENBAO_TOKEN`
  (required for `SystemJit`/`StaticRef` credential paths)
- `SEAL_GATEWAY_OPENBAO_KV_MOUNT` (default: `secret`) — a tenant's `StaticRef`
  key is read here under `tenant-<tenant>/`; a global registration's is read as
  it stands
- `SEAL_GATEWAY_KEYCLOAK_TOKEN_EXCHANGE_URL`
  (required for `HumanDelegated` credential path)
- `SEAL_GATEWAY_KEYCLOAK_CLIENT_ID`
  (required for `HumanDelegated` credential path)
- `SEAL_GATEWAY_KEYCLOAK_CLIENT_SECRET`
  (required for `HumanDelegated` credential path)
- `SEAL_GATEWAY_SEMANTIC_JUDGE_URL`
  (optional; required when invoking CLI tools
  with `require_semantic_judge=true`)
- `SEAL_GATEWAY_UI_ENABLED`
  (default: `true`; set to `false` to disable
  built-in web UI routes)
- `SEAL_GATEWAY_NFS_HOST` (default: `127.0.0.1`)
- `SEAL_GATEWAY_NFS_PORT` (default: `2049`)
- `SEAL_GATEWAY_NFS_MOUNT_PORT` (default: `20048`)
- `SEAL_GATEWAY_CLI_EGRESS_NETWORK`, `SEAL_GATEWAY_CLI_EGRESS_INTERNAL_NETWORK`,
  `SEAL_GATEWAY_CLI_EGRESS_PROXY_IMAGE` (`spec.cli.egress_network`,
  `egress_internal_network`, `egress_proxy_image`) — how a CLI tool that
  declares `egress_hosts` reaches the network, under a security context whose
  `cli_egress.mode` is `open`. The tool runs on the internal network (create
  it `--internal --disable-dns`) with no resolver, and reaches the world only
  through a proxy started for the call from `egress_proxy_image` (this
  gateway's own image, run as `aegis-seal-gateway egress-proxy`), on both the
  internal and the egress network. The proxy admits `CONNECT host:443` for
  the tool's declared hosts only, exactly, to the public address it resolved
  and checked, with the TLS ClientHello's SNI naming the same host; every
  decision is recorded in SEAL (`CliToolEgressAllowed`,
  `CliToolEgressDenied`, `CliToolEgressSummary`), and the call's answer
  carries `egress_allowed` and `egress_denied`. With any of the three unset,
  such a tool is refused `EGRESS_NOT_CONFIGURED` before it runs.
- `METRICS_PORT` (default: `9092`) — Prometheus `/metrics` endpoint port
- `METRICS_BIND` (default: `127.0.0.1`) — metrics listener bind address;
  set to `0.0.0.0` in deployment manifests so Prometheus can scrape
  across the pod network
- `SEAL_GATEWAY_CONFIG_PATH` (optional explicit path to YAML manifest)

## Run

```bash
cargo run
```

The binary serves:

- HTTP control/invocation API on `SEAL_GATEWAY_BIND`
- gRPC `ToolWorkflowService` + `GatewayInvocationService` on `SEAL_GATEWAY_GRPC_BIND`

## License

AGPL-3.0. See [LICENSE](LICENSE) for details.
