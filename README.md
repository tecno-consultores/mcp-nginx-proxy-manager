<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `@sinfallas/mcp-nginx-proxy-manager`

> **Language:** **English (Canonical)** · [Leer en Español](README.es.md)

Zero-trust standalone Model Context Protocol (MCP) server and 9-subcommand async CLI lifecycle manager for **Nginx Proxy Manager (`v2.11–v2.17+`)** fleets over the native REST API (`/api`) — read-only by default, multi-instance fleet support, official `nginxproxymanager.com` documentation grounding, Hybrid Safe Mode guardrails (`S1`–`S8`), hardened Stateless Streamable HTTP, and QA-11X Enterprise certification.

Architectural sibling of [`@sinfallas/mcp-mikrotik-rest`](https://github.com/tecno-consultores/mcp-mikrotik-rest) and [`@sinfallas/mcp-proxmox-rest`](https://github.com/tecno-consultores/mcp-proxmox-rest).

## Highlights

- **Adaptive Multi-Instance NPM REST Client (`v2.11–v2.17+`):** Single-instance env vars or `chmod 0600` YAML/JSON split-credential (`*_env`) inventories (`config/npm-fleet.sample.yaml`). Supports both `http://` and `https://` NPM endpoints (enforcing strict TLS validation with custom CA and/or real pre-HTTP-byte `undici` SHA-256 TOFU pinning when HTTPS is used), single-flight JWT login & refresh, optional RFC 6238 TOTP 2FA (`node:crypto`, zero extra deps), Cloudflare Access Service Tokens, per-instance circuit breakers, automatic `< 2.13` / `>= 2.13` Let's Encrypt schema adaptation, per-resource `PUT` merge mutex (`?expand=items,clients` on access lists), binary ZIP certificate downloads, and native `v2.17+` REST logs (`GET /api/logs/sources`, `/api/logs/tail`) with async streaming `O_NOFOLLOW` `log_dir` fallback (`500` lines / `50 MiB`).
- **40 Curated Tools across 4 Scoped Profiles:** `sre-ro` (**default**, 25 read-only / audit / batch / docs tools), `proxy-ops` (33), `tls-ops` (29), and `full` (all 40 tools), plus `NPM_TOOLS_ALLOW`/`NPM_TOOLS_DENY` glob filters, explicit MCP `annotations`, Zod `outputSchema`, and dual `content` + `structuredContent` fail-closed redacted envelopes.
- **Layered `S1`–`S8` Guardrails & Hybrid Safe Mode:** Read-only by default (`NPM_ALLOW_WRITES=false` + per-instance `allow_writes: false` + HTTP RBAC scope `npm:mutate`). Includes `S1` protected domains (auto-seeded from `NPM_URL`, bidirectional wildcards excluding apex, live + incoming checks on creates/updates/enables/streams, reverse cert/access-list dependency scan; opt-in override via `NPM_ALLOW_PROTECTED_DOMAIN_OVERRIDE`), non-overridable `S7` self-account lock (`me` + fail-closed live email check + strict `user_id`), permanent exclusion of `/tokens` credential oracle, independent opt-in latches (`NPM_ALLOW_ADVANCED_CONFIG`, `NPM_ALLOW_ACCOUNT_MUTATION`, `NPM_ALLOW_CERT_EXPORT`), strict `NPM_OUTPUT_DIR` local file confinement (atomic `O_NOFOLLOW` `0600` writes), `dry_run=true` previews, and single-use HMAC-SHA256 signed plans (`TTL <= 300s`, optional `NPM_PLAN_SIGNING_SECRET >= 32` chars) with `snapshotSha256` drift verification, real MCP `elicitInput` approval, and sanitized logical rollback.
- **Official Docs Grounding (`nginxproxymanager.com` + `/api/schema`):** `npm_search_docs`, `npm_get_doc_topic`, and `sop_npm_docs_grounding` backed by `sitemap.xml`, curated offline index, `24h` positive / `5m` negative cache, in-flight coalescing, VitePress HTML-to-text extraction, pinned-DNS + full IPv6 SSRF guard, live `/api/schema` (HTTP verbs only) + pinned `v2.17.1` OpenAPI snapshot, and air-gap `NPM_OFFLINE=true` mode.
- **SecOps & SRE Intelligence:** Cross-resource domain lookup (`npm_find_host_by_domain`), bounded-concurrency multi-instance health/audit batch orchestrator with per-instance latency budgets (`npm_batch_fleet_audit`), expiring certificate audit with `used_by` references (`npm_audit_expiring_certificates`), live port-443 TLS probe with metadata/link-local SSRF block and hard timeout (`npm_verify_tls_deployment`), **21-check** security posture audit including `NPM-SEC-021` open access-list wildcard detection (`npm_audit_security`), canonical SHA-256 + strict Ed25519 config drift (`npm_diff_config` + `NPM_BASELINE_PUBKEY_PATH`), offline + opt-in real NIST NVD v2.0 CVSS/CPE CVE matcher (`npm_check_cves`), and `NPM_OUTPUT_DIR`-confined `0600` SARIF 2.1.0 + `.sha256` export (`npm_export_compliance_sarif`).
- **Dual Transport (`stdio` + Hardened Stateless Streamable HTTP):** `POST /mcp` (default `127.0.0.1:3000`) with shared planner/cache/clients/metrics state across requests, fail-closed startup auth (`MCP_HTTP_TOKEN >= 32` chars defaulting to least-privilege `viewer`/`sre-ro` with opt-in `MCP_HTTP_STATIC_ROLE`/`MCP_HTTP_STATIC_PROFILE`, `0600` RBAC YAML, local `ES256`/`RS256` PEM JWT, or SSRF-pinned remote OIDC JWKS via `MCP_JWT_JWKS_URL` + `MCP_JWT_JWKS_ALLOWED_HOSTS`), `npm:audit` scope enforcement on `/metrics` and SecOps tools, RFC 9728 `/.well-known/oauth-protected-resource`, OWASP OSHP headers, `Host`/CIDR allowlists, `415`/`413`/`429` batch-aware rate limits (`60` reads/min, `15` mutations/min, TTL eviction), private-only `/healthz`, authenticated Prometheus `/metrics` (RED + lazy `60s` TTL `npm_certificate_expiry_timestamp_seconds`), and symlink-safe `0600` NDJSON audit logs.

## Quick Start (`stdio`)

### Single-Instance Environment Variables

```json
{
  "mcpServers": {
    "nginx-proxy-manager": {
      "command": "npx",
      "args": ["-y", "@sinfallas/mcp-nginx-proxy-manager", "serve", "--stdio"],
      "env": {
        "NPM_URL": "http://127.0.0.1:81",
        "NPM_EMAIL": "mcp-agent@example.com",
        "NPM_PASSWORD": "<from-secret-manager>",
        "NPM_TOOLSET_PROFILE": "sre-ro",
        "NPM_ALLOW_WRITES": "false",
        "NPM_OUTPUT_DIR": "/tmp/mcp-npm-output"
      }
    }
  }
}
```

### Multi-Instance `0600` Fleet Inventory

Generate a split-credential `chmod 0600` template (references environment variable names via `*_env` only — cleartext secrets inside the YAML file are rejected fail-closed; see also [config/npm-fleet.sample.yaml](config/npm-fleet.sample.yaml)):

```bash
npx -y @sinfallas/mcp-nginx-proxy-manager init-inventory --output ~/.config/mcp-nginx-proxy-manager/npm-fleet.yaml
NPM_INVENTORY_FILE=~/.config/mcp-nginx-proxy-manager/npm-fleet.yaml \
  NPM_HOMELAB_PASSWORD="..." \
  npx -y @sinfallas/mcp-nginx-proxy-manager doctor --live
```

## Hardened Stateless Streamable HTTP & Docker Compose

`serve --http` fails closed with exit code `6` unless at least one authentication mode is configured (`MCP_HTTP_TOKEN >= 32` chars, `MCP_RBAC_TOKENS_FILE`, or `MCP_JWT_PUBLIC_KEY_FILE` + issuer/audience). Static `MCP_HTTP_TOKEN` defaults to `viewer` / `sre-ro`; set `MCP_HTTP_STATIC_ROLE=secops` to allow `/metrics` and audit tools:

```bash
MCP_HTTP_HOST=127.0.0.1 \
MCP_HTTP_PORT=3000 \
MCP_HTTP_TOKEN="$(openssl rand -hex 32)" \
MCP_HTTP_STATIC_ROLE=secops \
MCP_HTTP_AUDIT_LOG_PATH=~/.config/mcp-nginx-proxy-manager/audit.ndjson \
NPM_URL=http://127.0.0.1:81 \
NPM_EMAIL=mcp-agent@example.com \
NPM_PASSWORD="..." \
NPM_OUTPUT_DIR=/tmp/mcp-npm-output \
  npx -y @sinfallas/mcp-nginx-proxy-manager serve --http
```

For containerized deployments, `docker-compose.yml` works out-of-the-box with single-instance env vars or multi-instance `NPM_INVENTORY_FILE` fleet mode (read-only rootfs, non-root UID `10001`, immutable `0:0`-owned application files, `/app/output` `0700` / `nodev` tmpfs, `MCP_HTTP_PORT`-aware live `/healthz` `HEALTHCHECK`, and optional `config/npm-fleet.yaml` mount).

## 9-Subcommand Async CLI

| Subcommand | Purpose |
| :--- | :--- |
| `serve [--stdio \| --http] [--host <ip>] [--port <n>] [--check]` | Start `stdio` or hardened Streamable HTTP MCP server, or validate config/auth (`--check`) |
| `doctor [--live] [--offline]` | Validate config, `0600` files, guardrails, live `/api` probes, `docs_reachable`, and SSRF-guarded `update_check` |
| `init-inventory [--output <path>] [--force]` | Print or create a `chmod 0600` split-credential fleet YAML template |
| `install-skill [--dir <path>]` | Print or install the bundled `< 20 KB` zero-trust `SKILL.md` runbook (`0600`) |
| `mcp-config` (`print-config`) | Output ready-to-paste zero-trust MCP client JSON snippet |
| `export-compliance --output-dir <dir> [--instance <id>] [--from-snapshot <path>]` | Export local `0600` SARIF 2.1.0 + `.sha256` sidecar from live NPM or saved `0600` JSON snapshot |
| `upgrade [--cache-only] [--dir <path>] [--offline] [--dry-run] [--json]` | Check latest npm version (SSRF-guarded), prune stale `~/.npm/_npx` caches safely, and optionally sync `SKILL.md` |
| `uninstall` | Print clean removal steps for package, inventory, and client config |
| `completion [bash\|zsh\|fish]` | Generate shell completion scripts |

> Cleartext secret CLI flags (`--password`, `--secret`, `--token`, `--totp-secret`, `--cf-secret`, `--api-token`) are rejected fail-closed with exit code `6`.

## Toolset Profiles (40 Curated Tools + 4 Resources + 4 Prompts)

| Profile | Tools Included | Default Posture |
| :--- | :---: | :--- |
| `sre-ro` *(default)* | `25` | Read-only inventory, logs, SRE diagnostics, concurrent fleet batch health/audit (`npm_batch_fleet_audit`), 21-check security audit, CVE check, signed config diff, local SARIF export, official docs grounding |
| `proxy-ops` | `33` | `sre-ro` + proxy/redirection/dead/stream/access-list creation, partial merged updates, one-shot Let's Encrypt, re-enable |
| `tls-ops` | `29` | `sre-ro` + Let's Encrypt request (`<2.13`/`>=2.13`), renewal, HTTP-01 challenge test, latched `S8` binary ZIP certificate export |
| `full` | `40` | All tools including Hybrid Safe Mode `npm_plan_destructive_change`, `npm_apply_planned_change` (real MCP elicitation), and latched `S6`/`S7` `npm_manage_account_or_setting` |

**MCP Resources:** `npm://fleet/instances`, `npm://hosts/summary`, `npm://certs/expiring`, `npm://skill/npm-operator`
**MCP SOP Prompts:** `sop_onboard_service_https`, `sop_certificate_renewal_triage`, `sop_security_posture_audit`, `sop_npm_docs_grounding`

## Governance, Architecture & Verification

- **FINOS CALM Architecture:** [architecture/mcp-nginx-proxy-manager.calm.json](architecture/mcp-nginx-proxy-manager.calm.json)
- **ADRs:** [ADR-0001](docs/adr/0001-record-architecture-decisions.md) · [ADR-0002](docs/adr/0002-rest-first-hybrid-safemode-and-docs-grounding.md)
- **EARS Specifications:** [Wave 1 (`v0.1.0`)](docs/specs/features/v010-foundation-security-and-client.spec.md) · [Wave 2 (`v0.2.0`)](docs/specs/features/v020-guardrails-tools-docs-and-secops.spec.md) · [Wave 3 (`v1.0.0`)](docs/specs/features/v030-http-transport-cli-and-release.spec.md) · [Wave 4 (`v1.1.0`)](docs/specs/features/v110-doctor-update-check-and-upgrade.spec.md) · [Wave 5 (`v1.2.0`)](docs/specs/features/v120-security-hardening-runtime-and-real-tests.spec.md) · [Wave 6 (`v1.3.0`)](docs/specs/features/v130-oidc-jwks-and-fleet-batch-orchestrator.spec.md)
- **Security Policy:** [SECURITY.md](SECURITY.md) ([ES](SECURITY.es.md))
- **Testing & Rule Zero Docker QA:** [TESTING.md](TESTING.md) ([ES](TESTING.es.md))
- **Roadmap:** [ROADMAP.md](ROADMAP.md) ([ES](ROADMAP.es.md))
- **Changelog:** [CHANGELOG.md](CHANGELOG.md) ([ES](CHANGELOG.es.md))

## License

MIT — Copyright (C) 2026 Tecno Consultores. See [LICENSE](LICENSE).
