<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `@sinfallas/mcp-nginx-proxy-manager`

> **Language:** **English (Canonical)** · [Leer en Español](README.es.md)

Zero-trust standalone Model Context Protocol (MCP) server and 9-subcommand CLI lifecycle manager for **Nginx Proxy Manager (`v2.11–v2.17+`)** fleets over the native REST API (`/api`) — read-only by default, multi-instance fleet support, official `nginxproxymanager.com` documentation grounding, Hybrid Safe Mode guardrails (`S1`–`S8`), hardened Stateless Streamable HTTP, and QA-11X Enterprise certification.

Architectural sibling of [`@sinfallas/mcp-mikrotik-rest`](https://github.com/tecno-consultores/mcp-mikrotik-rest) and [`@sinfallas/mcp-proxmox-rest`](https://github.com/tecno-consultores/mcp-proxmox-rest).

## Highlights

- **Adaptive Multi-Instance NPM REST Client (`v2.11–v2.17+`):** Single-instance env vars or `chmod 0600` YAML/JSON split-credential (`*_env`) inventories. Supports both `http://` and `https://` NPM endpoints (enforcing strict TLS validation with optional custom CA or 64-hex SHA-256 TOFU pinning when HTTPS is used), single-flight JWT login & refresh, optional RFC 6238 TOTP 2FA (`node:crypto`, zero extra deps), Cloudflare Access Service Tokens, per-instance circuit breakers, automatic `< 2.13` / `>= 2.13` Let's Encrypt schema adaptation, per-resource `PUT` merge mutex, and native `v2.17+` REST logs (`GET /api/logs/sources`, `/api/logs/tail`) with bounded `log_dir` streaming fallback (`500` lines / `50 MiB`, anti-symlink).
- **39 Curated Tools across 4 Scoped Profiles:** `sre-ro` (**default**, 24 read-only / audit / docs tools), `proxy-ops`, `tls-ops`, and `full` (all 39 tools), plus `NPM_TOOLS_ALLOW`/`NPM_TOOLS_DENY` glob filters, explicit MCP `annotations`, Zod `outputSchema`, and dual `content` + `structuredContent` redacted envelopes.
- **Layered `S1`–`S8` Guardrails & Hybrid Safe Mode:** Read-only by default (`NPM_ALLOW_WRITES=false` + per-instance `allow_writes: false` + HTTP RBAC scope `npm:mutate`). Includes `S1` protected domains (auto-seeded from `NPM_URL`, bidirectional wildcards excluding apex, live-state `GET` check, reverse cert/access-list dependency scan across all 4 host/stream families), non-overridable `S7` self-account lock (`me` + live email match), permanent exclusion of `/tokens` credential oracle, independent opt-in latches (`NPM_ALLOW_ADVANCED_CONFIG`, `NPM_ALLOW_ACCOUNT_MUTATION`, `NPM_ALLOW_CERT_EXPORT`), `dry_run=true` previews, and single-use HMAC-SHA256 signed plans (`TTL <= 300s`) with adaptive approval and logical rollback.
- **Official Docs Grounding (`nginxproxymanager.com` + `/api/schema`):** `npm_search_docs`, `npm_get_doc_topic`, and `sop_npm_docs_grounding` backed by `sitemap.xml`, curated offline index, `24h` positive / `5m` negative cache, in-flight coalescing, VitePress HTML-to-text extraction, strict HTTPS/DNS SSRF guard, live `/api/schema` + pinned `v2.17.1` OpenAPI snapshot, and air-gap `NPM_OFFLINE=true` mode.
- **SecOps & SRE Intelligence:** Cross-resource domain lookup (`npm_find_host_by_domain`), expiring certificate audit with `used_by` references (`npm_audit_expiring_certificates`), live port-443 TLS leaf probe (`npm_verify_tls_deployment`), 20-check security posture audit (`npm_audit_security`), canonical SHA-256/Ed25519 config drift (`npm_diff_config`), offline + opt-in NVD v2.0 CVE matcher (`npm_check_cves`), and local `0600` SARIF 2.1.0 + `.sha256` export (`npm_export_compliance_sarif`).
- **Dual Transport (`stdio` + Hardened Stateless Streamable HTTP):** `POST /mcp` (default `127.0.0.1:3000`), fail-closed auth (`MCP_HTTP_TOKEN >= 32` chars, `0600` RBAC YAML, or local `ES256`/`RS256` PEM JWT), RFC 9728 `/.well-known/oauth-protected-resource`, OWASP OSHP headers, `Host`/CIDR allowlists, `415`/`413`/`429` guards (`60` reads/min, `15` mutations/min), private-only `/healthz`, authenticated Prometheus `/metrics` (RED + `npm_certificate_expiry_timestamp_seconds`), and symlink-safe `0600` NDJSON audit logs.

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
        "NPM_ALLOW_WRITES": "false"
      }
    }
  }
}
```

### Multi-Instance `0600` Fleet Inventory

Generate a split-credential `chmod 0600` template (references environment variable names via `*_env` only — cleartext secrets inside the YAML file are rejected fail-closed):

```bash
npx -y @sinfallas/mcp-nginx-proxy-manager init-inventory --output ~/.config/mcp-nginx-proxy-manager/npm-fleet.yaml
NPM_INVENTORY_FILE=~/.config/mcp-nginx-proxy-manager/npm-fleet.yaml \
  NPM_HOMELAB_PASSWORD="..." \
  npx -y @sinfallas/mcp-nginx-proxy-manager doctor --live
```

## Hardened Stateless Streamable HTTP

`serve --http` fails closed with exit code `6` unless at least one authentication mode is configured (`MCP_HTTP_TOKEN >= 32` chars, `MCP_RBAC_TOKENS_FILE`, or `MCP_JWT_PUBLIC_KEY_FILE` + issuer/audience):

```bash
MCP_HTTP_HOST=127.0.0.1 \
MCP_HTTP_PORT=3000 \
MCP_HTTP_TOKEN="$(openssl rand -hex 32)" \
MCP_HTTP_AUDIT_LOG_PATH=~/.config/mcp-nginx-proxy-manager/audit.ndjson \
NPM_URL=http://127.0.0.1:81 \
NPM_EMAIL=mcp-agent@example.com \
NPM_PASSWORD="..." \
  npx -y @sinfallas/mcp-nginx-proxy-manager serve --http
```

## 9-Subcommand CLI

| Subcommand | Purpose |
| :--- | :--- |
| `serve [--stdio \| --http] [--host <ip>] [--port <n>] [--check]` | Start `stdio` or hardened Streamable HTTP MCP server, or validate config (`--check`) |
| `doctor [--live] [--offline]` | Validate config, `0600` files, guardrails, optional live `/api` probes, and `docs_reachable` |
| `init-inventory [--output <path>]` | Print or create a `chmod 0600` split-credential fleet YAML template |
| `install-skill [--dir <path>]` | Print or install the bundled `< 20 KB` zero-trust `SKILL.md` runbook |
| `mcp-config` (`print-config`) | Output ready-to-paste zero-trust MCP client JSON snippet |
| `export-compliance --output-dir <dir> [--instance <id>] [--offline-baseline]` | Export local `0600` SARIF 2.1.0 + `.sha256` sidecar |
| `upgrade` | Print safe package upgrade instructions |
| `uninstall` | Print clean removal steps for package, inventory, and client config |
| `completion [bash\|zsh\|fish]` | Generate shell completion scripts |

> Cleartext secret CLI flags (`--password`, `--secret`, `--token`, `--totp-secret`, `--cf-secret`, `--api-token`) are rejected fail-closed with exit code `6`.

## Toolset Profiles (39 Curated Tools + 4 Resources + 4 Prompts)

| Profile | Tools Included | Default Posture |
| :--- | :---: | :--- |
| `sre-ro` *(default)* | `24` | Read-only inventory, logs, SRE diagnostics, 20-check security audit, CVE check, signed config diff, local SARIF export, official docs grounding |
| `proxy-ops` | `32` | `sre-ro` + proxy/redirection/dead/stream/access-list creation, merged updates, one-shot Let's Encrypt, re-enable |
| `tls-ops` | `28` | `sre-ro` + Let's Encrypt request (`<2.13`/`>=2.13`), renewal, HTTP-01 challenge test, latched `S8` certificate export |
| `full` | `39` | All tools including Hybrid Safe Mode `npm_plan_destructive_change`, `npm_apply_planned_change`, and latched `S6`/`S7` `npm_manage_account_or_setting` |

**MCP Resources:** `npm://fleet/instances`, `npm://hosts/summary`, `npm://certs/expiring`, `npm://skill/npm-operator`
**MCP SOP Prompts:** `sop_onboard_service_https`, `sop_certificate_renewal_triage`, `sop_security_posture_audit`, `sop_npm_docs_grounding`

## Governance, Architecture & Verification

- **FINOS CALM Architecture:** [architecture/mcp-nginx-proxy-manager.calm.json](architecture/mcp-nginx-proxy-manager.calm.json)
- **ADRs:** [ADR-0001](docs/adr/0001-record-architecture-decisions.md) · [ADR-0002](docs/adr/0002-rest-first-hybrid-safemode-and-docs-grounding.md)
- **EARS Specifications:** [Wave 1 (`v0.1.0`)](docs/specs/features/v010-foundation-security-and-client.spec.md) · [Wave 2 (`v0.2.0`)](docs/specs/features/v020-guardrails-tools-docs-and-secops.spec.md) · [Wave 3 (`v1.0.0`)](docs/specs/features/v030-http-transport-cli-and-release.spec.md)
- **Security Policy:** [SECURITY.md](SECURITY.md) ([ES](SECURITY.es.md))
- **Testing & Rule Zero Docker QA:** [TESTING.md](TESTING.md) ([ES](TESTING.es.md))
- **Roadmap:** [ROADMAP.md](ROADMAP.md) ([ES](ROADMAP.es.md))
- **Changelog:** [CHANGELOG.md](CHANGELOG.md) ([ES](CHANGELOG.es.md))

## License

MIT — Copyright (C) 2026 Tecno Consultores. See [LICENSE](LICENSE).
