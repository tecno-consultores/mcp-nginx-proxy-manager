<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `@sinfallas/mcp-nginx-proxy-manager`

> **Language:** **English (Canonical)** · [Leer en Español](README.es.md)

Zero-trust standalone Model Context Protocol (MCP) server and CLI lifecycle manager for **Nginx Proxy Manager (`v2.11–v2.17+`)** fleets over the native REST API (`/api`) — read-only by default, multi-instance fleet support, official `nginxproxymanager.com` documentation grounding, Hybrid Safe Mode guardrails, and QA-11X Enterprise certification.

Architectural sibling of [`@sinfallas/mcp-mikrotik-rest`](https://github.com/tecno-consultores/mcp-mikrotik-rest) and [`@sinfallas/mcp-proxmox-rest`](https://github.com/tecno-consultores/mcp-proxmox-rest).

## Key Capabilities

- **Adaptive Multi-Instance NPM Client (`v2.11–v2.17+`):** Supports single-instance env vars or `0600` YAML/JSON split-credential (`*_env`) inventories over both `http://` and `https://` (with strict CA / 64-hex SHA-256 TOFU pinning when HTTPS is used), single-flight JWT refresh, RFC 6238 TOTP 2FA (`node:crypto`), Cloudflare Access Service Tokens, per-instance circuit breakers, Let's Encrypt `< 2.13` / `>= 2.13` schema adaptation, and native `v2.17+` REST logs (`GET /api/logs/sources`, `/api/logs/tail`) with bounded `log_dir` fallback.
- **Layered `S1`–`S8` Guardrails & Hybrid Safe Mode:** Read-only by default (`sre-ro`); `NPM_PROTECTED_DOMAINS` (auto-seeded from `NPM_URL`, bidirectional wildcards, live-state checks + reverse cert/access-list dependency scan), non-overridable self-account lock (`S7`), permanent `/tokens` oracle exclusion, opt-in latches (`NPM_ALLOW_ADVANCED_CONFIG`, `NPM_ALLOW_ACCOUNT_MUTATION`, `NPM_ALLOW_CERT_EXPORT`), `dry_run` previews, and HMAC-SHA256 signed plans (`TTL <= 300s`) with logical rollback for destructive operations.
- **Official Docs Grounding (`nginxproxymanager.com` + `/api/schema`):** `npm_search_docs` and `npm_get_doc_topic` with `24h` positive / `5m` negative cache, in-flight coalescing, strict HTTPS/DNS SSRF guard, offline curated index, local OpenAPI schema grounding, and air-gap `NPM_OFFLINE=true` support.
- **SecOps & SRE Intelligence:** `npm_find_host_by_domain`, `npm_audit_expiring_certificates`, `npm_verify_tls_deployment`, `npm_audit_security`, signed config drift (`npm_diff_config`), offline + NVD v2.0 CVE matcher, and local `0600` SARIF 2.1.0 export.
- **Dual Transport & 9-Subcommand CLI:** Local `stdio` + hardened Stateless Streamable HTTP (`POST /mcp`, Bearer/RBAC/JWT, OWASP OSHP, `/healthz`, Prometheus `/metrics`) and `serve`, `doctor`, `init-inventory`, `install-skill`, `mcp-config`, `export-compliance`, `upgrade`, `uninstall`, `completion`.

## Governance & Specifications

- **FINOS CALM Trust-Boundary Model:** [architecture/mcp-nginx-proxy-manager.calm.json](architecture/mcp-nginx-proxy-manager.calm.json)
- **ADRs:** [ADR-0001](docs/adr/0001-record-architecture-decisions.md) · [ADR-0002](docs/adr/0002-rest-first-hybrid-safemode-and-docs-grounding.md)
- **Feature Specs (EARS):** [Wave 1 `v0.1.0`](docs/specs/features/v010-foundation-security-and-client.spec.md)
- **Security Policy:** [SECURITY.md](SECURITY.md) ([ES](SECURITY.es.md))
- **Testing Strategy:** [TESTING.md](TESTING.md) ([ES](TESTING.es.md))
- **Roadmap:** [ROADMAP.md](ROADMAP.md) ([ES](ROADMAP.es.md))
- **Changelog:** [CHANGELOG.md](CHANGELOG.md) ([ES](CHANGELOG.es.md))

## License

MIT — Copyright (C) 2026 Tecno Consultores. See [LICENSE](LICENSE).
