<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Changelog

All notable changes to `@sinfallas/mcp-nginx-proxy-manager` are documented in this file following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.1.0] - 2026-12-23

### Added
- **SSRF-Guarded `doctor --live` Update Check & Assisted `upgrade` (`SPEC-V110`, `REQ-027..REQ-029`):** Added `assertAllowedNpmRegistryUrl` (`registry.npmjs.org`, HTTPS `:443`, `64 KiB` cap, public DNS, validated redirect), structured `update_check` in `doctor --live` (with `--offline` / `NPM_OFFLINE=true` zero-egress skip and redacted fail-soft errors), and assisted CLI `upgrade` (`--cache-only`, `--dir`, `--offline`, `--dry-run`, `--json`, `--help`) with anti-symlink `~/.npm/_npx` cache pruning, optional `SKILL.md` sync, and IDE `reload_notice`.

## [1.0.0] - 2026-12-22

### Added
- **Wave 1 (`SPEC-V010`, `REQ-001..REQ-010`):** QA-11X Enterprise repository bootstrap (`LICENSE` MIT, FINOS CALM trust-boundary model, ADRs `0001`/`0002`, pinned NPM `v2.17.1` OpenAPI manifest, Rule Zero non-root Docker QA harness, `server.json`), multi-instance split-credential config loader (`http://` and `https://`), `0600`/anti-symlink file guard, input validators, fail-closed exact-key recursive redactor, adaptive NPM REST client (single-flight JWT, RFC 6238 TOTP 2FA, Cloudflare Access, CA/TOFU TLS pinning, version detection `< 2.13` / `>= 2.17`, PUT merge mutex), per-instance circuit breaker, external SSRF/DNS guard, and bounded `log_dir` streaming reader.
- **Wave 2 (`SPEC-V020`, `REQ-011..REQ-019`):** Layered `S1`–`S8` anti-self-lockout guardrails, Hybrid Safe Mode HMAC-SHA256 planner (`TTL <= 300s`) + logical rollback, 39 curated MCP tools across 4 scoped profiles (`sre-ro`, `proxy-ops`, `tls-ops`, `full`) with dual `content`+`structuredContent` envelopes and MCP annotations, official `https://nginxproxymanager.com/` + `/api/schema` docs grounding (`24h`/`5m` cache + offline fallback), 20-check security posture audit, canonical signed drift diff (SHA-256 + Ed25519), offline + opt-in NVD v2.0 CVE matcher, `0600` SARIF 2.1.0 exporter, live TLS probe, 4 `npm://` resources, and 4 sanitized `sop_*` prompts verified over real MCP SDK `InMemoryTransport`.
- **Wave 3 (`SPEC-V030`, `REQ-020..REQ-026`):** Hardened Stateless Streamable HTTP (`POST /mcp`, OWASP OSHP headers, `Host`/CIDR allowlists, `415`/`413`/`429` dual read/mutation rate limits, private-only `/healthz`, RFC 9728 metadata, authenticated Prometheus `/metrics` RED + `npm_certificate_expiry_timestamp_seconds`), fail-closed HTTP authentication (`MCP_HTTP_TOKEN >= 32`, `0600` RBAC YAML, local `ES256`/`RS256` PEM JWT), symlink-safe `0600` NDJSON audit log, complete 9-subcommand CLI lifecycle (`serve`, `doctor`, `init-inventory`, `install-skill`, `mcp-config`, `export-compliance`, `upgrade`, `uninstall`, `completion`), and live ephemeral Docker `jc21/nginx-proxy-manager` `v2.17.1` E2E verification (`scripts/test-live-npm-docker.sh`).
