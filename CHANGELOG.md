<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Changelog

All notable changes to `@sinfallas/mcp-nginx-proxy-manager` are documented in this file following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- QA-11X Enterprise repository bootstrap (`LICENSE` MIT, FINOS CALM trust-boundary model, ADRs `0001`/`0002`, pinned NPM `v2.17.1` OpenAPI manifest, Rule Zero non-root Docker QA harness, `server.json`).
- Approved Wave 1 EARS specification (`SPEC-V010-FOUNDATION`, `REQ-001..REQ-010`).
- Wave 1 foundation implementation: multi-instance split-credential config loader (`http://` and `https://`), `0600`/anti-symlink file guard, input validators, fail-closed exact-key recursive redactor, adaptive NPM REST client (single-flight JWT, RFC 6238 TOTP 2FA, Cloudflare Access, CA/TOFU TLS pinning, version detection `< 2.13` / `>= 2.17`, PUT merge mutex), per-instance circuit breaker, external SSRF/DNS guard, bounded `log_dir` streaming reader, and TTY-safe CLI entrypoint.
- Wave 2 (`SPEC-V020`, `REQ-011..REQ-019`) certified implementation: layered `S1`–`S8` anti-self-lockout guardrails, Hybrid Safe Mode HMAC-SHA256 planner + rollback, 39 curated MCP tools across 4 scoped profiles (`sre-ro`, `proxy-ops`, `tls-ops`, `full`) with dual `content`+`structuredContent` envelopes and MCP annotations, official `https://nginxproxymanager.com/` + `/api/schema` docs grounding (`24h`/`5m` cache + offline fallback), 20-check security posture audit, canonical signed drift diff (SHA-256 + Ed25519), offline + opt-in NVD v2.0 CVE matcher, `0600` SARIF 2.1.0 exporter, live TLS probe, 4 `npm://` resources, and 4 sanitized `sop_*` prompts verified over real MCP SDK `InMemoryTransport`.
