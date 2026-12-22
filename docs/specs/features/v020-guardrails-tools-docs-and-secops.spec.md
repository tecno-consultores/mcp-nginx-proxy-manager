<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Feature Spec: Wave 2 (`v0.2.0`) — S1–S8 Guardrails, Hybrid Safe Mode, Curated MCP Tool Catalog, Official Docs Grounding & SecOps Intelligence

- **Spec-ID:** SPEC-V020-TOOLS-DOCS-SECOPS
- **Status:** APPROVED
- **Origin:** FORWARD
- **Scope:** `src/security/guardrails.ts`, `src/services/`, `src/tools/`, `src/resources/`, `src/prompts/`, `src/server/mcpServer.ts`, `tests/`
- **Updated:** 2026-12-22
- **Approved-From:** `npm_mcp_analysis_and_plan.md` (11/11 `/grill-me` decisions approved by user `2026-12-22`)

## 1. Requirements (EARS)

- **REQ-011** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL enforce layered `S1`–`S8` guardrails before any upstream write or key export: `S1` protected domains (auto-seeded from instance URL + `NPM_PROTECTED_DOMAINS`, bidirectional wildcards excluding apex, live-state `GET` inspection on `PUT`/`DELETE`/`disable`, and reverse dependency scan across all host/stream families for certificates and access lists), `S6` path-prefix latch on `/users` and `/settings` (`NPM_ALLOW_ACCOUNT_MUTATION=false` default), `S7` non-overridable self-account lock (refusing `userID='me'` and matching authenticated email), `S8` private-key certificate export latch (`NPM_ALLOW_CERT_EXPORT=false` default), `advanced_config` opt-in latch (`NPM_ALLOW_ADVANCED_CONFIG=false` default on hosts and custom locations), and permanent exclusion of `/tokens` auth oracle endpoints.
- **REQ-012** `[MUST]` (`Event-driven`): WHEN a destructive or high-impact mutation (`delete_*`, `disable_*`, or modifying an in-use certificate/access-list) is requested while double-lock writes are enabled (`NPM_ALLOW_WRITES=true` AND instance `allow_writes=true`), THE SYSTEM SHALL enforce Hybrid Safe Mode requiring a single-use HMAC-SHA256 signed plan (`TTL <= 300s`), constant-time confirmation code verification, live pre-mutation snapshot capture, and automatic logical rollback on post-change verification failure; standard `create`/`update`/`enable` operations SHALL support `dry_run=true` previews and pre-mutation rollback snapshots.
- **REQ-013** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL expose `npm_search_docs` and `npm_get_doc_topic` (`RO_OPEN_WORLD`) across all 4 toolset profiles, grounding both official `https://nginxproxymanager.com/` documentation (`sitemap.xml` + curated offline index + `24h` positive / `5m` negative cache + in-flight coalescing + VitePress HTML-to-text extraction under strict SSRF/DNS guards) and the NPM REST OpenAPI schema (`GET /api/schema` local-node fallback + pinned offline `schemas/npm-openapi-2.17.1.json`).
- **REQ-014** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL register a curated intention-oriented MCP tool catalog partitioned into 4 scoped profiles (`sre-ro` default, `proxy-ops`, `tls-ops`, `full`) plus glob filters (`NPM_TOOLS_ALLOW`/`NPM_TOOLS_DENY`), declaring explicit MCP `annotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), strict Zod input validation, validated dual `content` + `structuredContent` output envelopes, and documented client-side `limit`/`offset`/`domain`/`enabled`/`compact` filtering.
- **REQ-015** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL provide SRE diagnostic and workflow tools (`npm_find_host_by_domain`, `npm_audit_expiring_certificates` with `used_by` references across proxy/redirection/dead/stream hosts, `npm_verify_tls_deployment` live port-443 TLS handshake comparison, and `npm_create_proxy_host_with_letsencrypt` supporting HTTP-01/DNS-01, `dry_run=true`, and timeout recovery).
- **REQ-016** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL implement `npm_audit_security` evaluating `>= 20` deterministic Nginx Proxy Manager hardening checks (HTTP-only hosts, missing `ssl_forced`, missing `hsts_enabled`, missing `block_exploits`, `advanced_config` usage, wildcard/open access lists, expired/expiring/orphan certificates, exposed TCP/UDP streams, disabled hosts, outdated NPM version) returning severity-classified findings.
- **REQ-017** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL implement `npm_diff_config` producing canonicalized volatile-stripped declarative NPM JSON snapshots, SHA-256 baseline digests, local `0600` golden snapshot capture/comparison, and optional detached Ed25519 signature verification (`NPM_BASELINE_PUBKEY_PATH`).
- **REQ-018** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL implement `npm_check_cves` (offline curated NPM/OpenResty CVE seed merged with opt-in NIST NVD v2.0 bypassed when `NPM_OFFLINE=true`) and `npm_export_compliance_sarif` writing local `0600` SARIF 2.1.0 + `.sha256` sidecar files (`SEC-06` redacted, zero external push).
- **REQ-019** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL register `npm://` MCP resources (`npm://fleet/instances`, `npm://hosts/summary`, `npm://certs/expiring`, `npm://skill/npm-operator`) and sanitized SOP prompts (`sop_onboard_service_https`, `sop_certificate_renewal_triage`, `sop_security_posture_audit`, `sop_npm_docs_grounding`) verified end-to-end over real MCP SDK `InMemoryTransport` (`QA-CONTRACT-SDK-01`).

## 2. Out of Scope (Deferred to Wave 3)

- Stateless Streamable HTTP server (`POST /mcp`, RBAC/JWT, OWASP OSHP, `/healthz`, `/metrics`), full 9-subcommand CLI lifecycle, and live Docker `jc21/nginx-proxy-manager` integration suite -> Wave 3 (`v0.3.0` / `v1.0.0`).

## 3. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-011 | MUST | PASS | `src/security/guardrails.ts:1-278` | `tests/security/guardrailsAndSafeMode.test.ts:34-156` | Layered S1–S8 guardrails + D13 `/tokens` exclusion + reverse dep scan |
| REQ-012 | MUST | PASS | `src/services/safeMode.ts:1-214`, `src/tools/mutationTools.ts:554-750` | `tests/security/guardrailsAndSafeMode.test.ts:158-264`, `tests/protocol/mcpServer.test.ts:434-760` | Hybrid Safe Mode HMAC planner (`TTL <= 300s`), anti-replay nonce, rollback |
| REQ-013 | MUST | PASS | `src/services/docsGrounding.ts:1-578` | `tests/unit/docsGrounding.test.ts:19-182` | `nginxproxymanager.com` sitemap/HTML + `/api/schema` + 24h/5m cache |
| REQ-014 | MUST | PASS | `src/server/toolProfiles.ts:1-95`, `src/server/outputEnvelope.ts:1-60`, `src/server/mcpServer.ts:1-144`, `src/tools/readTools.ts:1-619`, `src/tools/mutationTools.ts:1-787` | `tests/protocol/mcpServer.test.ts:56-760` | 39 curated tools, 4 profiles (`sre-ro` 24 RO), globs, MCP annotations |
| REQ-015 | MUST | PASS | `src/services/diagnose.ts:1-479` | `tests/unit/diagnoseAndSecOps.test.ts:54-292` | Domain lookup, expiring certs `used_by`, live TLS probe, LE 1-shot |
| REQ-016 | MUST | PASS | `src/services/securityAudit.ts:1-399` | `tests/unit/diagnoseAndSecOps.test.ts:294-354` | 20 deterministic NPM hardening checks (`NPM-SEC-001..020`) |
| REQ-017 | MUST | PASS | `src/services/configDiff.ts:1-190` | `tests/unit/diagnoseAndSecOps.test.ts:356-416` | Canonical JSON drift diff + SHA-256 + detached Ed25519 verification |
| REQ-018 | MUST | PASS | `src/services/cveMatcher.ts:1-152`, `src/services/sarifExport.ts:1-101` | `tests/unit/diagnoseAndSecOps.test.ts:346-354,418-482` | Offline + opt-in NVD v2.0 CVE matcher + 0600 SARIF 2.1.0 + `.sha256` |
| REQ-019 | MUST | PASS | `src/resources/npmResources.ts:1-113`, `src/prompts/npmPrompts.ts:1-130`, `src/server/mcpServer.ts:116-144` | `tests/protocol/mcpServer.test.ts:96-286` | 4 `npm://` resources, 4 `sop_*` prompts, verified over `InMemoryTransport` |
