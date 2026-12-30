<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Feature Spec: Wave 2 (`v0.2.0`) — S1–S8 Guardrails, Hybrid Safe Mode, Curated MCP Tool Catalog, Official Docs Grounding & SecOps Intelligence

- **Spec-ID:** SPEC-V020-TOOLS-DOCS-SECOPS
- **Status:** APPROVED
- **Origin:** FORWARD
- **Scope:** `src/security/guardrails.ts`, `src/services/`, `src/tools/`, `src/resources/`, `src/prompts/`, `src/server/mcpServer.ts`, `tests/`
- **Updated:** 2026-12-30
- **Approved-From:** `npm_mcp_analysis_and_plan.md` (11/11 `/grill-me` decisions approved by user `2026-12-22`; `REQ-012` `OPT-A` clarification ratified by user via `/grill-me` on `2026-12-30` following unanimous `5-0` `curia-r1-02` advisory)

## 1. Requirements (EARS)

- **REQ-011** `[MUST]` (`Unwanted`): IF any caller attempts a write while `NPM_ALLOW_WRITES=false` or instance `allow_writes=false`, targets `/tokens`, mutates a protected domain or a certificate/access-list bound to a protected host (`S1`), writes `advanced_config` without `NPM_ALLOW_ADVANCED_CONFIG=true`, mutates `/users` or `/settings` without `NPM_ALLOW_ACCOUNT_MUTATION=true` (`S6`), targets the authenticated service account `me` or its live email (`S7`), or exports certificate private keys without `NPM_ALLOW_CERT_EXPORT=true` (`S8`) THEN THE SYSTEM SHALL refuse the request fail-closed with a structured `GuardrailRefusalError` before executing the upstream mutation.
- **REQ-012** `[MUST]` (`Event-driven`): WHEN a destructive mutation (`delete_*`, `disable_*` on supported hosts/streams) is requested while double-lock writes are enabled (`NPM_ALLOW_WRITES=true` AND instance `allow_writes=true`), THE SYSTEM SHALL enforce Hybrid Safe Mode requiring a single-use HMAC-SHA256 signed plan (`TTL <= 300s`), constant-time confirmation code verification (or real MCP `elicitInput`), live pre-mutation snapshot capture (`snapshotSha256` drift check), and automatic logical rollback on post-change verification failure; modifying access lists (`npm_upsert_access_list`) and renewing certificates (`npm_renew_certificate`) SHALL enforce `S1` dependent/live-domain guardrails, `dry_run=true` previews, and pre-mutation rollback snapshots (`?expand=items,clients` for access lists) without breaking `proxy-ops`/`tls-ops` profiles; standard `create`/`update`/`enable` operations SHALL support `dry_run=true` previews and pre-mutation rollback snapshots.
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
| REQ-011 | MUST | PASS | `src/security/guardrails.ts:367` | `tests/security/guardrailsAndSafeMode.test.ts:74` | Layered S1–S8 guardrails + D13 `/tokens` exclusion + reverse dep scan |
| REQ-012 | MUST | PASS | `src/services/safeMode.ts:163`, `src/tools/mutationTools.ts:1051` | `tests/security/guardrailsAndSafeMode.test.ts:405`, `tests/protocol/mcpServer.test.ts:505` | Hybrid Safe Mode HMAC planner (`TTL <= 300s`) for `delete|disable`, `S1`/`dry_run`/rollback on upserts & cert renew (human-ratified `curia-r1-02` `OPT-A`) |
| REQ-013 | MUST | PASS | `src/services/docsGrounding.ts:629` | `tests/unit/docsGrounding.test.ts:20` | `nginxproxymanager.com` sitemap/HTML + `/api/schema` + 24h/5m cache |
| REQ-014 | MUST | PASS | `src/server/toolProfiles.ts:80`, `src/server/outputEnvelope.ts:29`, `src/server/mcpServer.ts:163` | `tests/protocol/mcpServer.test.ts:105` | 39 curated tools, 4 profiles (`sre-ro` 22 RO + 2 local-file audit tools), globs, MCP annotations |
| REQ-015 | MUST | PASS | `src/services/diagnose.ts:105` | `tests/unit/diagnoseAndSecOps.test.ts:66` | Domain lookup, expiring certs `used_by`, pinned live TLS probe, LE 1-shot |
| REQ-016 | MUST | PASS | `src/services/securityAudit.ts:480` | `tests/unit/diagnoseAndSecOps.test.ts:382` | 21 deterministic NPM hardening checks (`NPM-SEC-001..021`) |
| REQ-017 | MUST | PASS | `src/services/configDiff.ts:243` | `tests/unit/diagnoseAndSecOps.test.ts:582` | Canonical JSON drift diff + SHA-256 + detached Ed25519 verification |
| REQ-018 | MUST | PASS | `src/services/cveMatcher.ts:334`, `src/services/sarifExport.ts:81` | `tests/unit/diagnoseAndSecOps.test.ts:739` | Offline + opt-in NVD v2.0 CVE matcher + 0600 SARIF 2.1.0 + `.sha256` |
| REQ-019 | MUST | PASS | `src/resources/npmResources.ts:30`, `src/prompts/npmPrompts.ts:31`, `src/server/mcpServer.ts:163` | `tests/protocol/mcpServer.test.ts:106` | 4 `npm://` resources, 4 `sop_*` prompts, verified over `InMemoryTransport` |
