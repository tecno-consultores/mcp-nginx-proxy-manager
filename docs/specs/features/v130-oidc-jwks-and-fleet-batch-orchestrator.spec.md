<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Feature Spec: Remote SSRF-Pinned OIDC/JWKS Dynamic Key Rotation & Multi-Instance Fleet Batch Orchestrator (`v1.3.0`)

- **Spec-ID:** SPEC-V130-OIDC-JWKS-AND-FLEET-BATCH
- **Status:** APPROVED
- **Origin:** FORWARD
- **Scope:** `src/security/jwtVerifier.ts`, `src/security/oidcJwks.ts`, `src/security/rbac.ts`, `src/runtime/bootstrap.ts`, `src/server/httpServer.ts`, `src/services/fleetBatch.ts`, `src/tools/readTools.ts`, `src/version.ts`, `stryker.config.json`, `package.json`, `server.json`, `architecture/mcp-nginx-proxy-manager.calm.json`, `assets/SKILL.md`, `tests/`
- **Updated:** 2026-12-31
- **Approved-From:** Explicit user authorization (`2026-12-31`: A1 *"todo lo pendiente"* including `mcp-nginx-proxy-manager v1.3.0` roadmap backlog)

## 1. Requirements (EARS)

- **REQ-042** `[MUST]` (`Event-Driven` / `Unwanted`): WHEN `OidcJwksVerifier` (`src/security/oidcJwks.ts`) verifies an `ES256` or `RS256` Bearer JWT against a remote HTTPS JWKS endpoint, THE SYSTEM SHALL enforce strict pre-DNS URL validation (`https://`, standard port `443` or explicit HTTPS port allowed only on allowlisted hosts, zero userinfo, zero control characters, zero backslash/dot-segment traversal, mandatory explicit `allowedHosts` match) and DNS-pinned `undici` fetching rejecting any non-public IP (`isBlockedNonPublicIp`), `redirect: "error"`, bounded body size (`<= 262144` bytes), request timeout (`<= 10000ms`), and fail-closed `OFFLINE_MODE_ACTIVE` when `offlineMode: true`; IF the JWKS URL uses non-HTTPS, an unallowlisted host, path traversal, or resolves to a non-public IP or `NPM_OFFLINE=true`, THEN THE SYSTEM SHALL reject the request fail-closed with `NpmSecurityError` without issuing remote HTTP traffic; THE SYSTEM SHALL cache valid keys for `cacheTtlSeconds` (`1..3600`, default `300`), deduplicate concurrent remote fetches via `inFlightFetch`, enforce per-`kid` unknown-key cooldown (`30000ms`, `<= 64` tracked keys), require `use === "sig"` (if present), `alg === expectedAlg` (if present), and strong keys (`ES256` P-256 / `RS256 >= 2048` bits), and preserve usable stale keys on transient transport/empty-key errors while NEVER bypassing `NpmSecurityError` / offline / SSRF blocks.
- **REQ-043** `[MUST]` (`Event-Driven` / `Unwanted`): WHEN `MCP_JWT_JWKS_URL` is configured for Streamable HTTP (`src/security/rbac.ts`, `src/runtime/bootstrap.ts`, `src/server/httpServer.ts`), THE SYSTEM SHALL require `MCP_JWT_ISSUER`, `MCP_JWT_AUDIENCE`, and `MCP_JWT_JWKS_ALLOWED_HOSTS` (failing closed with `NpmConfigError` on partial/invalid config, invalid `MCP_JWT_JWKS_TTL_SECONDS` outside `1..3600`, or JWKS host not in allowlist), accept `authenticateHttpRequestAsync` for `/mcp` and `/metrics` with `authMethod: "jwt_jwks"`, forward `runtime.offline` into the JWKS verifier so `NPM_OFFLINE=true` blocks remote JWKS egress, and preserve 100% backwards compatibility with existing `scoped_token_env`, `jwt_pem`, and static `bearer_token` modes.
- **REQ-044** `[MUST]` (`Event-Driven` / `Unwanted`): WHEN `runFleetBatchAudit` (`src/services/fleetBatch.ts`) orchestrates multi-instance health and/or security posture checks across configured NPM instances, THE SYSTEM SHALL execute with bounded concurrency (`1..10`, default `4`), enforce a per-instance latency budget (`perInstanceTimeoutMs` in `500..60000`, default `10000`, emitting `status: "TIMEOUT"` with clean timer teardown when breached), isolate per-instance transport/API failures fail-soft (`status: "ERROR"` with redacted error message) so one unhealthy instance never aborts sibling instances, validate requested `instances` IDs fail-closed (`NpmConfigError` on unknown instance), and return deterministic sorted per-instance entries plus aggregate latency metrics (`total`, `succeeded`, `failed`, `timedOut`, `budgetBreached`, `maxLatencyMs`, `p95LatencyMs`, `totalDurationMs`).
- **REQ-045** `[MUST]` (`Event-Driven` / `Unwanted`): WHEN an MCP client invokes `npm_batch_fleet_audit` (`src/tools/readTools.ts`, 40th curated tool, group `sre-ro`, `RO_LOCAL`), THE SYSTEM SHALL accept `{ mode?: "health" | "audit" | "both", instances?: string[], concurrency?: 1..10, per_instance_timeout_ms?: 500..60000 }`, require `npm:audit` scope (`assertAuditScopeAllowed`) whenever `mode` is `"audit"` or `"both"` while allowing `npm:read` for `mode: "health"`, expose zero `/tokens` oracle surface, pass Tool-Poisoning checks, and conform to `ToolOutputEnvelopeSchema`.
- **REQ-046** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL achieve `>= 95%` per-file coverage across new and modified modules, expand `stryker.config.json` to include `src/security/oidcJwks.ts` and `src/services/fleetBatch.ts` (`>= 24` modules, `MSI >= 80%`), verify real-world offline loopback HTTPS JWKS rotation and concurrent multi-instance batch timeout proofs in `tests/integration/realWorld.test.ts`, synchronize `package.json`, `src/version.ts`, `server.json`, `architecture/mcp-nginx-proxy-manager.calm.json` (`1.3.0`, `QA-11X v3.30`), `assets/SKILL.md`, and bilingual EN/ES docs (`README`, `CHANGELOG`, `TESTING`, `ROADMAP`), and refresh `graphify-out/`.

## 2. Out of Scope (Anti-YAGNI)

- OIDC Discovery (`/.well-known/openid-configuration`) auto-chasing — operators configure explicit allowlisted `MCP_JWT_JWKS_URL` + `MCP_JWT_JWKS_ALLOWED_HOSTS` directly to eliminate extra SSRF hops.
- Mutating batch operations across multiple NPM instances — `npm_batch_fleet_audit` is strictly read-only (`RO_LOCAL`).
- Cloud CI auto-publishing or editing tracked files in `docs-11x` / `ops-11x-website`.

## 3. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-042 | MUST | PASS | `src/security/oidcJwks.ts:184`, `src/security/jwtVerifier.ts:240` | `tests/security/oidcJwks.test.ts:49` | SSRF-pinned HTTPS JWKS dynamic key rotation, caching, cooldown, offline fail-closed |
| REQ-043 | MUST | PASS | `src/security/rbac.ts:241`, `src/runtime/bootstrap.ts:171`, `src/server/httpServer.ts:575` | `tests/security/oidcJwks.test.ts:264` | Async HTTP auth wiring, env validation, `jwt_jwks` principal |
| REQ-044 | MUST | PASS | `src/services/fleetBatch.ts:214` | `tests/unit/fleetBatch.test.ts:55` | Bounded concurrency worker pool, per-instance latency budgets, fault isolation (`80.15%` MSI) |
| REQ-045 | MUST | PASS | `src/tools/readTools.ts:612` | `tests/unit/fleetBatch.test.ts:101` | `npm_batch_fleet_audit` (40th tool, `sre-ro`, `npm:audit` guard) |
| REQ-046 | MUST | PASS | `stryker.config.json:14`, `package.json:3`, `server.json:6`, `architecture/mcp-nginx-proxy-manager.calm.json:6` | `tests/unit/schemaDrift.test.ts:16`, `tests/integration/realWorld.test.ts:818` | `v1.3.0` parity, 24-module Stryker `80.02%` MSI, real-world proofs, Graphify, `6/6` lab PASS |
