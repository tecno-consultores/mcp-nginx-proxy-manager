<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Living Roadmap — `@sinfallas/mcp-nginx-proxy-manager`

| Wave / Release | Scope & Specifications | Key Deliverables | Status |
| :--- | :--- | :--- | :---: |
| **Wave 1 (`v0.1.0`)** | `SPEC-V010` (`REQ-001..REQ-010`) | QA-11X Enterprise bootstrap, FINOS CALM, OpenAPI `v2.17.1` snapshot, config/inventory, `fileGuard`, `validators`, `redactor`, `ssrfGuard`, `circuitBreaker`, adaptive `npmClient`, `nginxLogReader`, CLI TTY anti-hang | Certified |
| **Wave 2 (`v0.2.0`)** | `SPEC-V020` (`REQ-011..REQ-019`) | `S1`–`S8` guardrails, Hybrid Safe Mode HMAC planner + rollback, 39 curated tools across 4 profiles, official `nginxproxymanager.com` + `/api/schema` docs grounding, 20-check audit, Ed25519 drift diff, NVD CVE matcher, SARIF 2.1.0, Resources & Prompts | Certified |
| **Wave 3 (`v1.0.0` GA)** | `SPEC-V030` (`REQ-020..REQ-026`) | Hardened Stateless Streamable HTTP (`POST /mcp`, Bearer/RBAC/JWT, OSHP, `/healthz`, `/metrics`, NDJSON `0600`), 9-subcommand CLI, live `jc21/nginx-proxy-manager` Docker integration, Stryker `MSI >= 80%`, Trivy `0` HIGH/CRITICAL | Certified |
| **Wave 4 (`v1.1.0`)** | `SPEC-V110` (`REQ-027..REQ-029`) | SSRF-guarded `registry.npmjs.org` update check in `doctor --live`, assisted CLI `upgrade` with anti-symlink `~/.npm/_npx` cache pruning & `SKILL.md` sync | Certified |
| **Wave 5 (`v1.2.0`)** | `SPEC-V120` (`REQ-030..REQ-041`) | Real pre-HTTP-byte `undici` TLS TOFU + full IPv6/pinned-DNS SSRF hardening, `NPM_OUTPUT_DIR` strict confinement + TOCTOU-free `0600` guard, complete `S1`/fail-closed `S7`, least-privilege `viewer` static Bearer + `npm:audit` scope, shared HTTP runtime state + lazy TTL cert metrics, real MCP `elicitInput` + `snapshotSha256` drift check, 21-check audit (`NPM-SEC-021`) + real NVD v2.0 CVSS/CPE + binary ZIP cert export + async streaming `nginxLogReader`, `tests/integration/realWorld.test.ts` + BATS/ShellCheck + `qa-docker-smoke` + 20-module Stryker (`MSI >= 80%`) | Certified |
| **Patch `v1.2.1`** | `SPEC-V020` (`REQ-012` `OPT-A`) & `SPEC-V120` Hardening | 3-round QA-11X convergence hardening (`CONVERGED`, `0` open findings): SSRF/CIDR/`inet_aton` & WHATWG path differential guards, blocked `updates.enabled` (`SAFE_MODE_REQUIRED`) & live `STREAM_PROTOCOL` lockouts, strict YAML typing, non-blocking `O_NOFOLLOW` `0600` NDJSON audit sink (`curia-r1-01`), immutable non-root `Dockerfile` + fleet `docker-compose.yml`, non-executing `.env` publisher, L12 chaos / L13 `--prod` stdio smoke / L14 PBT-fuzz, `13/13` BATS, and 22-module offline Stryker (`81.31%` MSI) | Certified |
| **Wave 6 (`v1.3.0`)** | `SPEC-V130` (`REQ-042..REQ-046`) | SSRF-pinned remote OIDC JWKS key rotation (`MCP_JWT_JWKS_URL`, `MCP_JWT_JWKS_ALLOWED_HOSTS`, `MCP_JWT_JWKS_TTL_SECONDS`, per-`kid` cooldown, stale-if-error, `NPM_OFFLINE` cutoff), concurrent multi-instance batch orchestrator (`npm_batch_fleet_audit`, `40` curated tools, `25` in `sre-ro`, bounded concurrency `1..10`, per-instance latency budgets, circuit-breaker reporting), CALM `QA-11X v3.30`, and `24`-module Stryker (`MSI >= 80%`) | Certified |

## Planned Next Increments
- [ ] Optional native NPM `v2.18+` schema diffing and automated drift alerts once upstream ships new OpenAPI releases.
