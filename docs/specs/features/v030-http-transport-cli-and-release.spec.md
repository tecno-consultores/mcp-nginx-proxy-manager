<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Feature Spec: Wave 3 (`v1.0.0`) — Hardened Stateless Streamable HTTP, 9-Subcommand CLI Lifecycle, Live Docker Integration & Release Readiness

- **Spec-ID:** SPEC-V030-HTTP-CLI-RELEASE
- **Status:** APPROVED
- **Origin:** FORWARD
- **Scope:** `src/server/httpServer.ts`, `src/runtime/bootstrap.ts`, `src/security/jwtVerifier.ts`, `src/security/rbac.ts`, `src/security/httpSecurity.ts`, `src/cli/`, `tests/protocol/`, `tests/integration/`, `server.json`, `scripts/publicar-mcp.sh`
- **Updated:** 2026-12-27
- **Approved-From:** `npm_mcp_analysis_and_plan.md` (11/11 `/grill-me` decisions approved by user `2026-12-22`)

## 1. Requirements (EARS)

- **REQ-020** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL expose a hardened Stateless Streamable HTTP transport (`serve --http`, default bind `127.0.0.1:3000`) serving `POST /mcp`, `GET /healthz` (restricted to local/private CIDRs), `GET /metrics` (authenticated Prometheus `0.0.4` RED metrics + `npm_certificate_expiry_timestamp_seconds`), and RFC 9728 `GET /.well-known/oauth-protected-resource`, attaching OWASP OSHP headers (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`) on every response.
- **REQ-021** `[MUST]` (`Unwanted`): IF `serve --http` starts without at least one configured authentication mode (Static Bearer `>= 32` chars with `timingSafeEqual`, `0600` RBAC YAML tokens file, or local asymmetric `ES256`/`RS256` PEM JWT rejecting `alg: "none"` and `HS*`) THEN THE SYSTEM SHALL fail closed with exit code `6`.
- **REQ-022** `[MUST]` (`Unwanted`): IF an HTTP request targets a disallowed `Host` header, originates outside `MCP_HTTP_ALLOWED_CIDRS`, uses non-JSON `Content-Type` (`415`), exceeds `1 MiB` body cap (`413`), or exceeds rate limits (`60` reads/min, `15` mutations/min) THEN THE SYSTEM SHALL reject the request before executing MCP tool handlers.
- **REQ-023** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL write symlink-safe `0600` NDJSON audit logs (`MCP_HTTP_AUDIT_LOG_PATH`) recording timestamp, `principal_id`, tool, resource, target id, and outcome without logging request bodies, passwords, or TOTP codes.
- **REQ-024** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL implement the complete 9-subcommand CLI lifecycle (`serve`, `doctor`, `init-inventory`, `install-skill`, `mcp-config`, `export-compliance`, `upgrade`, `uninstall`, `completion`) preserving `QA-CLI-TTY-01` anti-hang and rejecting cleartext secret flags with exit code `6`, with `doctor` reporting `docs_reachable: true | false | 'skipped_offline'`.
- **REQ-025** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL verify end-to-end compatibility against an ephemeral Docker `jc21/nginx-proxy-manager` container (auth, version detection, read/write/dry-run/rollback, guardrails, and native logs where supported) plus isolated `.tgz` tarball `--prod` CLI smoke verification (`make qa-pack`).
- **REQ-026** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL maintain exact manifest parity across `package.json`, `server.json`, `architecture/mcp-nginx-proxy-manager.calm.json`, and `dist/cli.js --version`, pass Stryker `MSI >= 80%`, Trivy `0` HIGH/CRITICAL, and generate a `docs-11x/propuestas/` handoff proposal upon `v1.0.0` GA readiness.

## 2. Out of Scope

- Cloud CI/CD auto-publish workflows (all npmjs and Official MCP Registry releases run strictly via local non-root Docker `scripts/publicar-mcp.sh`).
- Automatic `git push` without explicit user authorization (`QA-GIT-GATE-01`).

## 3. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-020 | MUST | PASS | `src/server/httpServer.ts:925`, `src/runtime/bootstrap.ts:433` | `tests/protocol/httpServer.test.ts:107` | Stateless Streamable HTTP `POST /mcp`, OWASP OSHP, `/healthz` private-only, `/metrics` Prometheus + cert expiry gauge, RFC 9728 |
| REQ-021 | MUST | PASS | `src/security/jwtVerifier.ts:231`, `src/security/rbac.ts:353`, `src/runtime/bootstrap.ts:191` | `tests/security/httpAuth.test.ts:152`, `tests/protocol/httpServer.test.ts:480` | Fail-closed exit code 6, Static Bearer >=32, 0600 RBAC YAML, local ES256/RS256 PEM JWT |
| REQ-022 | MUST | PASS | `src/security/ipCidr.ts:342`, `src/security/httpSecurity.ts:85`, `src/server/httpServer.ts:925` | `tests/security/httpAuth.test.ts:74`, `tests/protocol/httpServer.test.ts:480` | Host/CIDR allowlists, 415/413/429 dual read (60/m) & mutation (15/m) rate limits |
| REQ-023 | MUST | PASS | `src/security/httpSecurity.ts:245`, `src/server/httpServer.ts:925` | `tests/security/httpAuth.test.ts:640`, `tests/protocol/httpServer.test.ts:129` | Symlink-safe (`O_NOFOLLOW`) 0600 async NDJSON audit log, SEC-06 redacted, zero request bodies/secrets |
| REQ-024 | MUST | PASS | `src/cli/commands.ts:333`, `src/cli.ts:269` | `tests/unit/cliCommands.test.ts:58` | Full 9-subcommand CLI + `QA-CLI-TTY-01` + secret-flag exit 6 + `doctor` `docs_reachable` (`true`/`false`/`skipped_offline`/`skipped_not_live`) |
| REQ-025 | MUST | PASS | `scripts/test-live-npm-docker.sh:4`, `scripts/qa.sh:56` | `scripts/test-live-npm-docker.sh:4`, `tests/integration/realWorld.test.ts:294`, `tests/unit/schemaDrift.test.ts:120` | Live `jc21/nginx-proxy-manager` `v2.17.1@sha256` E2E + `./scripts/qa.sh pack` `--prod` stdio MCP smoke verified |
| REQ-026 | MUST | PASS | `package.json:3`, `server.json:6`, `architecture/mcp-nginx-proxy-manager.calm.json:7` | `tests/unit/schemaDrift.test.ts:16` | Manifest parity (`v1.0.0`->`v1.2.1`), Stryker `MSI >= 80%`, Trivy 0 HIGH/CRITICAL, `docs-11x/propuestas/` handoff |
