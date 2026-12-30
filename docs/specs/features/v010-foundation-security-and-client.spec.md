<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Feature Spec: Wave 1 (`v0.1.0`) — Foundation Security Layer, Multi-Instance Config, Adaptive NPM REST Client, Circuit Breaker & CLI Anti-Hang

- **Spec-ID:** SPEC-V010-FOUNDATION
- **Status:** APPROVED
- **Origin:** FORWARD
- **Scope:** `src/config/`, `src/security/`, `src/client/`, `src/logs/`, `src/cli.ts`, `src/version.ts`, `tests/`
- **Updated:** 2026-12-22
- **Approved-From:** `npm_mcp_analysis_and_plan.md` (11/11 `/grill-me` decisions approved by user `2026-12-22`)

## 1. Requirements (EARS)

- **REQ-001** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL load Nginx Proxy Manager target configuration from either single-instance environment variables (`NPM_URL`, `NPM_EMAIL`, `NPM_PASSWORD`, optional `NPM_TOTP_SECRET`, `CF_ACCESS_CLIENT_ID`, `CF_ACCESS_CLIENT_SECRET`) or a multi-instance YAML/JSON fleet inventory (`NPM_INVENTORY_FILE`) referencing secrets exclusively by environment variable names (`*_env`), permitting both `http://` and `https://` NPM URLs without emitting transport warnings.
- **REQ-002** `[MUST]` (`Unwanted`): IF a local fleet inventory file, RBAC file, or key file has POSIX permissions broader than `0600`, traverses a symlink outside its canonical path, or contains forbidden cleartext secret fields (`password`, `secret`, `totp_secret`, `cf_access_client_secret`) THEN THE SYSTEM SHALL fail closed with exit code `6` without reading or transmitting secrets.
- **REQ-003** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL validate all NPM resource identifiers, DNS hostnames/wildcards, IP/CIDR addresses, TCP/UDP ports (`1..65535`), HTTP redirect codes (`300|301|302|303|307|308`), custom location paths, and `setting_id` patterns (`^[a-z0-9-]{1,64}$`) before issuing upstream requests, rejecting invalid inputs with structured validation errors.
- **REQ-004** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL scrub all outbound JSON payloads, error messages, and logs through a recursive, non-mutating, fail-closed exact-key redactor (`SENSITIVE_KEYS`: `certificate_key`, `dns_provider_credentials`, `password`, `password_hash`, `secret`, `token`, `challenge_token`, `otpauth_url`, `backup_codes`, `private_key`, `jwt`, `passphrase`, `hash`) plus PEM/Bearer pattern redaction, while preserving non-secret operational fields (`code`, `credentials` help text, `current` version, `key_type`, `forward_http_code`, `pass_auth`) and throwing `TypeError` on non-JSON-native objects.
- **REQ-005** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL manage NPM JWT authentication via single-flight login coalescing (`POST /api/tokens`), proactive refresh `60000ms` before expiry, exactly one `401` re-authentication retry, `redirect: 'manual'`, optional RFC 6238 TOTP 2FA completion (`POST /api/tokens/2fa` using `node:crypto`), optional Cloudflare Access Service Token headers, and optional custom CA / 64-hex SHA-256 TLS TOFU certificate pinning for `https://` instances without exposing JWT values in errors or string representations.
- **REQ-006** `[MUST]` (`State-driven`): WHILE an NPM instance fails `>= 3` consecutive transport/timeout requests (`default 15000ms`), THE SYSTEM SHALL transition that instance's per-instance circuit breaker (`CLOSED -> OPEN -> HALF_OPEN`) so degraded instances fail fast without stalling fleet operations.
- **REQ-007** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL detect the connected NPM version via `GET /api` (`< 2.13` vs `>= 2.13` and `>= 2.17`), adapt Let's Encrypt payloads so `letsencrypt_email`/`letsencrypt_agree` are omitted on `>= 2.13`, and serialize partial `PUT` read-merge-write updates with a per-`(instance, resource, id)` mutex and strict `UPDATE_FIELDS` allowlist.
- **REQ-008** `[MUST]` (`Ubiquitous`): THE SYSTEM SHALL enforce strict external SSRF/DNS validation (`assertAllowedDocsUrl`, `assertAllowedNvdUrl`, `safeExternalFetch`) allowing only HTTPS port `443`, non-private resolved DNS IPs, `<= 10000ms` timeout, `<= 1048576` bytes body cap, max `1` allowlisted redirect, and fail-closed `OFFLINE_MODE_ACTIVE` when `NPM_OFFLINE=true`.
- **REQ-009** `[MUST]` (`Optional`): WHERE an NPM `< 2.17` instance configures a local `log_dir`, THE SYSTEM SHALL provide a path-traversal-proof streaming tail reader for `proxy-host-<id>_{access,error}.log` capped at `<= 500` lines and `<= 52428800` bytes (`50 MiB`), and on NPM `>= 2.17` SHALL use native REST `GET /api/logs/sources` and `GET /api/logs/tail`.
- **REQ-010** `[MUST]` (`Event-driven`): WHEN invoked via CLI without subcommands on an interactive TTY (`process.stdin.isTTY && !args.includes('--stdio')`), THE SYSTEM SHALL print CLI usage help and exit with code `0` within `<= 5000ms` (`QA-CLI-TTY-01`), and IF any forbidden cleartext secret CLI flag (`--password`, `--secret`, `--token`, `--totp-secret`, `--cf-secret`) is passed THEN THE SYSTEM SHALL exit with code `6`.

## 2. Out of Scope (Anti-YAGNI — Deferred to Wave 2 / Wave 3)

- Full MCP tool registration, `S1`–`S8` guardrail orchestration, Hybrid Safe Mode HMAC planner, official docs grounding tools, SecOps audit/drift/CVE/SARIF services -> Wave 2 (`v0.2.0`).
- Stateless Streamable HTTP server (`POST /mcp`, RBAC/JWT, OWASP OSHP, `/healthz`, `/metrics`), full 9-subcommand CLI lifecycle, and live Docker `jc21/nginx-proxy-manager` integration suite -> Wave 3 (`v0.3.0` / `v1.0.0`).

## 3. Contracts & Behavioral Invariants

- **Exit Codes:** `0` success, `1` runtime error, `2` invalid config/args, `4` auth/TLS/network failure, `6` security/permission/guardrail block.
- **Code Quality Invariants:** Strict TypeScript (`noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`, `verbatimModuleSyntax`), `CC <= 5`, Cognitive `<= 5`, `max-params <= 4`, `max-depth <= 3`, `>= 95%` per-file coverage, `0` ESLint warnings, Rule Zero non-root Docker QA.

## 4. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-001 | MUST | PASS | `src/config/inventory.ts:L583` | `tests/unit/inventory.test.ts:L32` | Single + multi-instance YAML 0600, HTTP & HTTPS permitted |
| REQ-002 | MUST | PASS | `src/security/fileGuard.ts:L84` | `tests/unit/fileGuard.test.ts:L31` | POSIX `0600`, `O_NOFOLLOW | O_NONBLOCK`, anti-symlink, anti-cleartext secret fields |
| REQ-003 | MUST | PASS | `src/security/validators.ts:L266` | `tests/unit/validators.test.ts:L36` | DNS/wildcard, IP/CIDR, `inet_aton` rejection, port, redirect, location, setting_id |
| REQ-004 | MUST | PASS | `src/security/redactor.ts:L109` | `tests/security/redactor.test.ts:L12` | Recursive non-mutating fail-closed exact-key + PEM/Bearer/Basic redactor |
| REQ-005 | MUST | PASS | `src/client/npmClient.ts:L309` | `tests/unit/npmClient.test.ts:L75` | Single-flight JWT, 401 retry, RFC 6238 TOTP, CF Access, CA/TOFU |
| REQ-006 | MUST | PASS | `src/client/circuitBreaker.ts:L14` | `tests/unit/npmClient.test.ts:L485` | Per-instance `CLOSED -> OPEN -> HALF_OPEN` circuit breaker |
| REQ-007 | MUST | PASS | `src/client/versionCompat.ts:L237` | `tests/unit/npmClient.test.ts:L517` | Version detection `<2.13`/`>=2.17`, LE adapter, PUT merge mutex |
| REQ-008 | MUST | PASS | `src/security/ssrfGuard.ts:L351` | `tests/security/ssrfGuard.test.ts:L117` | External HTTPS-only SSRF/DNS guard + `NPM_OFFLINE=true` |
| REQ-009 | MUST | PASS | `src/logs/nginxLogReader.ts:L253` | `tests/unit/logsAndCli.test.ts:L57` | Native `v2.17+` REST logs + async streaming `O_NOFOLLOW` `log_dir` fallback `<2.17` |
| REQ-010 | MUST | PASS | `src/cli.ts:L269` | `tests/unit/logsAndCli.test.ts:L231` | `QA-CLI-TTY-01` anti-hang + cleartext secret CLI flag rejection |
