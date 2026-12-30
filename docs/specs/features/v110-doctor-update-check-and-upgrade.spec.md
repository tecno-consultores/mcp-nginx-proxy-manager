<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Feature Spec: `doctor --live` SSRF-Guarded Update Check & Assisted `upgrade` (`v1.1.0`)

- **Spec-ID:** SPEC-V110-UPDATE-CHECK-UPGRADE
- **Status:** APPROVED
- **Lifecycle:** IMPLEMENTED
- **Origin:** FORWARD
- **Scope:** `src/security/ssrfGuard.ts`, `src/cli/updateCheck.ts`, `src/cli/upgrade.ts`, `src/cli/commands.ts`, `src/cli.ts`, `tests/unit/updateCheckAndUpgrade.test.ts`
- **Updated:** 2026-12-23
- **Approved-From:** User request (`2026-12-23`: *"ve por el nivel 2"*)

## 1. Requirements (EARS)

- **REQ-027** `[MUST]` (`Event-Driven`): WHEN the operator invokes `doctor --live` without offline mode (`--offline` or `NPM_OFFLINE=true`), THE SYSTEM SHALL query `https://registry.npmjs.org/@sinfallas/mcp-nginx-proxy-manager/latest` through `safeExternalFetch` guarded by `assertAllowedNpmRegistryUrl` (HTTPS `:443`, strict host `registry.npmjs.org`, exact path `/@sinfallas/mcp-nginx-proxy-manager/latest`, no query/fragment/userinfo/traversal, public DNS resolution, `<= 64 KiB` streaming cap, `<= 5000ms` timeout, `maxRedirects <= 1` validated), compare strict numeric `major.minor.patch` SemVer against `PACKAGE_VERSION`, and emit a structured `update_check` object (`status`, `current_version`, `latest_version`, `update_available`, `upgrade_command`) in the doctor JSON report.
- **REQ-028** `[MUST]` (`Unwanted`): IF `--offline` or `NPM_OFFLINE=true` is active THEN `doctor --live` and `upgrade` SHALL perform zero network/DNS calls for version detection and emit `update_check.status: 'skipped_offline'`; IF the registry request fails SSRF/HTTPS/DNS/redirect validation, exceeds `64 KiB`, times out, returns a non-200 status, or returns malformed JSON or non-SemVer metadata THEN THE SYSTEM SHALL degrade gracefully to `update_check.status: 'error'` with a redacted error summary (`<= 200` chars) without modifying the NPM instance reachability verdict or CLI exit code.
- **REQ-029** `[MUST]` (`Event-Driven`): WHEN the operator invokes `upgrade` via the async CLI (`[--cache-only] [--dir <path>] [--offline] [--dry-run] [--json] [--help]`), THE SYSTEM SHALL identify stale `~/.npm/_npx` cache targets for `@sinfallas/mcp-nginx-proxy-manager`, enforce anti-symlink confinement before deleting targets (skipping deletions on `--dry-run`), optionally sync bundled `SKILL.md` into `--dir` unless `--cache-only` or `--dry-run`, include `update_check`, safe upgrade commands, and an IDE `reload_notice`, and never execute `npm`/`pnpm` silently.

## 2. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-027 | MUST | PASS | `src/security/ssrfGuard.ts:188`, `src/cli/updateCheck.ts:132`, `src/cli/commands.ts:333` | `tests/unit/updateCheckAndUpgrade.test.ts:62` | Exact npm allowlist, 64 KiB cap, strict SemVer compare |
| REQ-028 | MUST | PASS | `src/security/ssrfGuard.ts:351`, `src/cli/updateCheck.ts:132`, `src/cli/commands.ts:333` | `tests/unit/updateCheckAndUpgrade.test.ts:62` | Zero-egress offline skip, redacted fail-soft error, preserved exit code |
| REQ-029 | MUST | PASS | `src/cli/upgrade.ts:417`, `src/cli.ts:269` | `tests/unit/updateCheckAndUpgrade.test.ts:248` | Anti-symlink `_npx` cache pruning, `--dry-run`/`--cache-only`/`--dir`/`--json`, reload notice |
