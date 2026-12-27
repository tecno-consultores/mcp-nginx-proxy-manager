<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Testing Strategy — `@sinfallas/mcp-nginx-proxy-manager`

All linters, typechecks, tests, script suites, mutation runs, container smoke tests, and security scanners execute exclusively inside serialized non-root ephemeral Docker containers (QA-11X Rule Zero, `network_mode: none` for offline suites).

## Quality Gates

- **TypeScript Strict + ESLint (`make qa-lint`):** `0` warnings, `CC <= 5`, Cognitive `<= 5`, `max-params <= 4`, `max-depth <= 3`, `no-explicit-any`, offline Trivy secret scan.
- **Format (`make qa-format`):** Prettier check across `src/`, `tests/`, configs, and workflows.
- **Unit, Security, Protocol & Real-World Offline Integration (`make qa-unit`):** Vitest `v8` coverage with `perFile: true` (`>= 95%` lines, statements, branches, functions across every `src/` module), including `tests/integration/realWorld.test.ts` (real `.bin` symlink CLI subprocess, real `StdioClientTransport` subprocess, real local `https.createServer` CA + pre-HTTP-byte SHA-256 TOFU pinning, real `tls.createServer` + TCP blackhole timeout, slow HTTP `AbortSignal.timeout` + pinned DNS agent, multi-request `StreamableHTTPClientTransport`, and Trimodal L13 fixtures).
- **ShellCheck & BATS (`make qa-bats`):** Offline `shellcheck -S warning scripts/*.sh` and `bats tests/bats/*.bats` inside pinned `sinfallas/base-bash-qa`.
- **Mutation Testing (`make qa-mutation`):** Stryker Mutator across `20` critical security, guardrail, validation, crypto, and compliance modules (`MSI >= 80%`).
- **Pack Smoke (`make qa-pack`):** `pnpm pack --dry-run` + isolated `--prod` tarball `.bin` symlink CLI smoke (`--version`, `--help`, `doctor --offline`, `serve --http --check` with zero devDependencies).
- **Container Runtime Smoke (`make qa-docker-smoke`):** Builds `Dockerfile`, verifies non-root UID `10001`, real Docker `/healthz` `HEALTHCHECK` (`healthy`), unauthenticated `401` on `/mcp`, viewer `403` on `/metrics`, and clean `SIGTERM` shutdown.
- **Live NPM Integration (`make qa-integration`):** Ephemeral pinned `jc21/nginx-proxy-manager:2.17.1` Docker E2E suite verifying 21-check audit (`NPM-SEC-021`), `S7` with `NPM_ALLOW_ACCOUNT_MUTATION=true`, Hybrid Safe Mode, and live HTTP mode.
- **Infrastructure & Supply Chain (`make qa-security`):** `pnpm audit --prod --audit-level=high` + Trivy misconfig/secret/vuln `0` HIGH/CRITICAL.
