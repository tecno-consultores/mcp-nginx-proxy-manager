<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Testing Strategy — `@sinfallas/mcp-nginx-proxy-manager`

> **Language:** **English (Canonical)** · [Leer en Español](TESTING.es.md)

All linters, typechecks, unit/security/protocol/chaos/property tests, script suites, mutation runs, container smoke tests, and security scanners execute exclusively inside serialized non-root ephemeral Docker containers (QA-11X Rule Zero, `network_mode: none` for offline suites).

## Quality Gates

- **TypeScript Strict + ESLint (`make qa-lint`):** `0` warnings, `CC <= 5`, Cognitive `<= 5`, `max-params <= 4`, `max-depth <= 3`, `no-explicit-any`, Prettier check, and offline Trivy secret scan.
- **Format (`make qa-format`):** Prettier check across `src/`, `tests/`, root configs, `.github/workflows/*.yml`, `.agents/boundaries.json`, `architecture/*.calm.json`, and `config/*.yaml`.
- **Unit, Security, Protocol, Real-World Offline Integration & L14 Property/Fuzz (`make qa-unit`):** Vitest `v8` coverage with `perFile: true` (`>= 95%` lines, statements, branches, functions across every `src/` module), including:
  - `tests/integration/realWorld.test.ts`: real `.bin` symlink CLI subprocess, real `StdioClientTransport` subprocess, real local `https.createServer` CA + pre-HTTP-byte SHA-256 TOFU pinning, real `tls.createServer` + TCP blackhole timeout, slow HTTP `AbortSignal.timeout` + pinned DNS agent, multi-request `StreamableHTTPClientTransport`, and Trimodal L13 fixtures.
  - `tests/security/propertiesAndFuzz.test.ts` (L14): deterministic seeded property-based and fuzz verification across `ipCidr`, `validators`, `redactor`, `guardrails`, `safeMode`, and `circuitBreaker`.
  - `tests/unit/schemaDrift.test.ts`: manifest/CALM/OpenAPI parity, `config/npm-fleet.sample.yaml` `0600` validation via `loadRuntimeConfig`, and `Dockerfile`/`docker-compose.yml` container hardening + `HEALTHCHECK` port consistency checks.
- **Chaos & Fault Injection (`make qa-chaos`):** Runs `tests/integration/chaosFaults.test.ts` inside offline non-root Docker against a real fault-injecting local HTTP proxy (`HTTP 503`, TCP resets, socket stalls, per-instance circuit-breaker open/half-open/close recovery, and MCP tool fail-soft degradation).
- **ShellCheck & BATS (`make qa-bats`):** Offline `shellcheck -S warning scripts/*.sh` and the `13`-test BATS suite (`tests/bats/scripts.bats`) covering all `7` shell scripts inside pinned `sinfallas/base-bash-qa`, including safe non-executing `.env` parsing and pre-publish token validation in `scripts/publicar-mcp.sh`.
- **Mutation Testing (`make qa-mutation`):** Stryker Mutator across `24` critical security, config, guardrail, validation, crypto, batch orchestration, audit, and compliance modules (`stryker.config.json`, `vitest.stryker.config.ts`, `MSI >= 80%`).
- **Pack Smoke (`make qa-pack`):** `pnpm pack --dry-run` + isolated `--prod` tarball `.bin` symlink CLI (`--version`, `--help`, `doctor --offline`, `serve --http --check` with zero devDependencies) plus real `stdio` MCP JSON-RPC smoke (`initialize` + `tools/list` = `25` tools + clean `SIGTERM` exit `0` under an armed `10s` watchdog).
- **Container Runtime Smoke (`make qa-docker-smoke`):** Builds `Dockerfile`, verifies non-root UID `10001`, `--network none`, `--read-only`, `nodev` tmpfs mounts, env-passthrough smoke secrets, real Docker `/healthz` `HEALTHCHECK` (`healthy`), unauthenticated `401` on `/mcp`, viewer `403` on `/metrics`, and clean `SIGTERM` shutdown (`State.ExitCode === 0`).
- **Live NPM Integration (`make qa-integration`):** Ephemeral pinned `jc21/nginx-proxy-manager:2.17.1` Docker E2E suite (`--internal` network) verifying 21-check audit (`NPM-SEC-021`), `S7` with `NPM_ALLOW_ACCOUNT_MUTATION=true`, Hybrid Safe Mode, and live HTTP mode (`/healthz`, `/metrics`, `/mcp`).
- **Infrastructure & Supply Chain (`make qa-security`):** `pnpm audit --prod --audit-level=high` + offline secret scan + Trivy misconfig/secret/vuln `0` HIGH/CRITICAL.
- **Full Local Gate (`make qa-all`):** Runs `typecheck`, `lint`, `format:check`, `test:unit`, `chaosFaults.test.ts`, `verificar-secretos.sh`, `bats`, and `pack` sequentially.
