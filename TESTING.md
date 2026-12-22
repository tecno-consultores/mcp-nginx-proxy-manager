<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Testing Strategy — `@sinfallas/mcp-nginx-proxy-manager`

All linters, typechecks, tests, mutation suites, and security scanners execute exclusively inside serialized non-root ephemeral Docker containers (QA-11X Rule Zero, `network_mode: none` for offline suites).

## Quality Gates

- **TypeScript Strict + ESLint (`make qa-lint`):** `0` warnings, `CC <= 5`, Cognitive `<= 5`, `max-params <= 4`, `max-depth <= 3`, `no-explicit-any`, offline Trivy secret scan.
- **Format (`make qa-format`):** Prettier check across `src/`, `tests/`, configs, and workflows.
- **Unit & Security Matrix (`make qa-unit`):** Vitest `v8` coverage with `perFile: true` (`>= 95%` lines, statements, branches, functions).
- **Mutation Testing (`make qa-mutation`):** Stryker Mutator `MSI >= 80%`.
- **Infrastructure & Supply Chain (`make qa-security`):** `pnpm audit --prod --audit-level=high` + Trivy misconfig/secret/vuln `0` HIGH/CRITICAL.
- **Pack Smoke (`make qa-pack`):** `pnpm pack --dry-run` + isolated `--prod` tarball CLI smoke test.
