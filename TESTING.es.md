<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Estrategia de Pruebas — `@sinfallas/mcp-nginx-proxy-manager`

Todas las validaciones (`make qa-lint`, `make qa-format`, `make qa-unit`, `make qa-bats`, `make qa-mutation`, `make qa-pack`, `make qa-docker-smoke`, `make qa-integration`, `make qa-security`) se ejecutan exclusivamente dentro de contenedores Docker efímeros no-root (Regla Cero QA-11X) con cobertura `>= 95%` por archivo, `CC <= 5`, integración real-world offline (`tests/integration/realWorld.test.ts`), ShellCheck + BATS (`tests/bats/scripts.bats`), smoke test real de `Dockerfile` (`HEALTHCHECK` vivo y UID `10001`), Stryker sobre 20 módulos críticos (`MSI >= 80%`) y Trivy `0` HIGH/CRITICAL.
