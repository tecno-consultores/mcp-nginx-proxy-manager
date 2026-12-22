<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Estrategia de Pruebas — `@sinfallas/mcp-nginx-proxy-manager`

Todas las validaciones (`make qa-lint`, `make qa-format`, `make qa-unit`, `make qa-mutation`, `make qa-security`, `make qa-pack`) se ejecutan exclusivamente dentro de contenedores Docker efímeros no-root (Regla Cero QA-11X) con cobertura `>= 95%` por archivo, `CC <= 5`, Stryker `MSI >= 80%` y Trivy `0` HIGH/CRITICAL.
