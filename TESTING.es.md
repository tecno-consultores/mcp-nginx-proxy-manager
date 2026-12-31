<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Estrategia de Pruebas — `@sinfallas/mcp-nginx-proxy-manager`

> **Idioma:** [English (Canónico)](TESTING.md) · **Español**

Todos los linters, comprobaciones de tipos, pruebas unitarias/seguridad/protocolo/caos/propiedades, suites de scripts, pruebas de mutación, smoke tests de contenedor y escáneres de seguridad se ejecutan exclusivamente dentro de contenedores Docker efímeros no-root serializados (Regla Cero QA-11X, `network_mode: none` para suites offline).

## Compuertas de Calidad

- **TypeScript Estricto + ESLint (`make qa-lint`):** `0` advertencias, `CC <= 5`, Complejidad Cognitiva `<= 5`, `max-params <= 4`, `max-depth <= 3`, `no-explicit-any`, chequeo Prettier y escaneo offline de secretos con Trivy.
- **Formato (`make qa-format`):** Comprobación Prettier sobre `src/`, `tests/`, configuraciones raíz, `.github/workflows/*.yml`, `.agents/boundaries.json`, `architecture/*.calm.json` y `config/*.yaml`.
- **Pruebas Unitarias, Seguridad, Protocolo, Integración Real-World Offline y L14 Propiedades/Fuzz (`make qa-unit`):** Cobertura Vitest `v8` con `perFile: true` (`>= 95%` en líneas, sentencias, ramas y funciones por cada módulo en `src/`), incluyendo:
  - `tests/integration/realWorld.test.ts`: subproceso CLI real mediante symlink `.bin`, subproceso real `StdioClientTransport`, servidor local `https.createServer` con CA + pinning SHA-256 TOFU pre-HTTP, servidor `tls.createServer` + timeout TCP blackhole, servidor HTTP lento con `AbortSignal.timeout` + agente DNS fijado, `StreamableHTTPClientTransport` multi-petición y fixtures Trimodal L13.
  - `tests/security/propertiesAndFuzz.test.ts` (L14): pruebas deterministas con semilla basadas en propiedades y fuzzing sobre `ipCidr`, `validators`, `redactor`, `guardrails`, `safeMode` y `circuitBreaker`.
  - `tests/unit/schemaDrift.test.ts`: paridad de manifiestos/CALM/OpenAPI, validación `0600` de `config/npm-fleet.sample.yaml` vía `loadRuntimeConfig` y verificación de endurecimiento + paridad de puerto `HEALTHCHECK` en `Dockerfile` y `docker-compose.yml`.
- **Caos e Inyección de Fallos (`make qa-chaos`):** Ejecuta `tests/integration/chaosFaults.test.ts` en Docker offline no-root frente a un proxy HTTP local inyector de fallos (`HTTP 503`, resets TCP, bloqueos de socket, recuperación open/half-open/close del circuit breaker por instancia y degradación fail-soft en tools MCP).
- **ShellCheck y BATS (`make qa-bats`):** `shellcheck -S warning scripts/*.sh` offline y la suite BATS de `13` pruebas (`tests/bats/scripts.bats`) cubriendo los `7` scripts de shell dentro de la imagen fijada `sinfallas/base-bash-qa`, incluyendo parseo seguro sin ejecución de `.env` y pre-validación de tokens en `scripts/publicar-mcp.sh`.
- **Pruebas de Mutación (`make qa-mutation`):** Stryker Mutator sobre `24` módulos críticos de seguridad, configuración, guardrails, validación, criptografía, orquestación batch, auditoría y cumplimiento (`stryker.config.json`, `vitest.stryker.config.ts`, `MSI >= 80%`).
- **Smoke Test de Empaquetado (`make qa-pack`):** `pnpm pack --dry-run` + tarball `--prod` aislado con CLI vía symlink `.bin` (`--version`, `--help`, `doctor --offline`, `serve --http --check` con cero devDependencies) y smoke test MCP real sobre `stdio` (`initialize` + `tools/list` = `25` tools + cierre limpio `SIGTERM` con salida `0` bajo watchdog armado de `10s`).
- **Smoke Test de Contenedor en Ejecución (`make qa-docker-smoke`):** Construye `Dockerfile`, verifica UID no-root `10001`, `--network none`, `--read-only`, montajes tmpfs `nodev`, paso de secretos efímeros por entorno, `HEALTHCHECK` Docker real sobre `/healthz` (`healthy`), `401` sin autenticar en `/mcp`, `403` para `viewer` en `/metrics` y apagado limpio ante `SIGTERM` (`State.ExitCode === 0`).
- **Integración Viva con NPM (`make qa-integration`):** Suite E2E Docker efímera contra `jc21/nginx-proxy-manager:2.17.1` fijado (red `--internal`) verificando auditoría de 21 controles (`NPM-SEC-021`), `S7` con `NPM_ALLOW_ACCOUNT_MUTATION=true`, Safe Mode Híbrido y modo HTTP vivo (`/healthz`, `/metrics`, `/mcp`).
- **Infraestructura y Cadena de Suministro (`make qa-security`):** `pnpm audit --prod --audit-level=high` + escaneo offline de secretos + Trivy misconfig/secret/vuln con `0` hallazgos HIGH/CRITICAL.
- **Compuerta Local Completa (`make qa-all`):** Ejecuta secuencialmente `typecheck`, `lint`, `format:check`, `test:unit`, `chaosFaults.test.ts`, `verificar-secretos.sh`, `bats` y `pack`.
