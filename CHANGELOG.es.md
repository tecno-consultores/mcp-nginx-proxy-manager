<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Registro de Cambios

Todos los cambios relevantes de `@sinfallas/mcp-nginx-proxy-manager` se documentan aquí siguiendo [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) y [Versionado Semántico](https://semver.org/).

## [Unreleased]

## [1.2.0] - 2026-12-27

### Cambios Incompatibles (*Breaking Changes*)
- **Ciclo de Vida CLI 100 % Asíncrono (`SPEC-V120`, `REQ-030`):** Se eliminaron los runners síncronos heredados `runCli` y `runUpgradeCommand`; `runCliAsync` es el único entrypoint canónico. Se re-exportaron `cli/updateCheck` y `cli/upgrade` en `src/index.ts`.
- **Exportación de Cumplimiento Offline sobre Snapshots Reales (`REQ-030`):** Se reemplazó el modo sintético `export-compliance --offline-baseline` por `export-compliance --from-snapshot <ruta>` para auditar offline snapshots JSON reales (`chmod 0600`).
- **Confinamiento Estricto en `NPM_OUTPUT_DIR` (`REQ-034`):** Toda E/S local de archivos en herramientas MCP (`npm_diff_config` en `save_golden` y `diff`, `npm_export_compliance_sarif` y `npm_download_certificate`) queda confinada estrictamente dentro de `NPM_OUTPUT_DIR` (fail-closed si no está definido) con escrituras atómicas `O_NOFOLLOW` `0600`.
- **Bearer Estático de Mínimo Privilegio (`REQ-033`):** `MCP_HTTP_TOKEN` inicia ahora como `viewer` / `sre-ro` (solo lectura, sin `npm:audit` ni `npm:mutate`). Opt-in explícito vía `MCP_HTTP_STATIC_ROLE` y `MCP_HTTP_STATIC_PROFILE`.

### Seguridad
- **TLS TOFU Real Pre-HTTP y Bloqueo SSRF IPv6 Completo (`REQ-031`, `REQ-037`):** Verificación real SHA-256 vía conector `undici` (`maxCachedSessions: 0`, combinable con CA) antes de transmitir bytes HTTP; bloqueo completo IPv6 (`::ffff:7f00:1`, expandido `0:0:...:1`, NAT64, RFC 5737); agente DNS fijado (`createPinnedDnsAgent`) contra DNS rebinding; rechazo de IPs link-local/metadata (`169.254.0.0/16`, `fe80::/10`) y timeout explícito en `npm_verify_tls_deployment`.
- **Guardrails `S1` Completos y `S7` No Anulable (`REQ-035`):** Renombrado `NPM_ALLOW_SELF_MUTATION` a `NPM_ALLOW_PROTECTED_DOMAIN_OVERRIDE` (alias heredado aceptado con advertencia en `stderr`); `S1` aplicado en creaciones, actualizaciones (vivo + entrante), `npm_enable_host` y streams al host NPM; `S7` fail-closed si `GET /users/{id}` carece de `email` y validación estricta de `user_id` (`entero positivo | "me"`).
- **Lectura `0600` sin TOCTOU, Validación Ed25519 y Scope `npm:audit` (`REQ-032`, `REQ-033`, `REQ-034`, `REQ-037`):** `readSecureTextFile` sobre `open(O_RDONLY | O_NOFOLLOW)` + `fstat(fd)`, verificación de tipo de clave Ed25519, `NPM_BASELINE_PUBKEY_PATH`, redacción `Basic` + 25+ claves, scope `npm:audit` en `/metrics` y 5 tools SecOps, y validación fail-closed al arranque HTTP (`prepareHttpAuthConfig`) + `NPM_PLAN_SIGNING_SECRET`.

### Agregado
- **Estado Compartido HTTP y Elicitación MCP Real (`REQ-032`, `REQ-036`):** Compartición de `HybridSafeModePlanner`, `DocsIndexCache`, clientes `NpmClient` (con `close()`) y colector lazy con TTL de `60s` por defecto (`MCP_HTTP_CERT_METRICS_TTL_MS`) para `npm_certificate_expiry_timestamp_seconds`; evicción TTL, rate-limit por lote JSON-RPC, auditoría `resource`/`targetId`, verificación de drift `snapshotSha256`, bloqueo de `disable` en certificados/access-lists, sanitización de rollback `POST` y elicitación MCP real vía `server.server.elicitInput(...)`.
- **Paridad Real NPM v2.17.1 y NIST NVD v2.0 (`REQ-034`, `REQ-035`, `REQ-038`):** `?expand=items,clients` en access lists, nuevo control `NPM-SEC-021` (`HIGH`, `allow all`/`0.0.0.0/0`/`::/0`, total `21` controles), descarga binaria ZIP `getBinary()`, actualizaciones parciales `npm_upsert_*` vía `updateResourceMerged`, severidades CVSS v4.0/v3.1/v3.0/v2 + descripciones `en` + rangos CPE en `cveMatcher`, lector async streaming `O_NOFOLLOW` de logs y parser OpenAPI estricto por verbos HTTP en `docsGrounding`.
- **Integración Real-World, BATS, Docker Smoke y Stryker Expandido (`REQ-039..REQ-041`):** Nueva suite `tests/integration/realWorld.test.ts` (CLI vía symlink `.bin`, `StdioClientTransport`, `https.createServer` CA/TOFU, `tls.createServer` + agujero negro TCP, `AbortSignal.timeout` real, `StreamableHTTPClientTransport` multi-petición y fixtures Trimodal L13), `tests/bats/scripts.bats` (`make qa-bats` con ShellCheck + BATS), `make qa-docker-smoke`, Stryker sobre 20 módulos críticos (`MSI >= 80%`), `docker-compose.yml` OOB + `config/npm-fleet.sample.yaml`, `lefthook.yml`, `.agents/boundaries.json` y `scripts/actualizar-grafos-graphify.sh`.

## [1.1.0] - 2026-12-23

### Agregado
- **Chequeo de actualizaciones SSRF-guarded en `doctor --live` y `upgrade` asistido (`SPEC-V110`, `REQ-027..REQ-029`):** Añadido `assertAllowedNpmRegistryUrl` (`registry.npmjs.org`, HTTPS `:443`, límite `64 KiB`, DNS público, redirección validada), objeto estructurado `update_check` en `doctor --live` (con salto zero-egress en `--offline` / `NPM_OFFLINE=true` y errores fail-soft redactados), y comando CLI `upgrade` asistido (`--cache-only`, `--dir`, `--offline`, `--dry-run`, `--json`, `--help`) con limpieza anti-symlink de cachés `~/.npm/_npx`, sincronización opcional de `SKILL.md` y `reload_notice` para el IDE.

## [1.0.0] - 2026-12-22

### Agregado
- **Oleada 1 (`SPEC-V010`, `REQ-001..REQ-010`):** Bootstrap QA-11X Enterprise (`LICENSE` MIT, modelo FINOS CALM, ADRs `0001`/`0002`, snapshot OpenAPI NPM `v2.17.1`, entorno Docker Rule Zero no-root, `server.json`), configuración single/multi-instancia (`http://` y `https://`), guardia de archivos `0600`/anti-symlink, validadores, redactor recursivo fail-closed, cliente REST adaptativo de NPM (JWT single-flight, TOTP RFC 6238, Cloudflare Access, TLS CA/TOFU, detección `< 2.13` / `>= 2.17`, mutex de merge `PUT`), circuit breaker por instancia, guardia SSRF externo y lector streaming acotado de logs.
- **Oleada 2 (`SPEC-V020`, `REQ-011..REQ-019`):** Guardrails en capas `S1`–`S8` anti-auto-bloqueo, Safe Mode Híbrido con planes firmados HMAC-SHA256 (`TTL <= 300s`) + rollback lógico, 39 tools MCP curadas en 4 perfiles (`sre-ro`, `proxy-ops`, `tls-ops`, `full`) con envelopes duales y anotaciones MCP, grounding oficial de `https://nginxproxymanager.com/` + `/api/schema` (caché `24h`/`5m` + fallback offline), auditoría de postura de 20 controles, diff canónico firmado (SHA-256 + Ed25519), matcher CVE offline + NVD v2.0 opt-in, exportador SARIF 2.1.0 `0600`, verificación TLS viva, 4 recursos `npm://` y 4 prompts `sop_*` verificados sobre `InMemoryTransport` del SDK MCP.
- **Oleada 3 (`SPEC-V030`, `REQ-020..REQ-026`):** Transporte Stateless Streamable HTTP endurecido (`POST /mcp`, cabeceras OWASP OSHP, allowlists `Host`/CIDR, límites `415`/`413`/`429` por lecturas/mutaciones, `/healthz` solo red privada, RFC 9728, `/metrics` Prometheus autenticado RED + `npm_certificate_expiry_timestamp_seconds`), autenticación HTTP fail-closed (`MCP_HTTP_TOKEN >= 32`, YAML RBAC `0600`, JWT PEM `ES256`/`RS256`), auditoría NDJSON `0600` anti-symlink, CLI completa de 9 subcomandos y prueba E2E viva contra `jc21/nginx-proxy-manager` `v2.17.1` en Docker efímero (`scripts/test-live-npm-docker.sh`).
