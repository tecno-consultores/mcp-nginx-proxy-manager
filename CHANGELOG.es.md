<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Registro de Cambios

Todos los cambios relevantes de `@sinfallas/mcp-nginx-proxy-manager` se documentan aquí siguiendo [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) y [Versionado Semántico](https://semver.org/).

## [Unreleased]

## [1.1.0] - 2026-12-23

### Agregado
- **Chequeo de actualizaciones SSRF-guarded en `doctor --live` y `upgrade` asistido (`SPEC-V110`, `REQ-027..REQ-029`):** Añadido `assertAllowedNpmRegistryUrl` (`registry.npmjs.org`, HTTPS `:443`, límite `64 KiB`, DNS público, redirección validada), objeto estructurado `update_check` en `doctor --live` (con salto zero-egress en `--offline` / `NPM_OFFLINE=true` y errores fail-soft redactados), y comando CLI `upgrade` asistido (`--cache-only`, `--dir`, `--offline`, `--dry-run`, `--json`, `--help`) con limpieza anti-symlink de cachés `~/.npm/_npx`, sincronización opcional de `SKILL.md` y `reload_notice` para el IDE.

## [1.0.0] - 2026-12-22

### Agregado
- **Oleada 1 (`SPEC-V010`, `REQ-001..REQ-010`):** Bootstrap QA-11X Enterprise (`LICENSE` MIT, modelo FINOS CALM, ADRs `0001`/`0002`, snapshot OpenAPI NPM `v2.17.1`, entorno Docker Rule Zero no-root, `server.json`), configuración single/multi-instancia (`http://` y `https://`), guardia de archivos `0600`/anti-symlink, validadores, redactor recursivo fail-closed, cliente REST adaptativo de NPM (JWT single-flight, TOTP RFC 6238, Cloudflare Access, TLS CA/TOFU, detección `< 2.13` / `>= 2.17`, mutex de merge `PUT`), circuit breaker por instancia, guardia SSRF externo y lector streaming acotado de logs.
- **Oleada 2 (`SPEC-V020`, `REQ-011..REQ-019`):** Guardrails en capas `S1`–`S8` anti-auto-bloqueo, Safe Mode Híbrido con planes firmados HMAC-SHA256 (`TTL <= 300s`) + rollback lógico, 39 tools MCP curadas en 4 perfiles (`sre-ro`, `proxy-ops`, `tls-ops`, `full`) con envelopes duales y anotaciones MCP, grounding oficial de `https://nginxproxymanager.com/` + `/api/schema` (caché `24h`/`5m` + fallback offline), auditoría de postura de 20 controles, diff canónico firmado (SHA-256 + Ed25519), matcher CVE offline + NVD v2.0 opt-in, exportador SARIF 2.1.0 `0600`, verificación TLS viva, 4 recursos `npm://` y 4 prompts `sop_*` verificados sobre `InMemoryTransport` del SDK MCP.
- **Oleada 3 (`SPEC-V030`, `REQ-020..REQ-026`):** Transporte Stateless Streamable HTTP endurecido (`POST /mcp`, cabeceras OWASP OSHP, allowlists `Host`/CIDR, límites `415`/`413`/`429` por lecturas/mutaciones, `/healthz` solo red privada, RFC 9728, `/metrics` Prometheus autenticado RED + `npm_certificate_expiry_timestamp_seconds`), autenticación HTTP fail-closed (`MCP_HTTP_TOKEN >= 32`, YAML RBAC `0600`, JWT PEM `ES256`/`RS256`), auditoría NDJSON `0600` anti-symlink, CLI completa de 9 subcomandos y prueba E2E viva contra `jc21/nginx-proxy-manager` `v2.17.1` en Docker efímero (`scripts/test-live-npm-docker.sh`).
