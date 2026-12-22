<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Registro de Cambios

Todos los cambios relevantes de `@sinfallas/mcp-nginx-proxy-manager` se documentan aquí siguiendo [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) y [Versionado Semántico](https://semver.org/).

## [Unreleased]

### Agregado
- Bootstrap QA-11X Enterprise (`LICENSE` MIT, modelo FINOS CALM, ADRs `0001`/`0002`, snapshot OpenAPI NPM `v2.17.1`, entorno Docker Rule Zero no-root, `server.json`).
- Especificación EARS aprobada de la Oleada 1 (`SPEC-V010-FOUNDATION`, `REQ-001..REQ-010`).
- Implementación fundacional de la Oleada 1: configuración single/multi-instancia (`http://` y `https://`), guardia de archivos `0600`/anti-symlink, validadores, redactor recursivo fail-closed, cliente REST adaptativo de NPM (JWT single-flight, TOTP RFC 6238, Cloudflare Access, TLS CA/TOFU, detección `< 2.13` / `>= 2.17`, mutex de merge `PUT`), circuit breaker por instancia, guardia SSRF externo, lector streaming acotado de logs y CLI anti-hang TTY.
- Implementación certificada de la Oleada 2 (`SPEC-V020`, `REQ-011..REQ-019`): guardrails en capas `S1`–`S8` anti-auto-bloqueo, Safe Mode Híbrido con planes firmados HMAC-SHA256 + rollback, 39 tools MCP curadas en 4 perfiles (`sre-ro`, `proxy-ops`, `tls-ops`, `full`) con envelopes duales y anotaciones MCP, grounding oficial de `https://nginxproxymanager.com/` + `/api/schema` (caché `24h`/`5m` + fallback offline), auditoría de postura de 20 controles, diff canónico firmado (SHA-256 + Ed25519), matcher CVE offline + NVD v2.0 opt-in, exportador SARIF 2.1.0 `0600`, verificación TLS viva, 4 recursos `npm://` y 4 prompts `sop_*` sanitizados verificados sobre `InMemoryTransport` del SDK MCP.
