<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Hoja de Ruta Viva — `@sinfallas/mcp-nginx-proxy-manager`

## Oleada 1 (`v0.1.0`) — Fundación, Seguridad y Cliente Adaptativo *(Certificada)*
- [x] Bootstrap QA-11X Enterprise, modelo FINOS CALM, snapshot OpenAPI NPM `v2.17.1`, `SPEC-V010-FOUNDATION` (`REQ-001..REQ-010`).
- [x] Implementación base: configuración/inventario, `fileGuard`, `validators`, `redactor`, `ssrfGuard`, `circuitBreaker`, `npmClient`, `nginxLogReader`, CLI anti-hang y `FakeNpmServer` (`>= 95%` por archivo).

## Oleada 2 (`v0.2.0`) — Guardrails `S1`–`S8`, Safe Mode Híbrido, Catálogo de Tools, Docs Grounding y SecOps *(Certificada)*
- [x] Pipeline `S1`–`S8`, Safe Mode Híbrido HMAC + rollback, 4 perfiles (`sre-ro`, `proxy-ops`, `tls-ops`, `full`, 39 tools), grounding oficial `nginxproxymanager.com` + `/api/schema`, auditoría de postura (20 controles), drift firmado SHA-256/Ed25519, CVE NVD y SARIF 2.1.0.

## Oleada 3 (`v1.0.0` GA) — Streamable HTTP Endurecido, CLI Completa, Integración Docker y Publicación *(Certificada)*
- [x] Transporte HTTP endurecido, 9 subcomandos CLI, integración en vivo contra `jc21/nginx-proxy-manager` `v2.17.1`, Stryker `MSI >= 80%`, Trivy `0` HIGH/CRITICAL, paridad `publicar-mcp.sh --dry-run` y propuesta en `docs-11x/propuestas/`.
