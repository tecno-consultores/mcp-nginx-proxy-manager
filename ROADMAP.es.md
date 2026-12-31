<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Hoja de Ruta Viva — `@sinfallas/mcp-nginx-proxy-manager`

| Oleada / Versión | Alcance y Especificaciones | Entregables Clave | Estado |
| :--- | :--- | :--- | :---: |
| **Oleada 1 (`v0.1.0`)** | `SPEC-V010` (`REQ-001..REQ-010`) | Bootstrap QA-11X Enterprise, FINOS CALM, snapshot OpenAPI `v2.17.1`, configuración/inventario, `fileGuard`, `validators`, `redactor`, `ssrfGuard`, `circuitBreaker`, `npmClient` adaptativo, `nginxLogReader`, CLI anti-hang | Certificada |
| **Oleada 2 (`v0.2.0`)** | `SPEC-V020` (`REQ-011..REQ-019`) | Guardrails `S1`–`S8`, Safe Mode Híbrido HMAC + rollback, 39 tools curadas en 4 perfiles, grounding oficial `nginxproxymanager.com` + `/api/schema`, auditoría (20 controles), drift Ed25519, matcher CVE NVD, SARIF 2.1.0, Recursos y Prompts | Certificada |
| **Oleada 3 (`v1.0.0` GA)** | `SPEC-V030` (`REQ-020..REQ-026`) | Transporte Stateless Streamable HTTP endurecido (`POST /mcp`, Bearer/RBAC/JWT, OSHP, `/healthz`, `/metrics`, NDJSON `0600`), CLI de 9 subcomandos, integración en vivo contra `jc21/nginx-proxy-manager`, Stryker `MSI >= 80%`, Trivy `0` HIGH/CRITICAL | Certificada |
| **Oleada 4 (`v1.1.0`)** | `SPEC-V110` (`REQ-027..REQ-029`) | Chequeo de actualizaciones SSRF-guarded (`registry.npmjs.org`) en `doctor --live`, comando `upgrade` asistido con limpieza anti-symlink `~/.npm/_npx` y sincronización de `SKILL.md` | Certificada |
| **Oleada 5 (`v1.2.0`)** | `SPEC-V120` (`REQ-030..REQ-041`) | TLS TOFU real `undici` pre-HTTP + SSRF IPv6 completo y DNS fijado, confinamiento `NPM_OUTPUT_DIR` + lectura `0600` sin TOCTOU, `S1` completo y `S7` fail-closed, Bearer estático `viewer` + scope `npm:audit`, estado HTTP compartido + métricas cert lazy TTL, elicitación MCP real `elicitInput` + verificación drift `snapshotSha256`, auditoría 21 controles (`NPM-SEC-021`) + NVD v2.0 CVSS/CPE real + descarga ZIP binaria + lector async streaming de logs, `realWorld.test.ts` + BATS/ShellCheck + `qa-docker-smoke` + Stryker 20 módulos (`MSI >= 80%`) | Certificada |
| **Parche `v1.2.1`** | `SPEC-V020` (`REQ-012` `OPT-A`) y Endurecimiento `SPEC-V120` | Convergencia QA-11X en 3 rondas (`CONVERGED`, `0` hallazgos abiertos): guardias SSRF/CIDR/`inet_aton` y diferenciales de ruta WHATWG, bloqueo de `updates.enabled` (`SAFE_MODE_REQUIRED`) y `STREAM_PROTOCOL` en vivo, validación estricta YAML, sumidero NDJSON `O_NOFOLLOW` `0600` no bloqueante (`curia-r1-01`), `Dockerfile` no-root inmutable + `docker-compose.yml` modo flota, parseo seguro de `.env`, L12 caos / L13 smoke `--prod` stdio / L14 PBT-fuzz, `13/13` BATS y Stryker offline en 22 módulos (`81.31%` MSI) | Certificada |

## Próximos Incrementos Planificados
- [ ] Rotación dinámica opcional JWKS / OIDC tras allowlists HTTPS con DNS fijado (`v1.3.0`).
- [ ] Orquestación batch concurrente multi-instancia con presupuestos de latencia por nodo (`v1.3.0`).
