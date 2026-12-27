<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Política de Seguridad — `@sinfallas/mcp-nginx-proxy-manager`

- **Solo lectura y mínimo privilegio por defecto:** Perfil `sre-ro`, `NPM_ALLOW_WRITES=false` y Bearer estático HTTP en rol `viewer` / `sre-ro` (sin `npm:audit` ni `npm:mutate` salvo opt-in con `MCP_HTTP_STATIC_ROLE` / `MCP_HTTP_STATIC_PROFILE`).
- **Cero secretos en texto claro y lectura `0600` sin TOCTOU:** Inventarios multi-instancia `0600` solo con referencias `*_env`, apertura `O_RDONLY | O_NOFOLLOW` + `fstat(fd)` y rechazo de flags CLI con credenciales (código de salida `6`).
- **Confinamiento estricto `NPM_OUTPUT_DIR`:** Toda escritura/lectura local de `npm_diff_config`, `npm_export_compliance_sarif` y `npm_download_certificate` opera únicamente dentro de `NPM_OUTPUT_DIR` con escrituras atómicas `O_NOFOLLOW` `0600` y verificación estricta de claves Ed25519.
- **Redacción recursiva fail-closed (`SEC-06`), guardrails `S1`–`S8` y Safe Mode Híbrido:** Incluye `S1` completo (creación, actualización, habilitación, streams y dependencias inversas), `S7` no anulable fail-closed, `snapshotSha256` anti-drift, elicitación MCP real y rollback sanitizado.
- **TLS TOFU real pre-HTTP y guardia SSRF con DNS fijado:** Pinning SHA-256 en conector `undici` antes de enviar bytes HTTP, bloqueo completo IPv6/IPv4 privado y bloqueo de metadata/link-local en sondas TLS.
- **Reporte de vulnerabilidades:** `soporte@tecnoconsultores.net`.
