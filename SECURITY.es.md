<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Política de Seguridad — `@sinfallas/mcp-nginx-proxy-manager`

- **Solo lectura por defecto (`sre-ro`, `NPM_ALLOW_WRITES=false`).**
- **Cero secretos en texto claro:** Inventarios multi-instancia `0600` con referencias `*_env` y rechazo de flags con credenciales en CLI (código de salida `6`).
- **Redacción recursiva fail-closed (`SEC-06`)** y **guardrails `S1`–`S8`** + **Safe Mode Híbrido**.
- **Reporte de vulnerabilidades:** `soporte@tecnoconsultores.net`.
