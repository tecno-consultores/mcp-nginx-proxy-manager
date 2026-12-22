<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `@sinfallas/mcp-nginx-proxy-manager`

> **Idioma:** [English (Canónico)](README.md) · **Español**

Servidor Model Context Protocol (MCP) independiente y gestor CLI de 9 subcomandos para flotas **Nginx Proxy Manager (`v2.11–v2.17+`)** sobre la API REST nativa (`/api`) — solo lectura por defecto, soporte multi-instancia, grounding oficial de `nginxproxymanager.com`, Safe Mode Híbrido con guardrails `S1`–`S8`, transporte Stateless Streamable HTTP endurecido y certificación QA-11X Enterprise.

Hermano arquitectónico de [`@sinfallas/mcp-mikrotik-rest`](https://github.com/tecno-consultores/mcp-mikrotik-rest) y [`@sinfallas/mcp-proxmox-rest`](https://github.com/tecno-consultores/mcp-proxmox-rest).

## Capacidades Principales

- **Cliente REST Multi-Instancia Adaptativo (`v2.11–v2.17+`):** Variables de entorno para instancia única o inventario `chmod 0600` YAML/JSON con credenciales divididas (`*_env`). Soporta tanto `http://` como `https://` sin restricciones (aplicando validación TLS estricta con CA personalizada o pinning TOFU SHA-256 de 64 hex al usar HTTPS), ciclo JWT single-flight, 2FA TOTP RFC 6238 opcional (`node:crypto`), Cloudflare Access Service Tokens, circuit breakers por instancia, adaptación automática de Let's Encrypt `< 2.13` / `>= 2.13`, mutex de merge `PUT` por recurso y logs nativos REST `v2.17+` (`/api/logs/sources`, `/api/logs/tail`) con fallback streaming `log_dir` acotado (`500` líneas / `50 MiB`, anti-symlink).
- **39 Tools Curadas en 4 Perfiles:** `sre-ro` (**por defecto**, 24 tools de solo lectura / auditoría / docs), `proxy-ops`, `tls-ops` y `full` (39 tools), filtros glob `NPM_TOOLS_ALLOW`/`NPM_TOOLS_DENY`, anotaciones MCP explícitas, `outputSchema` Zod y envelopes duales `content` + `structuredContent` redactados.
- **Guardrails `S1`–`S8` y Safe Mode Híbrido:** Solo lectura por defecto (`NPM_ALLOW_WRITES=false` + `allow_writes: false` por instancia + scope HTTP `npm:mutate`). Incluye `S1` dominios protegidos (auto-sembrados desde `NPM_URL`, wildcards bidireccionales sin apex, inspección en vivo y escaneo inverso de dependencias en certificados y access lists), bloqueo `S7` no anulable de auto-cuenta (`me` + email autenticado), exclusión permanente del oráculo `/tokens`, pestillos independientes opt-in (`NPM_ALLOW_ADVANCED_CONFIG`, `NPM_ALLOW_ACCOUNT_MUTATION`, `NPM_ALLOW_CERT_EXPORT`), `dry_run=true` y planes firmados HMAC-SHA256 (`TTL <= 300s`) con aprobación adaptativa y rollback lógico.
- **Grounding de Documentación Oficial (`nginxproxymanager.com` + `/api/schema`):** `npm_search_docs`, `npm_get_doc_topic` y `sop_npm_docs_grounding` con caché `24h`/`5m`, coalescing in-flight, guardia SSRF/DNS HTTPS estricto, índice offline curado, contrato OpenAPI local `/api/schema` + snapshot `v2.17.1` y modo air-gap `NPM_OFFLINE=true`.
- **Inteligencia SecOps & SRE:** Búsqueda por dominio (`npm_find_host_by_domain`), auditoría de certificados próximos a vencer con referencias `used_by`, prueba TLS viva en puerto 443 (`npm_verify_tls_deployment`), auditoría de postura de 20 controles (`npm_audit_security`), diff de configuración firmado SHA-256/Ed25519 (`npm_diff_config`), matcher CVE offline + NVD v2.0 (`npm_check_cves`) y exportación local `0600` SARIF 2.1.0 + `.sha256` (`npm_export_compliance_sarif`).
- **Transporte Dual (`stdio` + Streamable HTTP Endurecido):** `POST /mcp` (`127.0.0.1:3000` por defecto), autenticación fail-closed (`MCP_HTTP_TOKEN >= 32`, YAML RBAC `0600`, o JWT PEM `ES256`/`RS256`), RFC 9728, cabeceras OWASP OSHP, allowlists `Host`/CIDR, límites `415`/`413`/`429` (`60` lecturas/min, `15` mutaciones/min), `/healthz` solo red privada, `/metrics` Prometheus autenticado y log de auditoría NDJSON `0600` anti-symlink.

## Inicio Rápido (`stdio`)

```json
{
  "mcpServers": {
    "nginx-proxy-manager": {
      "command": "npx",
      "args": ["-y", "@sinfallas/mcp-nginx-proxy-manager", "serve", "--stdio"],
      "env": {
        "NPM_URL": "http://127.0.0.1:81",
        "NPM_EMAIL": "mcp-agent@example.com",
        "NPM_PASSWORD": "<desde-gestor-de-secretos>",
        "NPM_TOOLSET_PROFILE": "sre-ro",
        "NPM_ALLOW_WRITES": "false"
      }
    }
  }
}
```

## Subcomandos CLI (9)

`serve`, `doctor [--live] [--offline]`, `init-inventory [--output]`, `install-skill [--dir]`, `mcp-config` (`print-config`), `export-compliance --output-dir <dir>`, `upgrade`, `uninstall` y `completion [bash|zsh|fish]`.

> Las banderas CLI con secretos en texto claro (`--password`, `--secret`, `--token`, `--totp-secret`, `--cf-secret`, `--api-token`) son rechazadas fail-closed con código de salida `6`.

## Gobernanza, Arquitectura y Verificación

- **Arquitectura FINOS CALM:** [architecture/mcp-nginx-proxy-manager.calm.json](architecture/mcp-nginx-proxy-manager.calm.json)
- **Especificaciones EARS:** [Oleada 1](docs/specs/features/v010-foundation-security-and-client.spec.md) · [Oleada 2](docs/specs/features/v020-guardrails-tools-docs-and-secops.spec.md) · [Oleada 3](docs/specs/features/v030-http-transport-cli-and-release.spec.md)
- **Seguridad:** [SECURITY.es.md](SECURITY.es.md) · **Pruebas:** [TESTING.es.md](TESTING.es.md) · **Hoja de Ruta:** [ROADMAP.es.md](ROADMAP.es.md) · **Cambios:** [CHANGELOG.es.md](CHANGELOG.es.md)

## Licencia

MIT — Copyright (C) 2026 Tecno Consultores. Ver [LICENSE](LICENSE).
