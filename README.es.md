<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `@sinfallas/mcp-nginx-proxy-manager`

> **Idioma:** [English (Canónico)](README.md) · **Español**

Servidor Model Context Protocol (MCP) independiente y gestor CLI asíncrono de 9 subcomandos para flotas **Nginx Proxy Manager (`v2.11–v2.17+`)** sobre la API REST nativa (`/api`) — solo lectura por defecto, soporte multi-instancia, grounding oficial de `nginxproxymanager.com`, Safe Mode Híbrido con guardrails `S1`–`S8`, transporte Stateless Streamable HTTP endurecido y certificación QA-11X Enterprise.

Hermano arquitectónico de [`@sinfallas/mcp-mikrotik-rest`](https://github.com/tecno-consultores/mcp-mikrotik-rest) y [`@sinfallas/mcp-proxmox-rest`](https://github.com/tecno-consultores/mcp-proxmox-rest).

## Capacidades Principales

- **Cliente REST Multi-Instancia Adaptativo (`v2.11–v2.17+`):** Variables de entorno para instancia única o inventario `chmod 0600` YAML/JSON con credenciales divididas (`*_env`, plantilla en [config/npm-fleet.sample.yaml](config/npm-fleet.sample.yaml)). Soporta tanto `http://` como `https://` (aplicando validación TLS estricta con CA personalizada y/o pinning TOFU SHA-256 real pre-HTTP vía `undici` al usar HTTPS), ciclo JWT single-flight, 2FA TOTP RFC 6238 opcional (`node:crypto`), Cloudflare Access Service Tokens, circuit breakers por instancia, adaptación automática de Let's Encrypt `< 2.13` / `>= 2.13`, mutex de merge `PUT` (`?expand=items,clients` en access lists), descargas binarias ZIP de certificados y logs nativos REST `v2.17+` (`/api/logs/sources`, `/api/logs/tail`) con fallback async streaming `O_NOFOLLOW` sobre `log_dir` (`500` líneas / `50 MiB`).
- **39 Tools Curadas en 4 Perfiles:** `sre-ro` (**por defecto**, 24 tools de solo lectura / auditoría / docs), `proxy-ops`, `tls-ops` y `full` (39 tools), filtros glob `NPM_TOOLS_ALLOW`/`NPM_TOOLS_DENY`, anotaciones MCP explícitas, `outputSchema` Zod y envelopes duales `content` + `structuredContent` redactados fail-closed.
- **Guardrails `S1`–`S8` y Safe Mode Híbrido:** Solo lectura por defecto (`NPM_ALLOW_WRITES=false` + `allow_writes: false` por instancia + scope HTTP `npm:mutate`). Incluye `S1` dominios protegidos (auto-sembrados desde `NPM_URL`, wildcards bidireccionales sin apex, inspección viva y entrante en creaciones/actualizaciones/habilitaciones/streams y escaneo inverso de dependencias; anulación explícita vía `NPM_ALLOW_PROTECTED_DOMAIN_OVERRIDE`), bloqueo `S7` no anulable de auto-cuenta (`me` + email fail-closed + `user_id` estricto), exclusión permanente de `/tokens`, pestillos independientes opt-in (`NPM_ALLOW_ADVANCED_CONFIG`, `NPM_ALLOW_ACCOUNT_MUTATION`, `NPM_ALLOW_CERT_EXPORT`), confinamiento estricto `NPM_OUTPUT_DIR` con escrituras atómicas `O_NOFOLLOW` `0600`, `dry_run=true` y planes firmados HMAC-SHA256 (`TTL <= 300s`, `NPM_PLAN_SIGNING_SECRET` opcional) con verificación de drift `snapshotSha256`, elicitación MCP real (`elicitInput`) y rollback lógico sanitizado.
- **Grounding de Documentación Oficial (`nginxproxymanager.com` + `/api/schema`):** `npm_search_docs`, `npm_get_doc_topic` y `sop_npm_docs_grounding` con caché `24h`/`5m`, coalescing in-flight, guardia SSRF con DNS fijado y bloqueo IPv6 completo, índice offline curado, contrato OpenAPI local `/api/schema` (solo verbos HTTP) + snapshot `v2.17.1` y modo air-gap `NPM_OFFLINE=true`.
- **Inteligencia SecOps & SRE:** Búsqueda por dominio (`npm_find_host_by_domain`), auditoría de certificados próximos a vencer con `used_by`, prueba TLS viva con bloqueo de metadata/link-local y timeout estricto (`npm_verify_tls_deployment`), auditoría de postura de **21 controles** incluyendo `NPM-SEC-021` (`allow all` / `0.0.0.0/0` / `::/0`), diff de configuración firmado SHA-256 + Ed25519 (`npm_diff_config` + `NPM_BASELINE_PUBKEY_PATH`), matcher CVE offline + NVD v2.0 real (CVSS + rangos CPE) y exportación `0600` SARIF 2.1.0 + `.sha256` confinada en `NPM_OUTPUT_DIR`.
- **Transporte Dual (`stdio` + Streamable HTTP Endurecido):** `POST /mcp` (`127.0.0.1:3000` por defecto) con estado compartido entre peticiones (planner, caché, clientes y métricas lazy TTL `60s`), autenticación fail-closed (`MCP_HTTP_TOKEN >= 32` en rol `viewer`/`sre-ro` por defecto con opt-in `MCP_HTTP_STATIC_ROLE`/`MCP_HTTP_STATIC_PROFILE`, YAML RBAC `0600`, o JWT PEM `ES256`/`RS256`), scope `npm:audit` en `/metrics` y tools SecOps, RFC 9728, cabeceras OWASP OSHP, allowlists `Host`/CIDR, límites `415`/`413`/`429` por lote JSON-RPC, `/healthz` solo red privada, `/metrics` Prometheus y auditoría NDJSON `0600` anti-symlink.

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
        "NPM_ALLOW_WRITES": "false",
        "NPM_OUTPUT_DIR": "/tmp/mcp-npm-output"
      }
    }
  }
}
```

## Subcomandos CLI (9, 100 % Asíncrono)

`serve [--stdio|--http] [--check]`, `doctor [--live] [--offline]`, `init-inventory [--output] [--force]`, `install-skill [--dir]`, `mcp-config` (`print-config`), `export-compliance --output-dir <dir> [--from-snapshot <ruta>]`, `upgrade [--cache-only] [--dir] [--offline] [--dry-run] [--json]`, `uninstall` y `completion [bash|zsh|fish]`.

> Las banderas CLI con secretos en texto claro (`--password`, `--secret`, `--token`, `--totp-secret`, `--cf-secret`, `--api-token`) son rechazadas fail-closed con código de salida `6`.

## Gobernanza, Arquitectura y Verificación

- **Arquitectura FINOS CALM:** [architecture/mcp-nginx-proxy-manager.calm.json](architecture/mcp-nginx-proxy-manager.calm.json)
- **Especificaciones EARS:** [Oleada 1](docs/specs/features/v010-foundation-security-and-client.spec.md) · [Oleada 2](docs/specs/features/v020-guardrails-tools-docs-and-secops.spec.md) · [Oleada 3](docs/specs/features/v030-http-transport-cli-and-release.spec.md) · [Oleada 4](docs/specs/features/v110-doctor-update-check-and-upgrade.spec.md) · [Oleada 5 (`v1.2.0`)](docs/specs/features/v120-security-hardening-runtime-and-real-tests.spec.md)
- **Seguridad:** [SECURITY.es.md](SECURITY.es.md) · **Pruebas:** [TESTING.es.md](TESTING.es.md) · **Hoja de Ruta:** [ROADMAP.es.md](ROADMAP.es.md) · **Cambios:** [CHANGELOG.es.md](CHANGELOG.es.md)

## Licencia

MIT — Copyright (C) 2026 Tecno Consultores. Ver [LICENSE](LICENSE).
