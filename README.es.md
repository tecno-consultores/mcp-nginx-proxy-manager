<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# `@sinfallas/mcp-nginx-proxy-manager`

> **Idioma:** [English (Canónico)](README.md) · **Español**

Servidor Model Context Protocol (MCP) independiente y gestor CLI asíncrono de 9 subcomandos para flotas **Nginx Proxy Manager (`v2.11–v2.17+`)** sobre la API REST nativa (`/api`) — solo lectura por defecto, soporte multi-instancia, grounding oficial de `nginxproxymanager.com`, Safe Mode Híbrido con guardrails `S1`–`S8`, transporte Stateless Streamable HTTP endurecido y certificación QA-11X Enterprise.

Hermano arquitectónico de [`@sinfallas/mcp-mikrotik-rest`](https://github.com/tecno-consultores/mcp-mikrotik-rest) y [`@sinfallas/mcp-proxmox-rest`](https://github.com/tecno-consultores/mcp-proxmox-rest).

## Capacidades Principales

- **Cliente REST Multi-Instancia Adaptativo (`v2.11–v2.17+`):** Variables de entorno para instancia única o inventario `chmod 0600` YAML/JSON con credenciales divididas (`*_env`, plantilla en [config/npm-fleet.sample.yaml](config/npm-fleet.sample.yaml)). Soporta tanto `http://` como `https://` (aplicando validación TLS estricta con CA personalizada y/o pinning TOFU SHA-256 real pre-HTTP vía `undici` al usar HTTPS), ciclo JWT single-flight, 2FA TOTP RFC 6238 opcional (`node:crypto`, cero dependencias adicionales), Cloudflare Access Service Tokens, circuit breakers por instancia, adaptación automática de esquemas Let's Encrypt `< 2.13` / `>= 2.13`, mutex de merge `PUT` por recurso (`?expand=items,clients` en access lists), descargas binarias ZIP de certificados y logs nativos REST `v2.17+` (`GET /api/logs/sources`, `/api/logs/tail`) con fallback async streaming `O_NOFOLLOW` sobre `log_dir` (`500` líneas / `50 MiB`).
- **40 Tools Curadas en 4 Perfiles:** `sre-ro` (**por defecto**, 25 tools de solo lectura / auditoría / batch / docs), `proxy-ops` (33), `tls-ops` (29) y `full` (las 40 tools), filtros glob `NPM_TOOLS_ALLOW`/`NPM_TOOLS_DENY`, anotaciones MCP explícitas (`annotations`), `outputSchema` Zod y envelopes duales `content` + `structuredContent` redactados fail-closed.
- **Guardrails `S1`–`S8` y Safe Mode Híbrido:** Solo lectura por defecto (`NPM_ALLOW_WRITES=false` + `allow_writes: false` por instancia + scope HTTP RBAC `npm:mutate`). Incluye `S1` dominios protegidos (auto-sembrados desde `NPM_URL`, wildcards bidireccionales sin apex, inspección viva y entrante en creaciones/actualizaciones/habilitaciones/streams y escaneo inverso de dependencias de certificados/access-lists; anulación opt-in vía `NPM_ALLOW_PROTECTED_DOMAIN_OVERRIDE`), bloqueo `S7` no anulable de auto-cuenta (`me` + comprobación fail-closed del email vivo + `user_id` estricto), exclusión permanente del oráculo `/tokens`, pestillos independientes opt-in (`NPM_ALLOW_ADVANCED_CONFIG`, `NPM_ALLOW_ACCOUNT_MUTATION`, `NPM_ALLOW_CERT_EXPORT`), confinamiento estricto `NPM_OUTPUT_DIR` para archivos locales (escrituras atómicas `O_NOFOLLOW` `0600`), vistas previas `dry_run=true` y planes de un solo uso firmados con HMAC-SHA256 (`TTL <= 300s`, `NPM_PLAN_SIGNING_SECRET >= 32` caracteres opcional) con verificación de drift `snapshotSha256`, aprobación real MCP `elicitInput` y rollback lógico sanitizado.
- **Grounding de Documentación Oficial (`nginxproxymanager.com` + `/api/schema`):** `npm_search_docs`, `npm_get_doc_topic` y `sop_npm_docs_grounding` respaldados por `sitemap.xml`, índice offline curado, caché `24h` positiva / `5m` negativa, coalescing in-flight, extracción HTML-a-texto de VitePress, guardia SSRF con DNS fijado y bloqueo IPv6 completo, `/api/schema` vivo (solo verbos HTTP) + snapshot OpenAPI fijado `v2.17.1` y modo air-gap `NPM_OFFLINE=true`.
- **Inteligencia SecOps & SRE:** Búsqueda transversal por dominio (`npm_find_host_by_domain`), orquestador batch concurrente multi-instancia con presupuestos de latencia por nodo (`npm_batch_fleet_audit`), auditoría de certificados próximos a vencer con referencias `used_by` (`npm_audit_expiring_certificates`), sonda TLS viva al puerto 443 con bloqueo SSRF de metadata/link-local y timeout estricto (`npm_verify_tls_deployment`), auditoría de postura de **21 controles** incluyendo `NPM-SEC-021` para reglas wildcard abiertas en access lists (`npm_audit_security`), diff de configuración canónico SHA-256 + Ed25519 estricto (`npm_diff_config` + `NPM_BASELINE_PUBKEY_PATH`), matcher CVE offline + NIST NVD v2.0 real con CVSS/CPE opt-in (`npm_check_cves`) y exportación `0600` SARIF 2.1.0 + `.sha256` confinada en `NPM_OUTPUT_DIR` (`npm_export_compliance_sarif`).
- **Transporte Dual (`stdio` + Stateless Streamable HTTP Endurecido):** `POST /mcp` (`127.0.0.1:3000` por defecto) con estado compartido entre peticiones (planner, caché, clientes y métricas), autenticación fail-closed al arranque (`MCP_HTTP_TOKEN >= 32` caracteres en rol `viewer`/`sre-ro` de mínimo privilegio por defecto con opt-in `MCP_HTTP_STATIC_ROLE`/`MCP_HTTP_STATIC_PROFILE`, YAML RBAC `0600`, JWT PEM local `ES256`/`RS256`, o OIDC JWKS remoto con DNS fijado vía `MCP_JWT_JWKS_URL` + `MCP_JWT_JWKS_ALLOWED_HOSTS`), enforcement de scope `npm:audit` en `/metrics` y tools SecOps, RFC 9728 `/.well-known/oauth-protected-resource`, cabeceras OWASP OSHP, allowlists `Host`/CIDR, límites `415`/`413`/`429` por lote JSON-RPC (`60` lecturas/min, `15` mutaciones/min, evicción TTL), `/healthz` solo red privada, `/metrics` Prometheus autenticado (RED + `npm_certificate_expiry_timestamp_seconds` con TTL lazy de `60s`) y logs de auditoría NDJSON `0600` seguros contra symlinks.

## Inicio Rápido (`stdio`)

### Variables de Entorno para Instancia Única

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

### Inventario Multi-Instancia `0600`

Genera una plantilla `chmod 0600` con credenciales divididas (referencia únicamente nombres de variables de entorno mediante `*_env`; los secretos en texto claro dentro del archivo YAML se rechazan fail-closed; ver también [config/npm-fleet.sample.yaml](config/npm-fleet.sample.yaml)):

```bash
npx -y @sinfallas/mcp-nginx-proxy-manager init-inventory --output ~/.config/mcp-nginx-proxy-manager/npm-fleet.yaml
NPM_INVENTORY_FILE=~/.config/mcp-nginx-proxy-manager/npm-fleet.yaml \
  NPM_HOMELAB_PASSWORD="..." \
  npx -y @sinfallas/mcp-nginx-proxy-manager doctor --live
```

## Stateless Streamable HTTP Endurecido y Docker Compose

`serve --http` falla de forma segura (código de salida `6`) a menos que al menos un modo de autenticación esté configurado (`MCP_HTTP_TOKEN >= 32` caracteres, `MCP_RBAC_TOKENS_FILE`, o `MCP_JWT_PUBLIC_KEY_FILE` + issuer/audience). El token estático `MCP_HTTP_TOKEN` inicia como `viewer` / `sre-ro`; establece `MCP_HTTP_STATIC_ROLE=secops` para permitir `/metrics` y tools de auditoría:

```bash
MCP_HTTP_HOST=127.0.0.1 \
MCP_HTTP_PORT=3000 \
MCP_HTTP_TOKEN="$(openssl rand -hex 32)" \
MCP_HTTP_STATIC_ROLE=secops \
MCP_HTTP_AUDIT_LOG_PATH=~/.config/mcp-nginx-proxy-manager/audit.ndjson \
NPM_URL=http://127.0.0.1:81 \
NPM_EMAIL=mcp-agent@example.com \
NPM_PASSWORD="..." \
NPM_OUTPUT_DIR=/tmp/mcp-npm-output \
  npx -y @sinfallas/mcp-nginx-proxy-manager serve --http
```

Para despliegues en contenedores, `docker-compose.yml` funciona listo para usar con variables de entorno de instancia única o inventario multi-instancia `NPM_INVENTORY_FILE` (rootfs de solo lectura, UID no-root `10001`, archivos de aplicación inmutables propiedad `0:0`, `/app/output` `0700` / tmpfs `nodev`, `HEALTHCHECK` vivo sobre `/healthz` adaptado a `MCP_HTTP_PORT` y montaje opcional de `config/npm-fleet.yaml`).

## CLI Asíncrono de 9 Subcomandos

| Subcomando | Propósito |
| :--- | :--- |
| `serve [--stdio \| --http] [--host <ip>] [--port <n>] [--check]` | Inicia el servidor MCP `stdio` o Streamable HTTP endurecido, o valida configuración/autenticación (`--check`) |
| `doctor [--live] [--offline]` | Valida configuración, archivos `0600`, guardrails, sondas vivas `/api`, `docs_reachable` y `update_check` con guardia SSRF |
| `init-inventory [--output <ruta>] [--force]` | Imprime o crea una plantilla YAML de flota `chmod 0600` con credenciales divididas |
| `install-skill [--dir <ruta>]` | Imprime o instala el runbook `SKILL.md` zero-trust incluido (`< 20 KB`, `0600`) |
| `mcp-config` (`print-config`) | Emite un fragmento JSON listo para pegar en clientes MCP zero-trust |
| `export-compliance --output-dir <dir> [--instance <id>] [--from-snapshot <ruta>]` | Exporta `0600` SARIF 2.1.0 + sidecar `.sha256` local desde NPM vivo o snapshot JSON `0600` guardado |
| `upgrade [--cache-only] [--dir <ruta>] [--offline] [--dry-run] [--json]` | Consulta la última versión en npm (guardia SSRF), purga cachés obsoletas `~/.npm/_npx` de forma segura y opcionalmente sincroniza `SKILL.md` |
| `uninstall` | Muestra los pasos de desinstalación limpia para paquete, inventario y configuración del cliente |
| `completion [bash\|zsh\|fish]` | Genera scripts de autocompletado para shell |

> Las banderas CLI con secretos en texto claro (`--password`, `--secret`, `--token`, `--totp-secret`, `--cf-secret`, `--api-token`) son rechazadas fail-closed con código de salida `6`.

## Perfiles de Herramientas (40 Tools Curadas + 4 Recursos + 4 Prompts)

| Perfil | Tools Incluidas | Postura por Defecto |
| :--- | :---: | :--- |
| `sre-ro` *(por defecto)* | `25` | Inventario de solo lectura, logs, diagnóstico SRE, auditoría/salud batch multi-instancia (`npm_batch_fleet_audit`), auditoría de postura de 21 controles, chequeo CVE, diff firmado de configuración, exportación SARIF local, grounding oficial de docs |
| `proxy-ops` | `33` | `sre-ro` + creación de proxy/redirection/dead/stream/access-list, actualizaciones parciales combinadas, Let's Encrypt en un paso, reactivación |
| `tls-ops` | `29` | `sre-ro` + solicitud Let's Encrypt (`<2.13`/`>=2.13`), renovación, prueba de desafío HTTP-01, exportación binaria ZIP de certificados bajo pestillo `S8` |
| `full` | `40` | Todas las tools incluyendo Safe Mode Híbrido `npm_plan_destructive_change`, `npm_apply_planned_change` (elicitación MCP real) y `npm_manage_account_or_setting` bajo pestillo `S6`/`S7` |

**Recursos MCP:** `npm://fleet/instances`, `npm://hosts/summary`, `npm://certs/expiring`, `npm://skill/npm-operator`
**Prompts SOP MCP:** `sop_onboard_service_https`, `sop_certificate_renewal_triage`, `sop_security_posture_audit`, `sop_npm_docs_grounding`

## Gobernanza, Arquitectura y Verificación

- **Arquitectura FINOS CALM:** [architecture/mcp-nginx-proxy-manager.calm.json](architecture/mcp-nginx-proxy-manager.calm.json)
- **ADRs:** [ADR-0001](docs/adr/0001-record-architecture-decisions.md) · [ADR-0002](docs/adr/0002-rest-first-hybrid-safemode-and-docs-grounding.md)
- **Especificaciones EARS:** [Oleada 1 (`v0.1.0`)](docs/specs/features/v010-foundation-security-and-client.spec.md) · [Oleada 2 (`v0.2.0`)](docs/specs/features/v020-guardrails-tools-docs-and-secops.spec.md) · [Oleada 3 (`v1.0.0`)](docs/specs/features/v030-http-transport-cli-and-release.spec.md) · [Oleada 4 (`v1.1.0`)](docs/specs/features/v110-doctor-update-check-and-upgrade.spec.md) · [Oleada 5 (`v1.2.0`)](docs/specs/features/v120-security-hardening-runtime-and-real-tests.spec.md) · [Oleada 6 (`v1.3.0`)](docs/specs/features/v130-oidc-jwks-and-fleet-batch-orchestrator.spec.md)
- **Política de Seguridad:** [SECURITY.es.md](SECURITY.es.md) ([EN](SECURITY.md))
- **Pruebas y QA Docker Regla Cero:** [TESTING.es.md](TESTING.es.md) ([EN](TESTING.md))
- **Hoja de Ruta:** [ROADMAP.es.md](ROADMAP.es.md) ([EN](ROADMAP.md))
- **Registro de Cambios:** [CHANGELOG.es.md](CHANGELOG.es.md) ([EN](CHANGELOG.md))

## Licencia

MIT — Copyright (C) 2026 Tecno Consultores. Ver [LICENSE](LICENSE).
