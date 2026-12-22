<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Living Roadmap — `@sinfallas/mcp-nginx-proxy-manager`

## Wave 1 (`v0.1.0`) — Foundation, Security Core & Adaptive Client *(Certified)*
- [x] QA-11X Enterprise bootstrap, FINOS CALM model, NPM `v2.17.1` OpenAPI snapshot, `SPEC-V010-FOUNDATION` (`REQ-001..REQ-010`).
- [x] Core implementation: config/inventory, `fileGuard`, `validators`, `redactor`, `ssrfGuard`, `circuitBreaker`, `npmClient` (JWT/2FA/CF Access/CA-TOFU/version-compat/PUT-merger), `nginxLogReader`, CLI TTY anti-hang, and `FakeNpmServer` (`>= 95%` per-file coverage).

## Wave 2 (`v0.2.0`) — Guardrails `S1`–`S8`, Hybrid Safe Mode, Tool Catalog, Docs Grounding & SecOps *(Certified)*
- [x] `SPEC-V020` (`S1`–`S8` guardrail pipeline, Hybrid Safe Mode HMAC planner + rollback, 4 toolset profiles, 39 curated tools with `outputSchema` & MCP annotations).
- [x] Official docs grounding (`https://nginxproxymanager.com/` + `/api/schema`: `npm_search_docs`, `npm_get_doc_topic`, `sop_npm_docs_grounding`).
- [x] SecOps & SRE suite (`npm_audit_security`, `npm_diff_config` SHA-256/Ed25519, `npm_check_cves` offline + NVD v2.0, `npm_export_compliance_sarif`, `npm_verify_tls_deployment`, MCP Resources & Prompts).

## Wave 3 (`v1.0.0` GA) — Hardened Streamable HTTP, Full 9-Subcommand CLI, Live Docker Integration & Release *(Certified)*
- [x] `SPEC-V030` (Stateless Streamable HTTP `POST /mcp`, Bearer/RBAC/JWT, OWASP OSHP, `/healthz`, Prometheus `/metrics`, NDJSON `0600` audit log, 9-subcommand CLI).
- [x] Live Docker `jc21/nginx-proxy-manager` `v2.17.1` integration verification + Stryker `MSI >= 80%` + Trivy `0` HIGH/CRITICAL + `publicar-mcp.sh --dry-run` parity + `docs-11x/propuestas/` handoff proposal.
