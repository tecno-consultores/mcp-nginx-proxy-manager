<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# ADR-0002: Clean-Room TypeScript, Adaptive NPM REST API, Hybrid Safe Mode & Official Docs Grounding

- **Status:** Accepted
- **Date:** 2026-12-22

## Context

An audit of 8 community Nginx Proxy Manager MCP repositories revealed:
1. Existing `npmjs` packages are stale (`@modelcontextprotocol/sdk@0.5.0`) or lack tests and safety controls.
2. Top Python community servers have mixed licensing (one unlicensed, one AGPL-3.0) and cannot be copied into an MIT project.
3. Nginx Proxy Manager introduced breaking Let's Encrypt schema changes in `v2.13.0` (`additionalProperties: false` removing `letsencrypt_email`/`letsencrypt_agree`) and added native REST log endpoints (`GET /api/logs/sources`, `GET /api/logs/tail`) in `v2.17+`.
4. Standard NPM deployments commonly expose admin port `:81` over HTTP inside Docker/LAN/VPN networks as well as HTTPS behind reverse proxies or Cloudflare Access.

## Decision

1. Build `@sinfallas/mcp-nginx-proxy-manager` 100% clean-room in TypeScript (Node `>= 20.19.0`, ESM, MIT).
2. Allow both `http://` and `https://` NPM URLs without warnings or restrictions while enforcing strict TLS validation + optional CA/SHA-256 TOFU pinning when `https://` is used.
3. Auto-detect NPM runtime version (`v2.11–v2.17+`) to adapt Let's Encrypt payloads and use native REST logs on `>= 2.17` with an optional bounded streaming `log_dir` fallback on `< 2.17`.
4. Enforce read-only default (`sre-ro`), layered `S1`–`S8` guardrails, opt-in latches (`advanced_config`, `/users`+`/settings`, cert private-key export), and Hybrid Safe Mode (HMAC-SHA256 signed plan + adaptive approval + logical rollback for destructive writes).
5. Integrate official `https://nginxproxymanager.com/` documentation grounding (`npm_search_docs`, `npm_get_doc_topic`, `sop_npm_docs_grounding`) paired with local `/api/schema` OpenAPI grounding under strict SSRF/DNS allowlisting and air-gap `NPM_OFFLINE=true` support.

## Consequences

Operators get zero-friction connection to local/LAN/cloud NPM fleets with enterprise-grade blast-radius protection, zero-leak redaction, and verified MIT licensing for `npmjs` and the Official MCP Registry.
