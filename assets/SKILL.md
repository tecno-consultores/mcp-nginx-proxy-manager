---
name: npm-operator
description: >-
  Zero-trust operator runbook for @sinfallas/mcp-nginx-proxy-manager. Enforces read-only triage first,
  official nginxproxymanager.com docs grounding, S1-S8 guardrails, NPM_OUTPUT_DIR confinement, and Hybrid Safe Mode.
---

# Nginx Proxy Manager Operator Runbook (`@sinfallas/mcp-nginx-proxy-manager`)

## Operating Rules

1. **Read-Only First:** Start with `npm_list_instances`, `npm_batch_fleet_audit` (bounded-concurrency fleet health/audit), `npm_find_host_by_domain`, `npm_audit_expiring_certificates`, and `npm_audit_security` (21 checks, including `NPM-SEC-021` open wildcard access lists).
2. **Ground Official Docs:** Before suggesting `advanced_config`, Certbot DNS-01 plugins, database changes, or upgrades, call `npm_search_docs` and `npm_get_doc_topic` (`https://nginxproxymanager.com/` + local `/api/schema`).
3. **Never Bypass Guardrails:** Respect `NPM_ALLOW_WRITES`, `NPM_PROTECTED_DOMAINS` (`S1`, override only via `NPM_ALLOW_PROTECTED_DOMAIN_OVERRIDE`), non-overridable `S7` self-account lock, `NPM_ALLOW_ADVANCED_CONFIG`, `NPM_ALLOW_ACCOUNT_MUTATION`, `NPM_ALLOW_CERT_EXPORT`, and `npm:audit` HTTP RBAC scope.
4. **Confined Local Exports (`NPM_OUTPUT_DIR`):** All local file operations (`npm_diff_config`, `npm_export_compliance_sarif`, `npm_download_certificate`) require `NPM_OUTPUT_DIR` and write atomic `0600` files strictly inside that directory.
5. **Hybrid Safe Mode:** Use `dry_run: true` to preview creates/updates; execute destructive ops (`delete`, `disable` on hosts/streams only) strictly through HMAC-signed plans (`TTL <= 300s`, `snapshotSha256` drift check) with explicit approval or MCP elicitation.
6. **Zero Secrets:** Never ask the user to paste passwords, TOTP seeds, or DNS API tokens in chat; store credentials in `chmod 0600` env/inventory files referenced via `*_env`.
