---
name: npm-operator
description: >-
  Zero-trust operator runbook for @sinfallas/mcp-nginx-proxy-manager. Enforces read-only triage first,
  official nginxproxymanager.com docs grounding, S1-S8 guardrails, and Hybrid Safe Mode before mutations.
---

# Nginx Proxy Manager Operator Runbook (`@sinfallas/mcp-nginx-proxy-manager`)

## Operating Rules

1. **Read-Only First:** Start with `npm_list_instances`, `npm_find_host_by_domain`, `npm_audit_expiring_certificates`, and `npm_audit_security`.
2. **Ground Official Docs:** Before suggesting `advanced_config`, Certbot DNS-01 plugins, database changes, or upgrades, call `npm_search_docs` and `npm_get_doc_topic` (`https://nginxproxymanager.com/` + local `/api/schema`).
3. **Never Bypass Guardrails:** Respect `NPM_ALLOW_WRITES`, `NPM_PROTECTED_DOMAINS` (`S1`), `S7` self-account lock, `NPM_ALLOW_ADVANCED_CONFIG`, `NPM_ALLOW_ACCOUNT_MUTATION`, and `NPM_ALLOW_CERT_EXPORT`.
4. **Hybrid Safe Mode:** Use `dry_run: true` to preview creates/updates; execute destructive ops (`delete`, `disable`, in-use cert/access-list changes) strictly through HMAC-signed plans (`TTL <= 300s`) with explicit approval.
5. **Zero Secrets:** Never ask the user to paste passwords, TOTP seeds, or DNS API tokens in chat; store credentials in `chmod 0600` env/inventory files referenced via `*_env`.
