<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Security Policy — `@sinfallas/mcp-nginx-proxy-manager`

## Security Architecture

- **Read-Only & Least-Privilege Defaults:** Starts in `sre-ro` profile with `NPM_ALLOW_WRITES=false`. Over Streamable HTTP, `MCP_HTTP_TOKEN` defaults to `viewer` / `sre-ro` (read-only, without `npm:audit` or `npm:mutate`) unless explicitly opted in via `MCP_HTTP_STATIC_ROLE` / `MCP_HTTP_STATIC_PROFILE`.
- **Zero Cleartext Secrets & TOCTOU-Free `0600` Reads:** Multi-instance inventories must use `chmod 0600` and store only environment variable references (`*_env`). Secure files are opened with `O_RDONLY | O_NOFOLLOW` + `fstat(fd)`. Cleartext CLI secret flags fail closed with exit code `6`.
- **Strict `NPM_OUTPUT_DIR` Confinement:** Local file I/O for `npm_diff_config` (`save_golden` and `diff`), `npm_export_compliance_sarif`, and `npm_download_certificate` is strictly confined inside `NPM_OUTPUT_DIR` (fail-closed if unset) with atomic `O_NOFOLLOW` `0600` writes and Ed25519 key type verification. HTTP NDJSON audit logs separately use `MCP_HTTP_AUDIT_LOG_PATH` via serialized non-blocking `O_APPEND | O_NOFOLLOW` (`0600`) writes.
- **Fail-Closed Redaction (`SEC-06`):** Recursive exact-key redaction scrubs `27` sensitive keys (`certificate_key`, `dns_provider_credentials`, `password`, `password_hash`, `secret`, `token`, `challenge_token`, `otpauth_url`, `backup_codes`, `private_key`, `jwt`, `passphrase`, `hash`, `authorization`, `cookie`, `set-cookie`, `cf_access_client_secret`, `cf-access-client-secret`, `totp_secret`, `api_key`, `apikey`, `api_token`, `access_token`, `refresh_token`, `client_secret`, `signing_secret`, `npm_password`), PEM blocks, and `Bearer` / `Basic` headers before serialization or logging.
- **Layered Guardrails (`S1`–`S8`) & Hybrid Safe Mode:** Auto-seeded `NPM_PROTECTED_DOMAINS` enforced on creates, live+incoming updates, enables, streams, and reverse certificate/access-list dependency scans (explicit override via `NPM_ALLOW_PROTECTED_DOMAIN_OVERRIDE`); non-overridable self-account lock (`S7`, fail-closed if email missing + strict `user_id`); `/tokens` oracle exclusion; independent opt-in latches for `advanced_config`, `/users`+`/settings` mutations, and private-key certificate ZIP downloads; HMAC-SHA256 signed destructive plans (`TTL <= 300s`, `snapshotSha256` drift check, real MCP `elicitInput`, sanitized rollback).
- **Pre-HTTP-Byte TLS TOFU & Pinned-DNS SSRF Guard:** HTTPS NPM endpoints enforce strict TLS validation plus optional custom CA and/or real `undici` pre-HTTP-byte SHA-256 leaf fingerprint pinning (`maxCachedSessions: 0`). External lookups (`nginxproxymanager.com`, `services.nvd.nist.gov`, `registry.npmjs.org`) enforce HTTPS `:443`, pinned non-private DNS (blocking hex-mapped, expanded, NAT64, ULA, and RFC 5737 ranges), bounded response caps, and air-gap `NPM_OFFLINE=true`. Live TLS probes block cloud metadata/link-local targets (`169.254.0.0/16`, `fe80::/10`).

## Reporting a Vulnerability

Report security issues privately to `soporte@tecnoconsultores.net`. Do not open public issues with exploit payloads or credentials.
