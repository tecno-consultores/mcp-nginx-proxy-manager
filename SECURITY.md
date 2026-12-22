<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Security Policy — `@sinfallas/mcp-nginx-proxy-manager`

## Security Architecture

- **Read-Only Default:** Starts in `sre-ro` profile with `NPM_ALLOW_WRITES=false`.
- **Zero Cleartext Secrets:** Multi-instance inventories must use `chmod 0600` and store only environment variable references (`*_env`). Cleartext CLI secret flags fail closed with exit code `6`.
- **Fail-Closed Redaction (`SEC-06`):** Recursive exact-key redaction scrubs `certificate_key`, `dns_provider_credentials`, `password`, `password_hash`, `secret`, `token`, `challenge_token`, `otpauth_url`, `backup_codes`, `private_key`, `jwt`, `passphrase`, `hash`, PEM blocks, and Bearer headers before serialization or logging.
- **Layered Guardrails (`S1`–`S8`):** Auto-seeded `NPM_PROTECTED_DOMAINS` + reverse dependency scan, non-overridable self-account lock (`S7`), `/tokens` oracle exclusion, and independent opt-in latches for `advanced_config`, `/users`+`/settings` mutations, and private-key certificate downloads.
- **External SSRF Guard:** Official documentation (`nginxproxymanager.com`) and NVD CVE (`services.nvd.nist.gov`) lookups enforce HTTPS `:443`, non-private DNS verification, `1 MiB` response caps, and air-gap `NPM_OFFLINE=true`.

## Reporting a Vulnerability

Report security issues privately to `soporte@tecnoconsultores.net`. Do not open public issues with exploit payloads or credentials.
