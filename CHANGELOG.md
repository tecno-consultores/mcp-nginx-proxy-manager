<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# Changelog

All notable changes to `@sinfallas/mcp-nginx-proxy-manager` are documented in this file following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- QA-11X Enterprise repository bootstrap (`LICENSE` MIT, FINOS CALM trust-boundary model, ADRs `0001`/`0002`, pinned NPM `v2.17.1` OpenAPI manifest, Rule Zero non-root Docker QA harness, `server.json`).
- Approved Wave 1 EARS specification (`SPEC-V010-FOUNDATION`, `REQ-001..REQ-010`).
- Wave 1 foundation implementation: multi-instance split-credential config loader (`http://` and `https://`), `0600`/anti-symlink file guard, input validators, fail-closed exact-key recursive redactor, adaptive NPM REST client (single-flight JWT, RFC 6238 TOTP 2FA, Cloudflare Access, CA/TOFU TLS pinning, version detection `< 2.13` / `>= 2.17`, PUT merge mutex), per-instance circuit breaker, external SSRF/DNS guard, bounded `log_dir` streaming reader, and TTY-safe CLI entrypoint.
