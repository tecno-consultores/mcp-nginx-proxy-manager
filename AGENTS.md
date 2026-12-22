# SPDX-License-Identifier: MIT
<!-- QA-11X Enterprise Governance -->

# AI Agent Directives & Technical Governance — mcp-nginx-proxy-manager

<!-- QA_11X_MCP_CONNECTOR_START -->
## QA 11X Thin-Repo Connector (`@sinfallas/mcp-qa-11x`)

Project `mcp-nginx-proxy-manager` enforces **Enterprise QA-11X** (stacks: `node-backend`). Do NOT duplicate global skills/rules locally in `.agents/`.

- **Language Policy:** Interact in user's prompt language; commits & human docs match `README.md`/`CHANGELOG.md` (English canonical + `.es.md` mirrors for primary human docs; single-language EN for `docs/specs/features/*.spec.md`; keep `AGENTS.md` & `.agents/**` concise English).
- **Tier & Routing (`qa-11x-architect` + MCP `qa-11x`):** Announce `[QA-11X | Tier: <tier> | Path: <DOCS_ONLY|MICRO_CHANGE|FULL_11X>]` (`.qa-11x.json` v3; tier `enterprise`; `requireFeatureSpecs: true`; `/plan` reads `<=80L`; sync `CHANGELOG`/`TESTING`/`ROADMAP` pre-commit). Paths: `DOCS_ONLY` (`0` Docker), `MICRO_CHANGE` (`<=3` files), `FULL_11X` (`/plan` + approved `docs/specs/features/*.spec.md` + `session_flight_recorder`).
- **Gates:** (1) **Rule Zero** — tests/linters/installs in non-root ephemeral Docker (`run_ephemeral_qa`/`make`, serialized 1 container at a time; zero parallel subagent `docker run`; `--rm --restart=no --network none` offline); (2) **AST-First & Objective Critique** — `inspect_ast_blast_radius` before edits, skip praise, verify premises; (3) **`QA-TEST-SYNC-01`** — co-evolve unit (`>=95%`), mutation (`MSI >= 80%`), protocol & integration suites; (4) **`QA-GIT-GATE-01`** — `certify_11x_gate`, `clean_workspace_11x` (caches; keep reports/images), local `git commit` only (NEVER auto-`git push`).
<!-- QA_11X_MCP_CONNECTOR_END -->

## Domain Constitutional Boundaries (`@sinfallas/mcp-nginx-proxy-manager`)

- **Clean-Room MIT:** 100% original TypeScript implementation; never copy third-party code (especially unlicensed or AGPL repositories).
- **Flexible NPM Transport with Strict TLS When HTTPS:** Allow both `http://` and `https://` NPM URLs without friction or warnings; enforce strict TLS validation + optional CA/SHA-256 TOFU pinning when `https://` is used.
- **Read-Only Default & Hybrid Safe Mode:** All read/diagnostic/docs tools work out of the box (`sre-ro` default); mutations require `NPM_ALLOW_WRITES=true` + per-instance `allow_writes: true` (+ `npm:mutate` RBAC scope over HTTP). Destructive ops require HMAC-SHA256 signed plans (`TTL <= 300s`) + adaptive approval + rollback.
- **Layered Guardrails (`S1`–`S8`):** Protect `NPM_PROTECTED_DOMAINS` (auto-seeded from `NPM_URL`, bidirectional wildcards, live-state checks + reverse cert/access-list dependency scan), enforce non-overridable self-account lock (`S7`), permanently exclude `/tokens` credential oracle, and latch `advanced_config`, `/users`+`/settings` mutations, and private-key certificate export OFF by default.
