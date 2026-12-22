<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Tecno Consultores -->

# ADR-0001: Record Architecture Decisions

- **Status:** Accepted
- **Date:** 2026-12-22

## Context

`@sinfallas/mcp-nginx-proxy-manager` is an Enterprise QA-11X sibling of `@sinfallas/mcp-mikrotik-rest` and `@sinfallas/mcp-proxmox-rest` maintained under `tecno-consultores`.

## Decision

We record significant architectural decisions as numbered Markdown ADRs in `docs/adr/` alongside FINOS CALM trust-boundary models (`architecture/mcp-nginx-proxy-manager.calm.json`) and EARS feature specifications (`docs/specs/features/*.spec.md`).

## Consequences

Every security boundary, compatibility strategy, and release gate decision remains auditable, traceable to `REQ-NNN` requirements, and verifiable under QA-11X Rule Zero Docker gates.
