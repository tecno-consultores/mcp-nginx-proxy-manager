#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-025: Live ephemeral Docker integration test against official jc21/nginx-proxy-manager.
# Spins up an isolated ephemeral NPM container (--rm --restart=no, random ephemeral password),
# executes real MCP client & tool calls against /api over HTTP, verifies guardrails & Hybrid Safe Mode,
# and removes the container and temp directory unconditionally on exit.

LC_ALL=C
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
NPM_IMAGE="${NPM_TEST_IMAGE:-jc21/nginx-proxy-manager:latest}"
NODE_IMAGE="sinfallas/base-node-ionic:26@sha256:6f47c02a88b79e8123ee461b2098fedc553ab253df81e13f9bb9a21e5a6b2a77"
NET_NAME="mcp-npm-live-it-$$"
NPM_CTR="mcp-npm-live-npm-$$"
ADMIN_EMAIL="ci-admin@example.com"
ADMIN_PASS="$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
QA_UID="$(id -u)"
QA_GID="$(id -g)"

cleanup() {
  docker rm -f "${NPM_CTR}" >/dev/null 2>&1 || true
  docker network rm "${NET_NAME}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "▶ [QA-11X] Creating isolated Docker bridge network ${NET_NAME}..."
docker network create "${NET_NAME}" >/dev/null

echo "▶ [QA-11X] Starting ephemeral ${NPM_IMAGE} container..."
docker run -d --rm --restart=no \
  --name "${NPM_CTR}" \
  --network "${NET_NAME}" \
  --tmpfs /data:rw,size=128m \
  --tmpfs /etc/letsencrypt:rw,size=64m \
  -e "INITIAL_ADMIN_EMAIL=${ADMIN_EMAIL}" \
  -e "INITIAL_ADMIN_PASSWORD=${ADMIN_PASS}" \
  -e "DISABLE_IPV6=true" \
  -e "IP_RANGES_FETCH_ENABLED=false" \
  "${NPM_IMAGE}" >/dev/null

echo "▶ [QA-11X] Waiting for Nginx Proxy Manager /api readiness (up to 60s) and running live MCP E2E verification..."
docker run --rm --restart=no \
  --network "${NET_NAME}" \
  --security-opt=no-new-privileges:true --cap-drop=ALL \
  -u "${QA_UID}:${QA_GID}" \
  -e HOME=/tmp \
  -e "NPM_URL=http://${NPM_CTR}:81" \
  -e "NPM_EMAIL=${ADMIN_EMAIL}" \
  -e "NPM_PASSWORD=${ADMIN_PASS}" \
  -e "NPM_ALLOW_WRITES=true" \
  -e "NPM_TOOLSET_PROFILE=full" \
  -e "NPM_APPROVAL_MODE=code-only" \
  -e "NPM_OFFLINE=true" \
  -v "${REPO_ROOT}:/app:ro" -w /app \
  "${NODE_IMAGE}" node -e '
    import("./dist/index.js").then(async (m) => {
      const { Client } = await import("@modelcontextprotocol/sdk/client/index.js");
      const { InMemoryTransport } = await import("@modelcontextprotocol/sdk/inMemory.js");
      const url = process.env.NPM_URL + "/api/";
      let ready = false;
      for (let i = 0; i < 60; i++) {
        try {
          const r = await fetch(url);
          if (r.ok) {
            const body = await r.json();
            if (body.setup === true) {
              console.log("NPM_API_READY:", JSON.stringify(body));
              ready = true;
              break;
            }
          }
        } catch {}
        await new Promise((res) => setTimeout(res, 1000));
      }
      if (!ready) throw new Error("NPM /api did not finish initial setup within 60s");

      const runtime = m.loadRuntimeConfig(process.env);
      const created = m.createNpmMcpServer({ runtime });
      const [ct, st] = InMemoryTransport.createLinkedPair();
      await created.server.connect(st);
      const client = new Client({ name: "live-docker-it", version: "1.0.0" });
      await client.connect(ct);

      try {
        const health = await client.callTool({ name: "npm_get_instance_health", arguments: {} });
        const hData = health.structuredContent;
        if (!hData.ok) throw new Error("Health failed: " + JSON.stringify(hData));
        console.log("LIVE_NPM_VERSION:", JSON.stringify(hData.data.version));

        const audit = await client.callTool({ name: "npm_audit_security", arguments: {} });
        if (!audit.structuredContent.ok || audit.structuredContent.data.totalChecks !== 20) {
          throw new Error("Security audit failed");
        }

        const dryCreate = await client.callTool({
          name: "npm_create_proxy_host",
          arguments: {
            domain_names: ["e2e-live.example.com"],
            forward_scheme: "http",
            forward_host: "127.0.0.1",
            forward_port: 8080,
            dry_run: true,
          },
        });
        if (dryCreate.structuredContent.status !== "DRY_RUN") throw new Error("Expected DRY_RUN");

        const liveCreate = await client.callTool({
          name: "npm_create_proxy_host",
          arguments: {
            domain_names: ["e2e-live.example.com"],
            forward_scheme: "http",
            forward_host: "127.0.0.1",
            forward_port: 8080,
            ssl_forced: false,
            hsts_enabled: false,
          },
        });
        if (!liveCreate.structuredContent.ok) throw new Error("Live create failed: " + JSON.stringify(liveCreate.structuredContent));
        const hostId = liveCreate.structuredContent.data.proxy_host.id;
        console.log("CREATED_PROXY_HOST_ID:", hostId);

        const updated = await client.callTool({
          name: "npm_update_proxy_host",
          arguments: { id: hostId, updates: { caching_enabled: true } },
        });
        if (!updated.structuredContent.ok || !updated.structuredContent.data.applied) {
          throw new Error("Live update failed: " + JSON.stringify(updated.structuredContent));
        }

        const s7Blocked = await client.callTool({
          name: "npm_manage_account_or_setting",
          arguments: { target: "user", id: "me", body: { name: "pwn" } },
        });
        if (s7Blocked.structuredContent.status !== "REFUSED") throw new Error("S6/S7 guardrail did not refuse");

        const planRes = await client.callTool({
          name: "npm_plan_destructive_change",
          arguments: { action: "delete", resource_path: "/nginx/proxy-hosts", target_id: hostId },
        });
        const plan = planRes.structuredContent.data.plan;
        const applyRes = await client.callTool({
          name: "npm_apply_planned_change",
          arguments: { plan_id: plan.planId, approval_code: plan.approvalCode },
        });
        if (!applyRes.structuredContent.data.applied) {
          throw new Error("Hybrid Safe Mode delete failed: " + JSON.stringify(applyRes.structuredContent));
        }

        const logs = await client.callTool({ name: "npm_list_log_sources", arguments: {} });
        console.log("LOG_SOURCES_MODE:", JSON.stringify(logs.structuredContent.status));
        console.log("✅ LIVE_DOCKER_NPM_INTEGRATION_PASSED");
      } finally {
        await client.close();
        await created.server.close();
      }
    }).catch((err) => {
      console.error("LIVE_IT_FAILED:", err);
      process.exit(1);
    });
  '
