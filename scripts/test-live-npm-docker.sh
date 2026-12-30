#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-025 / REQ-040: Live ephemeral Docker integration test against pinned jc21/nginx-proxy-manager.
# Spins up an isolated ephemeral NPM container (--rm --restart=no, random ephemeral password),
# executes real MCP client & tool calls against /api over HTTP (including Access Lists, S7 with S6 enabled,
# Hybrid Safe Mode delete, and live Streamable HTTP server /healthz + /metrics + /mcp),
# and removes the container and network unconditionally on exit.

LC_ALL=C
set -euo pipefail

if [[ "${EUID}" -eq 0 ]] && [ ! -f /.dockerenv ]; then
  echo "ERROR: Do not run this script as root on the host." >&2
  exit 1
fi

if [[ "$#" -gt 1 ]]; then
  echo "ERROR: Unexpected extra argument '$2'." >&2
  exit 2
fi

case "${1:-}" in
  "") ;;
  -h | --help)
    echo "Usage: ./scripts/test-live-npm-docker.sh [--help]"
    echo "Runs an ephemeral jc21/nginx-proxy-manager container and verifies real MCP tools + HTTP mode."
    exit 0
    ;;
  *)
    echo "ERROR: Unknown option '$1'." >&2
    exit 2
    ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${MCP_NPM_REPO_ROOT:-$(cd "${SCRIPT_DIR}/.." && pwd)}"
NPM_IMAGE="${NPM_TEST_IMAGE:-jc21/nginx-proxy-manager:2.17.1@sha256:d2af7b6fd844a03d20a4db93d0ec78391d66a87d71682ea84865bbb2493ad7de}"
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

echo "▶ [QA-11X] Building dist/ before live Docker integration run..."
"${REPO_ROOT}/scripts/qa.sh" build

echo "▶ [QA-11X] Creating isolated Docker bridge network ${NET_NAME}..."
docker network create --internal "${NET_NAME}" >/dev/null

echo "▶ [QA-11X] Starting ephemeral ${NPM_IMAGE} container..."
INITIAL_ADMIN_PASSWORD="${ADMIN_PASS}" docker run -d --rm --restart=no \
  --name "${NPM_CTR}" \
  --network "${NET_NAME}" \
  --tmpfs /data:rw,size=128m \
  --tmpfs /etc/letsencrypt:rw,size=64m \
  -e "INITIAL_ADMIN_EMAIL=${ADMIN_EMAIL}" \
  -e INITIAL_ADMIN_PASSWORD \
  -e "DISABLE_IPV6=true" \
  -e "IP_RANGES_FETCH_ENABLED=false" \
  "${NPM_IMAGE}" >/dev/null

echo "▶ [QA-11X] Waiting for Nginx Proxy Manager /api readiness (up to 60s) and running live MCP E2E verification..."
NPM_PASSWORD="${ADMIN_PASS}" docker run --rm --restart=no \
  --network "${NET_NAME}" \
  --security-opt=no-new-privileges:true --cap-drop=ALL \
  -u "${QA_UID}:${QA_GID}" \
  -e HOME=/tmp \
  -e "NPM_URL=http://${NPM_CTR}:81" \
  -e "NPM_EMAIL=${ADMIN_EMAIL}" \
  -e NPM_PASSWORD \
  -e "NPM_ALLOW_WRITES=true" \
  -e "NPM_ALLOW_ACCOUNT_MUTATION=true" \
  -e "NPM_TOOLSET_PROFILE=full" \
  -e "NPM_APPROVAL_MODE=code-only" \
  -e "NPM_OUTPUT_DIR=/tmp/npm-live-out" \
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
      const client = new Client({ name: "live-docker-it", version: "1.2.0" });
      await client.connect(ct);

      try {
        const health = await client.callTool({ name: "npm_get_instance_health", arguments: {} });
        const hData = health.structuredContent;
        if (!hData.ok) throw new Error("Health failed: " + JSON.stringify(hData));
        console.log("LIVE_NPM_VERSION:", JSON.stringify(hData.data.version));

        const audit = await client.callTool({ name: "npm_audit_security", arguments: {} });
        if (!audit.structuredContent.ok || audit.structuredContent.data.totalChecks !== 21) {
          throw new Error("Security audit failed or totalChecks !== 21: " + JSON.stringify(audit.structuredContent));
        }

        const openAl = await client.callTool({
          name: "npm_upsert_access_list",
          arguments: {
            name: "e2e-open-al",
            clients: [{ address: "all", directive: "allow" }],
          },
        });
        if (!openAl.structuredContent.ok) throw new Error("Access list create failed: " + JSON.stringify(openAl.structuredContent));
        const alId = openAl.structuredContent.data.result.id;

        const auditAfterAl = await client.callTool({ name: "npm_audit_security", arguments: {} });
        const sec021 = auditAfterAl.structuredContent.data.results.find((c) => c.id === "NPM-SEC-021");
        if (!sec021 || sec021.status !== "FAIL") {
          throw new Error("Expected NPM-SEC-021 FAIL for open allow-all access list");
        }

        const delAlPlan = await client.callTool({
          name: "npm_plan_destructive_change",
          arguments: { action: "delete", resource_path: "/nginx/access-lists", target_id: alId },
        });
        const delAlRes = await client.callTool({
          name: "npm_apply_planned_change",
          arguments: {
            plan_id: delAlPlan.structuredContent.data.plan.planId,
            approval_code: delAlPlan.structuredContent.data.plan.approvalCode,
          },
        });
        if (!delAlRes.structuredContent.data.applied) throw new Error("Failed deleting test access list");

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
        if (s7Blocked.structuredContent.status !== "REFUSED" || s7Blocked.structuredContent.data?.control !== "S7") {
          throw new Error("Expected S7 refusal when NPM_ALLOW_ACCOUNT_MUTATION=true: " + JSON.stringify(s7Blocked.structuredContent));
        }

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
        if (!logs.structuredContent.status) throw new Error("Unexpected log_sources response");

        const httpRuntime = await m.startMcpRuntime({
          mode: "http",
          portOverride: 0,
          env: {
            ...process.env,
            MCP_HTTP_TOKEN: "live-it-secops-token-1234567890abcdef123",
            MCP_HTTP_STATIC_ROLE: "secops",
            MCP_HTTP_STATIC_PROFILE: "sre-ro",
          },
        });
        try {
          const base = `http://${httpRuntime.host}:${httpRuntime.port}`;
          const hz = await fetch(`${base}/healthz`);
          if (hz.status !== 200) throw new Error("Live HTTP /healthz failed");
          const met = await fetch(`${base}/metrics`, {
            headers: { authorization: "Bearer live-it-secops-token-1234567890abcdef123" },
          });
          if (met.status !== 200) throw new Error("Live HTTP /metrics failed with secops token");
          const metText = await met.text();
          if (!metText.includes("mcp_npm_http_requests_total") || !metText.includes("npm_certificate_expiry_timestamp_seconds")) {
            throw new Error("Missing Prometheus metrics");
          }
          const mcpRes = await fetch(`${base}/mcp`, {
            method: "POST",
            headers: {
              authorization: "Bearer live-it-secops-token-1234567890abcdef123",
              "content-type": "application/json",
              accept: "application/json, text/event-stream",
            },
            body: JSON.stringify({
              jsonrpc: "2.0",
              id: 1,
              method: "initialize",
              params: {
                protocolVersion: "2025-03-26",
                capabilities: {},
                clientInfo: { name: "live-http-it", version: "1.2.0" },
              },
            }),
          });
          if (mcpRes.status !== 200) throw new Error("Live HTTP POST /mcp failed: " + mcpRes.status);
          const mcpText = await mcpRes.text();
          if (!mcpText.includes("@sinfallas/mcp-nginx-proxy-manager")) {
            throw new Error("Unexpected live HTTP POST /mcp payload: " + mcpText.slice(0, 200));
          }
        } finally {
          await httpRuntime.close();
        }
        console.log("✅ LIVE_DOCKER_NPM_INTEGRATION_PASSED");
      } finally {
        await client.close();
        await created.server.close();
        await created.closeClients();
      }
    }).catch((err) => {
      console.error("LIVE_IT_FAILED:", err);
      process.exit(1);
    });
  '
