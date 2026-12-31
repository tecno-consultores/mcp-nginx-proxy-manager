#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# Rule-Zero non-root ephemeral Docker QA runner (works without host make).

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

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${MCP_NPM_REPO_ROOT:-$(cd "${SCRIPT_DIR}/.." && pwd)}"
NODE_IMAGE="sinfallas/base-node-ionic:26@sha256:6f47c02a88b79e8123ee461b2098fedc553ab253df81e13f9bb9a21e5a6b2a77"
BASH_QA_IMAGE="sinfallas/base-bash-qa@sha256:9aa9aff39303b33268917378585f1706cfec079a02aaabc6bf29c8df2cd5059d"
QA_UID="$(id -u)"
QA_GID="$(id -g)"

run_qa_offline() {
  QA_UID="${QA_UID}" QA_GID="${QA_GID}" docker compose -f "${REPO_ROOT}/docker-compose.qa.yml" \
    run --rm -T qa-runner "$@"
}

run_qa_net() {
  docker run --rm --restart=no \
    --pids-limit 512 --memory "${QA_MEM_LIMIT:-4g}" \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    -u "${QA_UID}:${QA_GID}" \
    -e HOME=/tmp -e NPM_CONFIG_CACHE=/tmp/.npm -e PNPM_HOME=/tmp/.pnpm \
    -e pnpm_config_store_dir=/tmp/.pnpm-store -e pnpm_config_manage_package_manager_versions=false \
    -e NODE_OPTIONS="--max-old-space-size=3072" \
    -v "${REPO_ROOT}:/app" -w /app \
    "${NODE_IMAGE}" "$@"
}

run_bats() {
  docker run --rm --restart=no --network none \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    -u "${QA_UID}:${QA_GID}" \
    -e HOME=/tmp \
    -v "${REPO_ROOT}:/app:ro" -w /app \
    "${BASH_QA_IMAGE}" sh -c '
      set -eu
      shellcheck -S warning scripts/*.sh
      bats tests/bats/*.bats
    '
}

run_pack() {
  run_qa_offline sh -c '
    set -eu
    pnpm run build
    pnpm pack --dry-run
    TMP_DIR=$(mktemp -d /tmp/mcp-npm-smoke.XXXXXX)
    trap "rm -rf \"$TMP_DIR\"" EXIT
    TGZ=$(pnpm pack --pack-destination "$TMP_DIR" | tail -n 1)
    mkdir -p "$TMP_DIR/extract" "$TMP_DIR/bin"
    tar -xzf "$TGZ" -C "$TMP_DIR/extract"
    test -f "$TMP_DIR/extract/package/dist/cli.js"
    test -f "$TMP_DIR/extract/package/README.md"
    test -f "$TMP_DIR/extract/package/README.es.md"
    test -f "$TMP_DIR/extract/package/assets/SKILL.md"
    test -f "$TMP_DIR/extract/package/schemas/npm-openapi-2.17.1.json"
    node -e "
      const fs = require(\"node:fs\");
      const path = require(\"node:path\");
      const pkg = JSON.parse(fs.readFileSync(\"/app/package.json\", \"utf8\"));
      const out = \"$TMP_DIR/extract/package/node_modules\";
      fs.mkdirSync(out, { recursive: true });
      for (const dep of Object.keys(pkg.dependencies || {})) {
        const src = fs.realpathSync(path.join(\"/app/node_modules\", dep));
        const dst = path.join(out, dep);
        fs.mkdirSync(path.dirname(dst), { recursive: true });
        fs.symlinkSync(src, dst);
      }
      if (fs.existsSync(path.join(out, \"vitest\")) || fs.existsSync(path.join(out, \"typescript\"))) {
        process.exit(1);
      }
    "
    ln -s "$TMP_DIR/extract/package/dist/cli.js" "$TMP_DIR/bin/mcp-nginx-proxy-manager"
    "$TMP_DIR/bin/mcp-nginx-proxy-manager" --version
    "$TMP_DIR/bin/mcp-nginx-proxy-manager" --help >/dev/null
    SMOKE_PW="$(node -e "process.stdout.write(require(\"node:crypto\").randomBytes(12).toString(\"hex\"))")"
    SMOKE_TOK="$(node -e "process.stdout.write(require(\"node:crypto\").randomBytes(24).toString(\"hex\"))")"
    NPM_URL="http://127.0.0.1:81" \
      NPM_EMAIL="smoke@example.com" \
      NPM_PASSWORD="${SMOKE_PW}" \
      MCP_HTTP_TOKEN="${SMOKE_TOK}" \
      "$TMP_DIR/bin/mcp-nginx-proxy-manager" doctor --offline >/dev/null
    NPM_URL="http://127.0.0.1:81" \
      NPM_EMAIL="smoke@example.com" \
      NPM_PASSWORD="${SMOKE_PW}" \
      MCP_HTTP_TOKEN="${SMOKE_TOK}" \
      "$TMP_DIR/bin/mcp-nginx-proxy-manager" serve --http --check >/dev/null
    cat <<\STDIO_EOF > "$TMP_DIR/stdio-smoke.cjs"
const { spawn } = require("node:child_process");
const bin = process.env.SMOKE_BIN;
const cwd = process.env.SMOKE_CWD;
const child = spawn(bin, ["serve", "--stdio"], {
  cwd,
  env: {
    PATH: process.env.PATH,
    HOME: cwd,
    NPM_URL: process.env.NPM_URL,
    NPM_EMAIL: process.env.NPM_EMAIL,
    NPM_PASSWORD: process.env.NPM_PASSWORD,
    NPM_OFFLINE: "true",
  },
  stdio: ["pipe", "pipe", "pipe"],
});
let buf = "";
let stderr = "";
let initOk = false;
let toolsOk = false;
const timer = setTimeout(() => {
  child.kill("SIGKILL");
  console.error("STDIO smoke timed out. stderr:", stderr);
  process.exit(1);
}, 10000);
child.on("error", (err) => {
  clearTimeout(timer);
  console.error("STDIO smoke spawn error:", err);
  process.exit(1);
});
child.stderr.on("data", (chunk) => {
  stderr += chunk.toString("utf8");
});
child.stdout.on("data", (chunk) => {
  buf += chunk.toString("utf8");
  const lines = buf.split("\n");
  buf = lines.pop() || "";
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let msg;
    try {
      msg = JSON.parse(trimmed);
    } catch (err) {
      clearTimeout(timer);
      child.kill("SIGKILL");
      console.error("Non-JSON stdout from stdio server:", trimmed, err);
      process.exit(1);
    }
    if (
      msg.id === 1 &&
      msg.result &&
      msg.result.serverInfo &&
      msg.result.serverInfo.name === "@sinfallas/mcp-nginx-proxy-manager"
    ) {
      initOk = true;
      child.stdin.write(
        JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n"
      );
      child.stdin.write(
        JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }) + "\n"
      );
    } else if (
      msg.id === 2 &&
      msg.result &&
      Array.isArray(msg.result.tools) &&
      msg.result.tools.length === 25
    ) {
      toolsOk = true;
      child.stdin.end();
      child.kill("SIGTERM");
    }
  }
});
child.on("exit", (code, signal) => {
  clearTimeout(timer);
  if (!initOk || !toolsOk || code !== 0 || signal !== null) {
    console.error("STDIO smoke failed:", { initOk, toolsOk, code, signal, stderr });
    process.exit(1);
  }
  console.log("PROD_STDIO_SMOKE_OK (initialize + tools/list=25, clean SIGTERM exit=0)");
});
child.stdin.write(
  JSON.stringify({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: {
      protocolVersion: "2024-11-05",
      capabilities: {},
      clientInfo: { name: "prod-pack-smoke", version: "1.0.0" },
    },
  }) + "\n"
);
STDIO_EOF
    SMOKE_BIN="$TMP_DIR/bin/mcp-nginx-proxy-manager" \
      SMOKE_CWD="$TMP_DIR" \
      NPM_URL="http://127.0.0.1:81" \
      NPM_EMAIL="smoke@example.com" \
      NPM_PASSWORD="${SMOKE_PW}" \
      node "$TMP_DIR/stdio-smoke.cjs"
  '
}

run_docker_smoke() (
  local img ctr uid status i smoke_pw smoke_tok exit_code
  img="mcp-npm-smoke:$$"
  ctr="mcp-npm-smoke-ctr-$$"
  smoke_pw="$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  smoke_tok="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  cleanup_smoke() {
    docker rm -f "${ctr}" >/dev/null 2>&1 || true
    docker rmi -f "${img}" >/dev/null 2>&1 || true
  }
  trap cleanup_smoke EXIT

  echo "▶ [QA-11X] Building runtime Dockerfile (${img})..."
  docker build -q -t "${img}" "${REPO_ROOT}" >/dev/null

  uid="$(docker run --rm --restart=no --network none --entrypoint id "${img}" -u)"
  if [[ "${uid}" == "0" ]]; then
    echo "ERROR: Built image runs as UID 0 (root)." >&2
    exit 1
  fi
  echo "▶ [QA-11X] Verified non-root runtime UID=${uid}."

  NPM_PASSWORD="${smoke_pw}" MCP_HTTP_TOKEN="${smoke_tok}" \
    docker run -d --restart=no --network none \
      --name "${ctr}" \
      --read-only \
      --tmpfs /tmp:rw,noexec,nosuid,nodev,size=64m \
      --tmpfs /app/output:rw,noexec,nosuid,nodev,size=32m \
      --security-opt=no-new-privileges:true --cap-drop=ALL \
      --health-interval=2s --health-start-period=1s --health-timeout=3s --health-retries=10 \
      -e "NPM_URL=http://127.0.0.1:81" \
      -e "NPM_EMAIL=smoke@example.com" \
      -e NPM_PASSWORD \
      -e MCP_HTTP_TOKEN \
      -e "MCP_HTTP_HOST=0.0.0.0" \
      -e "MCP_HTTP_PORT=3100" \
      -e "MCP_HTTP_ALLOWED_CIDRS=127.0.0.0/8,172.16.0.0/12,10.0.0.0/8,::1/128" \
      "${img}" serve --http >/dev/null

  status="starting"
  for i in $(seq 1 20); do
    status="$(docker inspect --format '{{.State.Health.Status}}' "${ctr}" 2>/dev/null || echo "missing")"
    if [[ "${status}" == "healthy" ]]; then
      break
    fi
    sleep 1
  done
  if [[ "${status}" != "healthy" ]]; then
    echo "ERROR: Container HEALTHCHECK did not reach healthy (status=${status}, attempt=${i})." >&2
    docker logs "${ctr}" >&2 || true
    exit 1
  fi

  SMOKE_TOK="${smoke_tok}" docker exec -e SMOKE_TOK "${ctr}" node -e '
    (async () => {
      const h = await fetch("http://127.0.0.1:3100/healthz");
      if (h.status !== 200) throw new Error("Expected 200 /healthz, got " + h.status);
      const unauth = await fetch("http://127.0.0.1:3100/mcp", { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
      if (unauth.status !== 401) throw new Error("Expected 401 /mcp, got " + unauth.status);
      const metricsViewer = await fetch("http://127.0.0.1:3100/metrics", { headers: { authorization: "Bearer " + process.env.SMOKE_TOK } });
      if (metricsViewer.status !== 403) throw new Error("Expected 403 /metrics for default viewer static token, got " + metricsViewer.status);
    })().catch((e) => { console.error(e); process.exit(1); });
  '

  docker stop -t 5 "${ctr}" >/dev/null
  exit_code="$(docker inspect --format '{{.State.ExitCode}}' "${ctr}")"
  if [[ "${exit_code}" != "0" ]]; then
    echo "ERROR: Expected clean SIGTERM exit code 0, got ${exit_code}." >&2
    docker logs "${ctr}" >&2 || true
    exit 1
  fi
  echo "✅ [QA-11X] Docker runtime smoke test PASSED (non-root UID=${uid}, HEALTHCHECK healthy, 401/403 enforced, clean SIGTERM exit=${exit_code})."
)

CMD="${1:-all}"
case "${CMD}" in
  lock) run_qa_net pnpm install --ignore-scripts ;;
  install) run_qa_net pnpm install --frozen-lockfile --ignore-scripts ;;
  build) run_qa_offline pnpm run build ;;
  typecheck) run_qa_offline pnpm run typecheck ;;
  lint)
    run_qa_offline sh -c "pnpm run typecheck && pnpm run lint && pnpm run format:check"
    bash "${REPO_ROOT}/scripts/verificar-secretos.sh"
    ;;
  format) run_qa_offline pnpm run format:check ;;
  format-write | format:write) run_qa_offline pnpm run format ;;
  unit) run_qa_offline pnpm run test:unit ;;
  chaos) run_qa_offline sh -c "pnpm run build && pnpm exec vitest run tests/integration/chaosFaults.test.ts" ;;
  bats) run_bats ;;
  mutation)
    run_qa_offline sh -c 'if ! command -v ps >/dev/null 2>&1; then mkdir -p /tmp/bin && printf "%s\n" "#!/bin/sh" "ppid=\"\"; while [ \$# -gt 0 ]; do if [ \"\$1\" = \"--ppid\" ] && [ -n \"\$2\" ]; then ppid=\"\$2\"; shift 2; continue; fi; shift; done" "[ -z \"\$ppid\" ] && exit 1; found=0" "for f in /proc/[0-9]*/stat; do [ -r \"\$f\" ] || continue; line=\$(cat \"\$f\" 2>/dev/null) || continue; rest=\${line##*) }; set -- \$rest; if [ \"\$2\" = \"\$ppid\" ]; then pid=\${f#/proc/}; echo \"\${pid%/stat}\"; found=1; fi; done" "[ \"\$found\" -eq 1 ] && exit 0 || exit 1" > /tmp/bin/ps && chmod +x /tmp/bin/ps && export PATH="/tmp/bin:$PATH"; fi && pnpm run test:mutation'
    ;;
  audit)
    run_qa_net pnpm audit --prod --audit-level=high
    ;;
  security)
    run_qa_net pnpm audit --prod --audit-level=high
    bash "${REPO_ROOT}/scripts/verificar-secretos.sh"
    bash "${REPO_ROOT}/scripts/auditar-infra.sh"
    ;;
  pack) run_pack ;;
  docker-smoke) run_docker_smoke ;;
  integration) bash "${REPO_ROOT}/scripts/test-live-npm-docker.sh" ;;
  clean) bash "${REPO_ROOT}/scripts/limpieza.sh" ;;
  all)
    run_qa_offline sh -c "pnpm run typecheck && pnpm run lint && pnpm run format:check && pnpm run test:unit && pnpm exec vitest run tests/integration/chaosFaults.test.ts"
    bash "${REPO_ROOT}/scripts/verificar-secretos.sh"
    run_bats
    run_pack
    ;;
  -h | --help)
    echo "Usage: ./scripts/qa.sh [lock|install|build|typecheck|lint|format|format-write|unit|chaos|bats|mutation|audit|security|pack|docker-smoke|integration|clean|all]"
    ;;
  *)
    echo "ERROR: Unknown target '${CMD}'" >&2
    exit 2
    ;;
esac
