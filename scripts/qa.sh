#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# Rule-Zero non-root ephemeral Docker QA runner (works without host make).

LC_ALL=C
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
NODE_IMAGE="sinfallas/base-node-ionic:26@sha256:6f47c02a88b79e8123ee461b2098fedc553ab253df81e13f9bb9a21e5a6b2a77"
QA_UID="$(id -u)"
QA_GID="$(id -g)"

run_qa_offline() {
  QA_UID="${QA_UID}" QA_GID="${QA_GID}" docker compose -f "${REPO_ROOT}/docker-compose.qa.yml" \
    run --rm -T qa-runner "$@"
}

run_qa_net() {
  docker run --rm --restart=no \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    -u "${QA_UID}:${QA_GID}" \
    -e HOME=/tmp -e NPM_CONFIG_CACHE=/tmp/.npm -e PNPM_HOME=/tmp/.pnpm \
    -e pnpm_config_store_dir=/tmp/.pnpm-store -e pnpm_config_manage_package_manager_versions=false \
    -e NODE_OPTIONS="--max-old-space-size=4096" \
    -v "${REPO_ROOT}:/app" -w /app \
    "${NODE_IMAGE}" "$@"
}

run_pack() {
  run_qa_offline sh -c '
    pnpm run build &&
    pnpm pack --dry-run &&
    TMP_DIR=$(mktemp -d /tmp/mcp-npm-smoke.XXXXXX) &&
    trap "rm -rf $TMP_DIR" EXIT &&
    TGZ=$(pnpm pack --pack-destination "$TMP_DIR" | tail -n 1) &&
    mkdir -p "$TMP_DIR/extract" &&
    tar -xzf "$TGZ" -C "$TMP_DIR/extract" &&
    test -f "$TMP_DIR/extract/package/dist/cli.js" &&
    test -f "$TMP_DIR/extract/package/README.md" &&
    node -e "const fs=require(\"node:fs\"),path=require(\"node:path\"),pkg=JSON.parse(fs.readFileSync(\"/app/package.json\",\"utf8\")),out=\"$TMP_DIR/extract/package/node_modules\";fs.mkdirSync(out,{recursive:true});for(const dep of Object.keys(pkg.dependencies||{})){const src=fs.realpathSync(path.join(\"/app/node_modules\",dep)),dst=path.join(out,dep);fs.mkdirSync(path.dirname(dst),{recursive:true});fs.symlinkSync(src,dst);}if(fs.existsSync(path.join(out,\"vitest\"))||fs.existsSync(path.join(out,\"typescript\")))process.exit(1);" &&
    "$TMP_DIR/extract/package/dist/cli.js" --version &&
    "$TMP_DIR/extract/package/dist/cli.js" --help >/dev/null
  '
}

CMD="${1:-all}"
case "${CMD}" in
  lock) run_qa_net pnpm install --ignore-scripts ;;
  install) run_qa_net pnpm install --frozen-lockfile --ignore-scripts ;;
  build) run_qa_offline pnpm run build ;;
  lint)
    run_qa_offline sh -c "pnpm run typecheck && pnpm run lint"
    bash "${REPO_ROOT}/scripts/verificar-secretos.sh"
    ;;
  format) run_qa_offline pnpm run format:check ;;
  format:write) run_qa_offline pnpm run format ;;
  unit) run_qa_offline pnpm run test:unit ;;
  mutation)
    run_qa_offline sh -c 'if ! command -v ps >/dev/null 2>&1; then mkdir -p /tmp/bin && printf "%s\n" "#!/bin/sh" "ppid=\"\"; while [ \$# -gt 0 ]; do if [ \"\$1\" = \"--ppid\" ] && [ -n \"\$2\" ]; then ppid=\"\$2\"; shift 2; continue; fi; shift; done" "[ -z \"\$ppid\" ] && exit 1; found=0" "for f in /proc/[0-9]*/stat; do [ -r \"\$f\" ] || continue; line=\$(cat \"\$f\" 2>/dev/null) || continue; rest=\${line##*) }; set -- \$rest; if [ \"\$2\" = \"\$ppid\" ]; then pid=\${f#/proc/}; echo \"\${pid%/stat}\"; found=1; fi; done" "[ \"\$found\" -eq 1 ] && exit 0 || exit 1" > /tmp/bin/ps && chmod +x /tmp/bin/ps && export PATH="/tmp/bin:$PATH"; fi && pnpm run test:mutation'
    ;;
  security)
    run_qa_net pnpm audit --prod --audit-level=high
    bash "${REPO_ROOT}/scripts/verificar-secretos.sh"
    bash "${REPO_ROOT}/scripts/auditar-infra.sh"
    ;;
  pack) run_pack ;;
  all)
    run_qa_offline sh -c "pnpm run typecheck && pnpm run lint && pnpm run format:check && pnpm run test:unit"
    bash "${REPO_ROOT}/scripts/verificar-secretos.sh"
    run_pack
    ;;
  -h | --help)
    echo "Usage: ./scripts/qa.sh [lock|install|build|lint|format|format:write|unit|mutation|security|pack|all]"
    ;;
  *)
    echo "ERROR: Unknown target '${CMD}'" >&2
    exit 2
    ;;
esac
