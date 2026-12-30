#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# Rule-Zero non-root offline Graphify AST knowledge graph generator (QA-11X v3.27).

LC_ALL=C
set -euo pipefail

if [[ "${EUID}" -eq 0 ]] && [ ! -f /.dockerenv ]; then
  echo "ERROR: Do not run this script as root on the host." >&2
  exit 1
fi

FORCE_ALL=false
while [[ $# -gt 0 ]]; do
  case "$1" in
    --all | --force)
      FORCE_ALL=true
      shift
      ;;
    -h | --help)
      echo "Usage: ./scripts/actualizar-grafos-graphify.sh [--all|--force]"
      echo "Builds/refreshes graphify-out/graph.json and GRAPH_REPORT.md in non-root offline Docker."
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option '$1'." >&2
      exit 2
      ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="${MCP_NPM_REPO_ROOT:-$(cd "${SCRIPT_DIR}/.." && pwd)}"
GRAPHIFY_IMAGE="sinfallas/remote-graphify@sha256:25519c837d7a772de97928565ea9765ad3b87230a7c2d5160dc3f87e6065692c"
QA_UID="$(id -u)"
QA_GID="$(id -g)"
GRAPH_JSON="${REPO_ROOT}/graphify-out/graph.json"

if [[ "${FORCE_ALL}" == "false" ]] && [[ -f "${GRAPH_JSON}" ]]; then
  watch_dirs=()
  for rel_dir in src tests scripts; do
    if [[ -d "${REPO_ROOT}/${rel_dir}" ]]; then
      watch_dirs+=("${REPO_ROOT}/${rel_dir}")
    fi
  done

  newer_count=0
  if [[ "${#watch_dirs[@]}" -gt 0 ]]; then
    dir_newer="$(find "${watch_dirs[@]}" \( -type d -o -type f \) -newer "${GRAPH_JSON}" 2>/dev/null | wc -l | tr -d ' ')"
    newer_count=$((newer_count + dir_newer))
  fi

  shopt -s nullglob
  cfg_files=(
    "${REPO_ROOT}/package.json"
    "${REPO_ROOT}"/tsconfig*.json
    "${REPO_ROOT}"/vitest*.ts
    "${REPO_ROOT}/eslint.config.mjs"
  )
  shopt -u nullglob
  if [[ "${#cfg_files[@]}" -gt 0 ]]; then
    for cfg_file in "${cfg_files[@]}"; do
      if [[ -f "${cfg_file}" && "${cfg_file}" -nt "${GRAPH_JSON}" ]]; then
        newer_count=$((newer_count + 1))
      fi
    done
  fi

  if [[ "${newer_count}" == "0" ]]; then
    echo "✅ [Graphify] graphify-out/graph.json is up to date (0 newer source/test/script/config entries)."
    exit 0
  fi
fi

echo "▶ [Graphify] Extracting AST graph in non-root offline Docker..."
docker run --rm --restart=no --network none \
  --cap-drop=ALL --security-opt=no-new-privileges:true \
  -u "${QA_UID}:${QA_GID}" \
  -e HOME=/tmp -e OLLAMA_BASE_URL="" \
  -v "${REPO_ROOT}:/app" -w /app \
  "${GRAPHIFY_IMAGE}" \
  sh -c "graphify extract . --code-only --allow-dedup-shrink && graphify cluster-only . && rm -rf graphify-out/cache graphify-out/20* graphify-out/.graphify_* graphify-out/.cloud-cta-shown"

if [[ ! -f "${GRAPH_JSON}" ]]; then
  echo "ERROR: graphify-out/graph.json was not generated." >&2
  exit 1
fi

echo "✅ [Graphify] AST graph refreshed at graphify-out/graph.json."
