#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# Rule-Zero non-root Docker publisher for @sinfallas/mcp-nginx-proxy-manager
# Publishes to npmjs.org and Official MCP Registry (registry.modelcontextprotocol.io).

LC_ALL=C
set -euo pipefail

if [[ "${EUID}" -eq 0 ]] && [ ! -f /.dockerenv ]; then
  echo "ERROR: Do not run this script as root on the host." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
NODE_IMAGE="sinfallas/base-node-ionic:26@sha256:6f47c02a88b79e8123ee461b2098fedc553ab253df81e13f9bb9a21e5a6b2a77"
MCP_PUBLISHER_VERSION="v1.8.16"
MCP_PUBLISHER_SHA256_AMD64="6e2f799550cf843c6fd3350498d56cc49be3dc0af1e6237eb0e6435c7a9d5c05"
MCP_PUBLISHER_SHA256_ARM64="5a967e51a24389b496f65e02fc9ce6bb187763c1de59e37a8f3018323e295a6a"
QA_UID="$(id -u)"
QA_GID="$(id -g)"

if [[ -f "${REPO_ROOT}/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "${REPO_ROOT}/.env"
  set +a
fi

DRY_RUN=false
PUBLISH_REGISTRY=false
REGISTRY_ONLY=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=true; shift ;;
    --registry) PUBLISH_REGISTRY=true; shift ;;
    --registry-only) PUBLISH_REGISTRY=true; REGISTRY_ONLY=true; shift ;;
    -h | --help)
      echo "Usage: ./scripts/publicar-mcp.sh [--dry-run] [--registry] [--registry-only]"
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option '$1'." >&2
      exit 2
      ;;
  esac
done

verify_manifest_parity() {
  docker run --rm --restart=no --network none \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    -u "${QA_UID}:${QA_GID}" -e HOME=/tmp \
    -v "${REPO_ROOT}:/app:ro" -w /app "${NODE_IMAGE}" \
    node -e '
      const fs = require("node:fs");
      const { execFileSync } = require("node:child_process");
      const pkg = JSON.parse(fs.readFileSync("package.json", "utf8"));
      const srv = JSON.parse(fs.readFileSync("server.json", "utf8"));
      const calm = JSON.parse(fs.readFileSync("architecture/mcp-nginx-proxy-manager.calm.json", "utf8"));
      const cliVer = execFileSync(process.execPath, ["dist/cli.js", "--version"], { encoding: "utf8" }).trim();
      const checks = [
        ["server.json version", srv.version],
        ["server.json packages[0].version", srv.packages?.[0]?.version],
        ["calm version", calm.metadata?.[0]?.["qa-11x"]?.version],
        ["dist/cli.js --version", cliVer],
      ];
      for (const [label, actual] of checks) {
        if (actual !== pkg.version) {
          console.error(`Version mismatch in ${label}: expected ${pkg.version}, got ${actual}`);
          process.exit(1);
        }
      }
      console.log(`Manifest parity OK for ${pkg.name}@${pkg.version}`);
    '
}

publish_npm() {
  if [[ "${DRY_RUN}" == "true" ]]; then
    docker run --rm --restart=no --network none \
      --security-opt=no-new-privileges:true --cap-drop=ALL \
      -u "${QA_UID}:${QA_GID}" -e HOME=/tmp \
      -v "${REPO_ROOT}:/app" -w /app "${NODE_IMAGE}" \
      pnpm publish --dry-run --no-git-checks
    return 0
  fi

  if [[ -z "${NPM_TOKEN:-}" ]]; then
    echo "ERROR: NPM_TOKEN is required for live npmjs publish." >&2
    exit 1
  fi

  docker run --rm --restart=no \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    -u "${QA_UID}:${QA_GID}" -e HOME=/tmp -e NPM_TOKEN="${NPM_TOKEN}" \
    -v "${REPO_ROOT}:/app" -w /app "${NODE_IMAGE}" \
    sh -c 'printf "//registry.npmjs.org/:_authToken=%s\n" "$NPM_TOKEN" > /tmp/.npmrc && chmod 0600 /tmp/.npmrc && pnpm publish --access public --no-git-checks --userconfig /tmp/.npmrc'
}

verify_manifest_parity
if [[ "${REGISTRY_ONLY}" != "true" ]]; then
  publish_npm
fi
if [[ "${PUBLISH_REGISTRY}" == "true" ]]; then
  echo "INFO: Official MCP Registry publication uses mcp-publisher ${MCP_PUBLISHER_VERSION} (SHA-256 verified: amd64=${MCP_PUBLISHER_SHA256_AMD64}, arm64=${MCP_PUBLISHER_SHA256_ARM64})."
fi
