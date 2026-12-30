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
REPO_ROOT="${MCP_NPM_REPO_ROOT:-$(cd "${SCRIPT_DIR}/.." && pwd)}"
NODE_IMAGE="sinfallas/base-node-ionic:26@sha256:6f47c02a88b79e8123ee461b2098fedc553ab253df81e13f9bb9a21e5a6b2a77"
MCP_PUBLISHER_VERSION="v1.8.16"
MCP_PUBLISHER_SHA256_AMD64="6e2f799550cf843c6fd3350498d56cc49be3dc0af1e6237eb0e6435c7a9d5c05"
MCP_PUBLISHER_SHA256_ARM64="5a967e51a24389b496f65e02fc9ce6bb187763c1de59e37a8f3018323e295a6a"
QA_UID="$(id -u)"
QA_GID="$(id -g)"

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

MCP_PUB_URL=""
MCP_PUB_SHA=""

load_local_env_securely() {
  local env_file mode_oct raw_line line key val first_ch last_ch had_npm_token had_gh_token
  env_file="${REPO_ROOT}/.env"
  if [[ -L "${env_file}" ]]; then
    echo "ERROR: '${env_file}' must not be a symlink (SEG-01)." >&2
    exit 1
  fi
  if [[ ! -f "${env_file}" ]]; then
    return 0
  fi
  mode_oct="$(stat -c '%a' "${env_file}" 2>/dev/null || stat -f '%Lp' "${env_file}" 2>/dev/null || echo "")"
  if [[ -z "${mode_oct}" ]] || [[ ! "${mode_oct}" =~ ^[0-7]+$ ]] || (( (8#${mode_oct} & 8#077) != 0 )); then
    echo "ERROR: '${env_file}' has unsafe permissions (${mode_oct:-unknown}); chmod 0600 required before loading (SEG-01)." >&2
    exit 1
  fi
  if [[ "${DRY_RUN}" == "true" ]]; then
    return 0
  fi
  had_npm_token=false
  had_gh_token=false
  if [[ -n "${NPM_TOKEN:-}" ]]; then
    had_npm_token=true
  fi
  if [[ -n "${MCP_GITHUB_TOKEN:-}" ]]; then
    had_gh_token=true
  fi
  while IFS= read -r raw_line || [[ -n "${raw_line}" ]]; do
    line="${raw_line%$'\r'}"
    line="${line#"${line%%[![:space:]]*}"}"
    if [[ -z "${line}" || "${line}" == \#* ]]; then
      continue
    fi
    if [[ "${line}" == export[[:space:]]* ]]; then
      line="${line#export}"
      line="${line#"${line%%[![:space:]]*}"}"
    fi
    if [[ "${line}" != *=* ]]; then
      continue
    fi
    key="${line%%=*}"
    val="${line#*=}"
    key="${key%"${key##*[![:space:]]}"}"
    val="${val#"${val%%[![:space:]]*}"}"
    val="${val%"${val##*[![:space:]]}"}"
    if [[ "${#val}" -ge 2 ]]; then
      first_ch="${val:0:1}"
      last_ch="${val:$(( ${#val} - 1 )):1}"
      if [[ "${first_ch}" == '"' && "${last_ch}" == '"' ]] || [[ "${first_ch}" == "'" && "${last_ch}" == "'" ]]; then
        val="${val:1:${#val}-2}"
      fi
    fi
    case "${key}" in
      NPM_TOKEN)
        if [[ "${had_npm_token}" == "false" ]]; then
          NPM_TOKEN="${val}"
        fi
        ;;
      MCP_GITHUB_TOKEN)
        if [[ "${had_gh_token}" == "false" ]]; then
          MCP_GITHUB_TOKEN="${val}"
        fi
        ;;
      *) ;;
    esac
  done < "${env_file}"
}

resolve_mcp_publisher_artifact() {
  local arch
  arch="$(uname -m)"
  case "${arch}" in
    x86_64 | amd64)
      MCP_PUB_URL="https://github.com/modelcontextprotocol/registry/releases/download/${MCP_PUBLISHER_VERSION}/mcp-publisher_linux_amd64.tar.gz"
      MCP_PUB_SHA="${MCP_PUBLISHER_SHA256_AMD64}"
      ;;
    aarch64 | arm64)
      MCP_PUB_URL="https://github.com/modelcontextprotocol/registry/releases/download/${MCP_PUBLISHER_VERSION}/mcp-publisher_linux_arm64.tar.gz"
      MCP_PUB_SHA="${MCP_PUBLISHER_SHA256_ARM64}"
      ;;
    *)
      echo "ERROR: Unsupported architecture '${arch}'." >&2
      exit 1
      ;;
  esac
}

prevalidate_publish_requirements() {
  if [[ "${PUBLISH_REGISTRY}" == "true" ]]; then
    resolve_mcp_publisher_artifact
  fi
  if [[ "${DRY_RUN}" == "true" ]]; then
    return 0
  fi
  if [[ "${REGISTRY_ONLY}" != "true" && -z "${NPM_TOKEN:-}" ]]; then
    echo "ERROR: NPM_TOKEN is required in .env (0600) or environment for 100% local Docker npm publish." >&2
    exit 4
  fi
  if [[ "${PUBLISH_REGISTRY}" == "true" && -z "${MCP_GITHUB_TOKEN:-}" ]]; then
    echo "ERROR: MCP_GITHUB_TOKEN (GitHub Classic PAT with read:org) is required for local MCP Registry publish." >&2
    exit 4
  fi
}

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
        ["server.json name", srv.name, pkg.mcpName],
        ["server.json version", srv.version, pkg.version],
        ["server.json packages[0].identifier", srv.packages?.[0]?.identifier, pkg.name],
        ["server.json packages[0].version", srv.packages?.[0]?.version, pkg.version],
        ["calm version", calm.metadata?.[0]?.["qa-11x"]?.version, pkg.version],
        ["dist/cli.js --version", cliVer, pkg.version],
      ];
      for (const [label, actual, expected] of checks) {
        if (!expected || actual !== expected) {
          console.error(`Manifest mismatch in ${label}: expected ${expected}, got ${actual}`);
          process.exit(1);
        }
      }
      console.log(`Manifest parity OK for ${pkg.name}@${pkg.version}`);
    '
}

publish_npm() {
  if [[ "${DRY_RUN}" == "true" ]]; then
    "${REPO_ROOT}/scripts/qa.sh" pack
    return 0
  fi
  if [[ -z "${NPM_TOKEN:-}" ]]; then
    echo "ERROR: NPM_TOKEN is required in .env (0600) or environment for 100% local Docker npm publish." >&2
    exit 4
  fi
  NODE_AUTH_TOKEN="${NPM_TOKEN}" docker run --rm --restart=no \
    --security-opt=no-new-privileges:true --cap-drop=ALL \
    -u "${QA_UID}:${QA_GID}" \
    -e HOME=/tmp -e NPM_CONFIG_CACHE=/tmp/.npm -e PNPM_HOME=/tmp/.pnpm \
    -e pnpm_config_store_dir=/tmp/.pnpm-store -e pnpm_config_manage_package_manager_versions=false \
    -e NODE_AUTH_TOKEN \
    -v "${REPO_ROOT}:/app:ro" -w /app "${NODE_IMAGE}" \
    bash -euo pipefail -c '
      umask 077
      trap "rm -f /tmp/.npmrc" EXIT
      printf "//registry.npmjs.org/:_authToken=%s\nregistry=https://registry.npmjs.org/\n" "${NODE_AUTH_TOKEN}" > /tmp/.npmrc
      chmod 600 /tmp/.npmrc
      export NPM_CONFIG_USERCONFIG=/tmp/.npmrc
      export npm_config_userconfig=/tmp/.npmrc
      pnpm publish --access public --no-git-checks --ignore-scripts
    '
}

publish_mcp_registry() {
  local mode
  if [[ -z "${MCP_PUB_URL}" || -z "${MCP_PUB_SHA}" ]]; then
    resolve_mcp_publisher_artifact
  fi
  mode="publish"
  if [[ "${DRY_RUN}" == "true" ]]; then
    mode="validate"
  fi
  if [[ "${mode}" == "publish" ]]; then
    if [[ -z "${MCP_GITHUB_TOKEN:-}" ]]; then
      echo "ERROR: MCP_GITHUB_TOKEN (GitHub Classic PAT with read:org) is required for local MCP Registry publish." >&2
      exit 4
    fi
    MCP_GITHUB_TOKEN="${MCP_GITHUB_TOKEN}" docker run --rm --restart=no \
      --security-opt=no-new-privileges:true --cap-drop=ALL \
      -u "${QA_UID}:${QA_GID}" \
      -e HOME=/tmp -e MCP_PUB_URL="${MCP_PUB_URL}" -e MCP_PUB_SHA="${MCP_PUB_SHA}" \
      -e MCP_GITHUB_TOKEN \
      -v "${REPO_ROOT}:/app:ro" -w /app "${NODE_IMAGE}" \
      sh -c 'set -eu; set +x; umask 077; curl --proto '\''=https'\'' --proto-redir '\''=https'\'' --tlsv1.2 --max-time 60 -fsSL "$MCP_PUB_URL" -o /tmp/m.tgz; printf "%s  /tmp/m.tgz\n" "$MCP_PUB_SHA" | sha256sum -c - >/dev/null; tar -xzf /tmp/m.tgz -C /tmp mcp-publisher; /tmp/mcp-publisher validate /app/server.json; /tmp/mcp-publisher login github --token "$MCP_GITHUB_TOKEN" && /tmp/mcp-publisher publish /app/server.json'
  else
    docker run --rm --restart=no \
      --security-opt=no-new-privileges:true --cap-drop=ALL \
      -u "${QA_UID}:${QA_GID}" \
      -e HOME=/tmp -e MCP_PUB_URL="${MCP_PUB_URL}" -e MCP_PUB_SHA="${MCP_PUB_SHA}" \
      -v "${REPO_ROOT}:/app:ro" -w /app "${NODE_IMAGE}" \
      sh -c 'set -eu; set +x; umask 077; curl --proto '\''=https'\'' --proto-redir '\''=https'\'' --tlsv1.2 --max-time 60 -fsSL "$MCP_PUB_URL" -o /tmp/m.tgz; printf "%s  /tmp/m.tgz\n" "$MCP_PUB_SHA" | sha256sum -c - >/dev/null; tar -xzf /tmp/m.tgz -C /tmp mcp-publisher; /tmp/mcp-publisher validate /app/server.json'
  fi
}

load_local_env_securely
prevalidate_publish_requirements
"${REPO_ROOT}/scripts/qa.sh" build
verify_manifest_parity

if [[ "${REGISTRY_ONLY}" != "true" ]]; then
  publish_npm
fi
if [[ "${PUBLISH_REGISTRY}" == "true" ]]; then
  publish_mcp_registry
fi
