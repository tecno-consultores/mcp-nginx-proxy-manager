#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-039: Real BATS test suite covering all 7 shell scripts in scripts/.

REPO_ROOT="/app"

@test "REQ-039 all 7 scripts exist, are executable, and enforce strict bash mode" {
  for script in \
    qa.sh \
    verificar-secretos.sh \
    auditar-infra.sh \
    limpieza.sh \
    publicar-mcp.sh \
    test-live-npm-docker.sh \
    actualizar-grafos-graphify.sh; do
    [ -f "${REPO_ROOT}/scripts/${script}" ]
    [ -x "${REPO_ROOT}/scripts/${script}" ]
    grep -q "set -euo pipefail" "${REPO_ROOT}/scripts/${script}"
  done
}

@test "REQ-039 all 7 scripts support --help cleanly with exit 0" {
  for script in \
    qa.sh \
    verificar-secretos.sh \
    auditar-infra.sh \
    limpieza.sh \
    publicar-mcp.sh \
    test-live-npm-docker.sh \
    actualizar-grafos-graphify.sh; do
    run "${REPO_ROOT}/scripts/${script}" --help
    [ "$status" -eq 0 ]
    [[ "$output" == *"Usage:"* ]]
  done
}

@test "REQ-039 all 7 scripts reject unknown flags fail-closed" {
  for script in \
    qa.sh \
    verificar-secretos.sh \
    auditar-infra.sh \
    limpieza.sh \
    publicar-mcp.sh \
    test-live-npm-docker.sh \
    actualizar-grafos-graphify.sh; do
    run "${REPO_ROOT}/scripts/${script}" --nonexistent-flag-xyz
    [ "$status" -ne 0 ]
  done
}

@test "REQ-039 limpieza.sh removes L1 caches while preserving dist/ and reports/, and honors --deep / --include-reports" {
  local tmp_repo
  tmp_repo="$(mktemp -d)"
  mkdir -p "${tmp_repo}/.stryker-tmp" "${tmp_repo}/dist" "${tmp_repo}/reports" "${tmp_repo}/coverage"
  touch "${tmp_repo}/pkg.tgz" "${tmp_repo}/dist/cli.js" "${tmp_repo}/reports/sarif.json"

  run env MCP_NPM_REPO_ROOT="${tmp_repo}" "${REPO_ROOT}/scripts/limpieza.sh"
  [ "$status" -eq 0 ]
  [ ! -e "${tmp_repo}/.stryker-tmp" ]
  [ ! -e "${tmp_repo}/pkg.tgz" ]
  [ -f "${tmp_repo}/dist/cli.js" ]
  [ -f "${tmp_repo}/reports/sarif.json" ]

  run env MCP_NPM_REPO_ROOT="${tmp_repo}" "${REPO_ROOT}/scripts/limpieza.sh" --deep --include-reports
  [ "$status" -eq 0 ]
  [ ! -e "${tmp_repo}/dist" ]
  [ ! -e "${tmp_repo}/reports" ]
  [ ! -e "${tmp_repo}/coverage" ]
  rm -rf "${tmp_repo}"
}

@test "REQ-039 verificar-secretos.sh fails closed on 0644 .env file (SEG-01)" {
  local tmp_repo
  tmp_repo="$(mktemp -d)"
  printf "NPM_PASSWORD=dummy\n" > "${tmp_repo}/.env"
  chmod 0644 "${tmp_repo}/.env"

  run env MCP_NPM_REPO_ROOT="${tmp_repo}" "${REPO_ROOT}/scripts/verificar-secretos.sh"
  [ "$status" -eq 1 ]
  [[ "$output" == *"chmod 0600 required"* ]]
  rm -rf "${tmp_repo}"
}

@test "REQ-039 publicar-mcp.sh fails closed on 0644 .env file before sourcing (SEG-01)" {
  local tmp_repo
  tmp_repo="$(mktemp -d)"
  printf "NPM_TOKEN=dummy\n" > "${tmp_repo}/.env"
  chmod 0644 "${tmp_repo}/.env"

  run env MCP_NPM_REPO_ROOT="${tmp_repo}" "${REPO_ROOT}/scripts/publicar-mcp.sh" --dry-run
  [ "$status" -eq 1 ]
  [[ "$output" == *"chmod 0600 required"* ]]
  rm -rf "${tmp_repo}"
}

@test "REQ-039 actualizar-grafos-graphify.sh skips rebuild cleanly when graph.json is newer than src" {
  local tmp_repo
  tmp_repo="$(mktemp -d)"
  mkdir -p "${tmp_repo}/src" "${tmp_repo}/graphify-out"
  touch -d "2026-01-01 00:00:00" "${tmp_repo}/src/index.ts"
  printf '{"nodes":[],"edges":[]}\n' > "${tmp_repo}/graphify-out/graph.json"

  run env MCP_NPM_REPO_ROOT="${tmp_repo}" "${REPO_ROOT}/scripts/actualizar-grafos-graphify.sh"
  [ "$status" -eq 0 ]
  [[ "$output" == *"up to date"* ]]
  rm -rf "${tmp_repo}"
}
