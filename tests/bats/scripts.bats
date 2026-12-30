#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# REQ-039: Real offline BATS test suite covering all 7 shell scripts in scripts/.

REPO_ROOT="$(cd "${BATS_TEST_DIRNAME}/../.." && pwd)"

setup() {
  BATS_TMP_DIRS=()
}

teardown() {
  local d
  for d in ${BATS_TMP_DIRS[@]+"${BATS_TMP_DIRS[@]}"}; do
    if [[ -n "${d}" && -d "${d}" ]]; then
      rm -rf "${d}"
    fi
  done
}

register_tmp_dir() {
  local d
  d="$(mktemp -d)"
  BATS_TMP_DIRS+=("${d}")
  REPLY="${d}"
}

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
  register_tmp_dir
  local tmp_repo="${REPLY}"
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
}

@test "REQ-039 verificar-secretos.sh fails closed on 0644 .env file (SEG-01)" {
  register_tmp_dir
  local tmp_repo="${REPLY}"
  printf "NPM_PASSWORD=dummy\n" > "${tmp_repo}/.env"
  chmod 0644 "${tmp_repo}/.env"

  run env MCP_NPM_REPO_ROOT="${tmp_repo}" "${REPO_ROOT}/scripts/verificar-secretos.sh"
  [ "$status" -eq 1 ]
  [[ "$output" == *"chmod 0600 required"* ]]
}

@test "REQ-039 verificar-secretos.sh rejects git-tracked .env and .env symlinks fail-closed" {
  register_tmp_dir
  local tmp_git_repo="${REPLY}"
  printf "NPM_PASSWORD=dummy\n" > "${tmp_git_repo}/.env"
  chmod 0600 "${tmp_git_repo}/.env"

  if command -v git >/dev/null 2>&1; then
    git -C "${tmp_git_repo}" init -q
    git -C "${tmp_git_repo}" add -f .env
    run env MCP_NPM_REPO_ROOT="${tmp_git_repo}" "${REPO_ROOT}/scripts/verificar-secretos.sh"
  else
    register_tmp_dir
    local tmp_git_bin="${REPLY}"
    cat <<'EOF' > "${tmp_git_bin}/git"
#!/usr/bin/env bash
case "$*" in
  *rev-parse*) exit 0 ;;
  *ls-files*) printf '.env\n'; exit 0 ;;
  *) exit 0 ;;
esac
EOF
    chmod +x "${tmp_git_bin}/git"
    run env PATH="${tmp_git_bin}:${PATH}" MCP_NPM_REPO_ROOT="${tmp_git_repo}" "${REPO_ROOT}/scripts/verificar-secretos.sh"
  fi
  [ "$status" -eq 1 ]
  [[ "$output" == *"tracked in git"* ]]

  register_tmp_dir
  local tmp_link_repo="${REPLY}"
  printf "NPM_PASSWORD=dummy\n" > "${tmp_link_repo}/secret-target.txt"
  chmod 0600 "${tmp_link_repo}/secret-target.txt"
  ln -s "${tmp_link_repo}/secret-target.txt" "${tmp_link_repo}/.env"

  run env MCP_NPM_REPO_ROOT="${tmp_link_repo}" "${REPO_ROOT}/scripts/verificar-secretos.sh"
  [ "$status" -eq 1 ]
  [[ "$output" == *"must not be a symlink"* ]]
}

@test "REQ-039 publicar-mcp.sh fails closed on 0644 .env and .env symlink before parsing (SEG-01)" {
  register_tmp_dir
  local tmp_repo="${REPLY}"
  printf "NPM_TOKEN=dummy\n" > "${tmp_repo}/.env"
  chmod 0644 "${tmp_repo}/.env"

  run env MCP_NPM_REPO_ROOT="${tmp_repo}" "${REPO_ROOT}/scripts/publicar-mcp.sh" --dry-run
  [ "$status" -eq 1 ]
  [[ "$output" == *"chmod 0600 required"* ]]

  register_tmp_dir
  local tmp_link_repo="${REPLY}"
  printf "NPM_TOKEN=dummy\n" > "${tmp_link_repo}/real.env"
  chmod 0600 "${tmp_link_repo}/real.env"
  ln -s "${tmp_link_repo}/real.env" "${tmp_link_repo}/.env"

  run env MCP_NPM_REPO_ROOT="${tmp_link_repo}" "${REPO_ROOT}/scripts/publicar-mcp.sh" --dry-run
  [ "$status" -eq 1 ]
  [[ "$output" == *"must not be a symlink"* ]]
}

@test "REQ-039 publicar-mcp.sh rejects missing NPM_TOKEN with exit 4 and never leaks tokens in docker argv" {
  register_tmp_dir
  local tmp_repo="${REPLY}"
  register_tmp_dir
  local tmp_bin="${REPLY}"
  register_tmp_dir
  local tmp_logs="${REPLY}"

  mkdir -p "${tmp_repo}/scripts"
  cat <<'EOF' > "${tmp_repo}/scripts/qa.sh"
#!/usr/bin/env bash
exit 0
EOF
  chmod +x "${tmp_repo}/scripts/qa.sh"

  cat <<'EOF' > "${tmp_bin}/docker"
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${STUB_ARGV_LOG}"
printf 'NODE_AUTH_TOKEN=%s MCP_GITHUB_TOKEN=%s\n' "${NODE_AUTH_TOKEN:-}" "${MCP_GITHUB_TOKEN:-}" >> "${STUB_ENV_LOG}"
exit 0
EOF
  chmod +x "${tmp_bin}/docker"

  run env NPM_TOKEN="" MCP_GITHUB_TOKEN="" PATH="${tmp_bin}:${PATH}" \
    MCP_NPM_REPO_ROOT="${tmp_repo}" \
    STUB_ARGV_LOG="${tmp_logs}/missing.argv" \
    STUB_ENV_LOG="${tmp_logs}/missing.env" \
    "${REPO_ROOT}/scripts/publicar-mcp.sh"
  [ "$status" -eq 4 ]
  [[ "$output" == *"NPM_TOKEN is required"* ]]

  local fake_npm="dummy-publish-value-alpha-001"
  local fake_gh="dummy-publish-value-beta-002"
  run env NPM_TOKEN="${fake_npm}" MCP_GITHUB_TOKEN="${fake_gh}" PATH="${tmp_bin}:${PATH}" \
    MCP_NPM_REPO_ROOT="${tmp_repo}" \
    STUB_ARGV_LOG="${tmp_logs}/pub.argv" \
    STUB_ENV_LOG="${tmp_logs}/pub.env" \
    "${REPO_ROOT}/scripts/publicar-mcp.sh" --registry
  [ "$status" -eq 0 ]
  ! grep -qF "${fake_npm}" "${tmp_logs}/pub.argv"
  ! grep -qF "${fake_gh}" "${tmp_logs}/pub.argv"
  grep -qF -- "-e NODE_AUTH_TOKEN" "${tmp_logs}/pub.argv"
  grep -qF -- "-e MCP_GITHUB_TOKEN" "${tmp_logs}/pub.argv"
  grep -qF "NODE_AUTH_TOKEN=${fake_npm}" "${tmp_logs}/pub.env"
  grep -qF "MCP_GITHUB_TOKEN=${fake_gh}" "${tmp_logs}/pub.env"
}

@test "REQ-039 qa.sh rejects extra args with exit 2, exports QA_UID/QA_GID to stub docker, and unifies Makefile" {
  run "${REPO_ROOT}/scripts/qa.sh" build extra-arg
  [ "$status" -eq 2 ]

  register_tmp_dir
  local tmp_bin="${REPLY}"
  register_tmp_dir
  local tmp_logs="${REPLY}"
  cat <<'EOF' > "${tmp_bin}/docker"
#!/usr/bin/env bash
printf 'QA_UID=%s QA_GID=%s ARGS=%s\n' "${QA_UID:-}" "${QA_GID:-}" "$*" >> "${STUB_DOCKER_LOG}"
exit 0
EOF
  chmod +x "${tmp_bin}/docker"

  local expected_uid expected_gid
  expected_uid="$(id -u)"
  expected_gid="$(id -g)"

  for target in build typecheck format format-write unit chaos; do
    run env PATH="${tmp_bin}:${PATH}" STUB_DOCKER_LOG="${tmp_logs}/qa.log" \
      "${REPO_ROOT}/scripts/qa.sh" "${target}"
    [ "$status" -eq 0 ]
  done

  grep -qF "QA_UID=${expected_uid} QA_GID=${expected_gid}" "${tmp_logs}/qa.log"
  grep -qF "compose -f ${REPO_ROOT}/docker-compose.qa.yml run --rm -T qa-runner pnpm run build" "${tmp_logs}/qa.log"
  grep -qF "pnpm run typecheck" "${tmp_logs}/qa.log"
  grep -qF "pnpm run format:check" "${tmp_logs}/qa.log"
  grep -Eq "qa-runner pnpm run format$" "${tmp_logs}/qa.log"
  grep -qF "pnpm run test:unit" "${tmp_logs}/qa.log"
  grep -qF "tests/integration/chaosFaults.test.ts" "${tmp_logs}/qa.log"

  ! grep -qF "COMPOSE_RUN" "${REPO_ROOT}/Makefile"
  grep -qF "./scripts/qa.sh chaos" "${REPO_ROOT}/Makefile"
  grep -qF "./scripts/qa.sh lint" "${REPO_ROOT}/Makefile"
  grep -qF "./scripts/qa.sh all" "${REPO_ROOT}/Makefile"
  grep -qF "State.ExitCode" "${REPO_ROOT}/scripts/qa.sh"
  grep -qF "tools/list" "${REPO_ROOT}/scripts/qa.sh"
  grep -qF -- "--network none" "${REPO_ROOT}/scripts/qa.sh"
  grep -qF ",nodev,size=64m" "${REPO_ROOT}/scripts/qa.sh"
  grep -qF ",nodev,size=32m" "${REPO_ROOT}/scripts/qa.sh"
  ! grep -qF -- '-e "NPM_PASSWORD=' "${REPO_ROOT}/scripts/qa.sh"
  ! grep -qF -- '-e "MCP_HTTP_TOKEN=' "${REPO_ROOT}/scripts/qa.sh"
  ! grep -qF -- '-e "SMOKE_TOK=' "${REPO_ROOT}/scripts/qa.sh"
  ! grep -qF "docker run -d --rm" "${REPO_ROOT}/scripts/qa.sh"
}

@test "REQ-039 auditar-infra.sh rejects extra positional args with exit 2 and runs --offline via stub docker" {
  run "${REPO_ROOT}/scripts/auditar-infra.sh" --offline extra-arg
  [ "$status" -eq 2 ]
  [[ "$output" == *"Unknown flag"* ]]

  run "${REPO_ROOT}/scripts/auditar-infra.sh" --nonexistent-flag-xyz
  [ "$status" -eq 2 ]

  register_tmp_dir
  local tmp_home="${REPLY}"
  register_tmp_dir
  local tmp_bin="${REPLY}"
  register_tmp_dir
  local tmp_logs="${REPLY}"

  cat <<'EOF' > "${tmp_bin}/docker"
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${STUB_DOCKER_LOG}"
exit 0
EOF
  chmod +x "${tmp_bin}/docker"

  run env HOME="${tmp_home}" PATH="${tmp_bin}:${PATH}" STUB_DOCKER_LOG="${tmp_logs}/infra.log" \
    "${REPO_ROOT}/scripts/auditar-infra.sh" --offline
  [ "$status" -eq 0 ]
  grep -qF -- "--network none" "${tmp_logs}/infra.log"
  grep -qF -- "--scanners misconfig,secret" "${tmp_logs}/infra.log"
  ! grep -qF -- "--scanners vuln" "${tmp_logs}/infra.log"
}

@test "REQ-039 test-live-npm-docker.sh pins @sha256 image, uses --internal network, rebuilds unconditionally, and checks S7 + metrics" {
  run "${REPO_ROOT}/scripts/test-live-npm-docker.sh" --help extra-arg
  [ "$status" -eq 2 ]

  register_tmp_dir
  local tmp_repo="${REPLY}"
  register_tmp_dir
  local tmp_bin="${REPLY}"
  register_tmp_dir
  local tmp_logs="${REPLY}"

  mkdir -p "${tmp_repo}/dist" "${tmp_repo}/scripts"
  touch "${tmp_repo}/dist/index.js"
  cat <<'EOF' > "${tmp_repo}/scripts/qa.sh"
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${STUB_QA_LOG}"
exit 0
EOF
  chmod +x "${tmp_repo}/scripts/qa.sh"

  cat <<'EOF' > "${tmp_bin}/docker"
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${STUB_DOCKER_LOG}"
exit 0
EOF
  chmod +x "${tmp_bin}/docker"

  run env MCP_NPM_REPO_ROOT="${tmp_repo}" PATH="${tmp_bin}:${PATH}" \
    STUB_QA_LOG="${tmp_logs}/qa.log" STUB_DOCKER_LOG="${tmp_logs}/docker.log" \
    "${REPO_ROOT}/scripts/test-live-npm-docker.sh"
  [ "$status" -eq 0 ]
  grep -qx "build" "${tmp_logs}/qa.log"
  grep -qF "network create --internal" "${tmp_logs}/docker.log"
  grep -qF -- "-e INITIAL_ADMIN_PASSWORD" "${tmp_logs}/docker.log"
  grep -qF -- "-e NPM_PASSWORD" "${tmp_logs}/docker.log"
  grep -Eq "jc21/nginx-proxy-manager:2\.17\.1@sha256:[0-9a-f]{64}" "${tmp_logs}/docker.log"
  grep -qF "rm -f mcp-npm-live-npm-" "${tmp_logs}/docker.log"
  grep -qF "network rm mcp-npm-live-it-" "${tmp_logs}/docker.log"

  grep -qF 'structuredContent.data?.control !== "S7"' "${REPO_ROOT}/scripts/test-live-npm-docker.sh"
  grep -qF "mcp_npm_http_requests_total" "${REPO_ROOT}/scripts/test-live-npm-docker.sh"
  grep -qF "npm_certificate_expiry_timestamp_seconds" "${REPO_ROOT}/scripts/test-live-npm-docker.sh"
  grep -qF 'method: "initialize"' "${REPO_ROOT}/scripts/test-live-npm-docker.sh"
}

@test "REQ-039 actualizar-grafos-graphify.sh skips rebuild cleanly when graph.json is newer and invokes offline docker on --force" {
  register_tmp_dir
  local tmp_repo="${REPLY}"
  mkdir -p "${tmp_repo}/src" "${tmp_repo}/graphify-out"
  touch -d "2026-01-01 00:00:00" "${tmp_repo}/src/index.ts"
  printf '{"nodes":[],"edges":[]}\n' > "${tmp_repo}/graphify-out/graph.json"

  run env MCP_NPM_REPO_ROOT="${tmp_repo}" "${REPO_ROOT}/scripts/actualizar-grafos-graphify.sh"
  [ "$status" -eq 0 ]
  [[ "$output" == *"up to date"* ]]

  register_tmp_dir
  local tmp_bin="${REPLY}"
  register_tmp_dir
  local tmp_logs="${REPLY}"
  cat <<'EOF' > "${tmp_bin}/docker"
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${STUB_DOCKER_LOG}"
exit 0
EOF
  chmod +x "${tmp_bin}/docker"

  run env PATH="${tmp_bin}:${PATH}" MCP_NPM_REPO_ROOT="${tmp_repo}" STUB_DOCKER_LOG="${tmp_logs}/graph.log" \
    "${REPO_ROOT}/scripts/actualizar-grafos-graphify.sh" --force
  [ "$status" -eq 0 ]
  grep -qF -- "--network none" "${tmp_logs}/graph.log"
}

@test "REQ-039 publicar-mcp.sh parses .env safely without executing metacharacters and pre-validates MCP_GITHUB_TOKEN before publish_npm" {
  register_tmp_dir
  local tmp_repo="${REPLY}"
  register_tmp_dir
  local tmp_bin="${REPLY}"
  register_tmp_dir
  local tmp_logs="${REPLY}"
  local pwn_marker="${tmp_logs}/pwned-marker"

  mkdir -p "${tmp_repo}/scripts"
  cat <<'EOF' > "${tmp_repo}/scripts/qa.sh"
#!/usr/bin/env bash
exit 0
EOF
  chmod +x "${tmp_repo}/scripts/qa.sh"

  cat <<'EOF' > "${tmp_bin}/docker"
#!/usr/bin/env bash
printf '%s\n' "$*" >> "${STUB_ARGV_LOG}"
printf 'NODE_AUTH_TOKEN=%s MCP_GITHUB_TOKEN=%s\n' "${NODE_AUTH_TOKEN:-}" "${MCP_GITHUB_TOKEN:-}" >> "${STUB_ENV_LOG}"
exit 0
EOF
  chmod +x "${tmp_bin}/docker"

  cat <<EOF > "${tmp_repo}/.env"
# Safe parser test
REPO_ROOT=/nonexistent/hijacked-root
DRY_RUN=true
NODE_IMAGE=evil/image:latest
NPM_TOKEN="\$(touch ${pwn_marker})"
export MCP_GITHUB_TOKEN='gh-literal-token-value'
EOF
  chmod 0600 "${tmp_repo}/.env"

  run env NPM_TOKEN="" MCP_GITHUB_TOKEN="" PATH="${tmp_bin}:${PATH}" \
    MCP_NPM_REPO_ROOT="${tmp_repo}" \
    STUB_ARGV_LOG="${tmp_logs}/safe.argv" \
    STUB_ENV_LOG="${tmp_logs}/safe.env" \
    "${REPO_ROOT}/scripts/publicar-mcp.sh" --registry
  [ "$status" -eq 0 ]
  [ ! -e "${pwn_marker}" ]
  grep -qF "NODE_AUTH_TOKEN=\$(touch ${pwn_marker})" "${tmp_logs}/safe.env"
  grep -qF "MCP_GITHUB_TOKEN=gh-literal-token-value" "${tmp_logs}/safe.env"
  grep -qF -- "--proto '=https'" "${tmp_logs}/safe.argv"
  grep -qF -- "--proto-redir '=https'" "${tmp_logs}/safe.argv"
  grep -qF -- "--tlsv1.2" "${tmp_logs}/safe.argv"
  grep -qF -- "--max-time 60" "${tmp_logs}/safe.argv"
  ! grep -qF -- "-e MCP_MODE" "${tmp_logs}/safe.argv"

  rm -f "${tmp_repo}/.env"
  run env NPM_TOKEN="valid-npm-token" MCP_GITHUB_TOKEN="" PATH="${tmp_bin}:${PATH}" \
    MCP_NPM_REPO_ROOT="${tmp_repo}" \
    STUB_ARGV_LOG="${tmp_logs}/preval.argv" \
    STUB_ENV_LOG="${tmp_logs}/preval.env" \
    "${REPO_ROOT}/scripts/publicar-mcp.sh" --registry
  [ "$status" -eq 4 ]
  [[ "$output" == *"MCP_GITHUB_TOKEN"* ]]
  [ ! -e "${tmp_logs}/preval.argv" ]

  run env NPM_TOKEN="secret-npm" MCP_GITHUB_TOKEN="secret-gh" PATH="${tmp_bin}:${PATH}" \
    MCP_NPM_REPO_ROOT="${tmp_repo}" \
    STUB_ARGV_LOG="${tmp_logs}/dry.argv" \
    STUB_ENV_LOG="${tmp_logs}/dry.env" \
    "${REPO_ROOT}/scripts/publicar-mcp.sh" --dry-run --registry --registry-only
  [ "$status" -eq 0 ]
  ! grep -qF -- "-e MCP_GITHUB_TOKEN" "${tmp_logs}/dry.argv"
  ! grep -qF "secret-gh" "${tmp_logs}/dry.argv"
}
