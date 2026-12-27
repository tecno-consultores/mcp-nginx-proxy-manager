# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores

.PHONY: help lint unit bats mutation security pack docker-smoke integration clean all \
	qa-install qa-lock qa-build qa-lint qa-format qa-format-write qa-typecheck qa-unit \
	qa-bats qa-mutation qa-security qa-pack qa-docker-smoke qa-integration qa-all

help:
	@echo "QA-11X Enterprise Targets (Rule Zero Non-Root Ephemeral Docker via ./scripts/qa.sh):"
	@echo "  make qa-lock          Generate/update pnpm-lock.yaml and install dependencies in Docker"
	@echo "  make qa-install       Install dependencies via pnpm install --frozen-lockfile --ignore-scripts"
	@echo "  make qa-build         Compile TypeScript dist/ bundle"
	@echo "  make qa-typecheck     Run strict TypeScript check"
	@echo "  make qa-lint          Run TypeScript typecheck, ESLint (--max-warnings 0), and offline secret scan"
	@echo "  make qa-format        Run Prettier format check"
	@echo "  make qa-format-write  Auto-format source, test, and config files with Prettier"
	@echo "  make qa-unit          Run Vitest suite with >=95% per-file coverage thresholds"
	@echo "  make qa-bats          Run ShellCheck + BATS script test suite in offline Docker"
	@echo "  make qa-mutation      Run Stryker mutation testing (MSI >= 80%)"
	@echo "  make qa-security      Run pnpm audit --prod, offline secret scan & Trivy IaC/CVE audit"
	@echo "  make qa-pack          Verify pnpm pack --dry-run and isolated --prod symlink CLI smoke test"
	@echo "  make qa-docker-smoke  Build Dockerfile, verify non-root UID, live /healthz HEALTHCHECK, 401/403, SIGTERM"
	@echo "  make qa-integration   Run live ephemeral jc21/nginx-proxy-manager Docker integration suite"
	@echo "  make qa-all           Run full QA-11X Wave gate (lint, format, unit, bats, pack)"
	@echo "  make clean            Clean L1 ephemeral caches (preserving reports/ and dist/)"

COMPOSE_RUN = docker compose -f docker-compose.qa.yml run --rm -T

qa-lock:
	./scripts/qa.sh lock

qa-install:
	./scripts/qa.sh install

qa-build:
	$(COMPOSE_RUN) qa-runner pnpm run build

qa-typecheck:
	$(COMPOSE_RUN) qa-runner pnpm run typecheck

qa-lint:
	$(COMPOSE_RUN) qa-runner sh -c "pnpm run typecheck && pnpm run lint && pnpm run format:check"

qa-format:
	$(COMPOSE_RUN) qa-runner pnpm run format:check

qa-format-write:
	$(COMPOSE_RUN) qa-runner pnpm run format

qa-unit:
	$(COMPOSE_RUN) qa-runner pnpm run test:unit

qa-bats:
	./scripts/qa.sh bats

qa-mutation:
	./scripts/qa.sh mutation

qa-security:
	./scripts/qa.sh security

qa-pack:
	./scripts/qa.sh pack

qa-docker-smoke:
	./scripts/qa.sh docker-smoke

qa-integration:
	./scripts/qa.sh integration

qa-all:
	$(COMPOSE_RUN) qa-runner sh -c "pnpm run typecheck && pnpm run lint && pnpm run format:check && pnpm run test:unit"

lint: qa-lint
unit: qa-unit
bats: qa-bats
mutation: qa-mutation
security: qa-security
pack: qa-pack
docker-smoke: qa-docker-smoke
integration: qa-integration
all: qa-all

clean:
	./scripts/qa.sh clean
