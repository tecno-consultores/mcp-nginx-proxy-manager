# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Tecno Consultores
# Hardened non-root production runtime image (UID 10001, Trivy 0 HIGH/CRITICAL).

FROM sinfallas/base-node-ionic:26@sha256:6f47c02a88b79e8123ee461b2098fedc553ab253df81e13f9bb9a21e5a6b2a77 AS builder

WORKDIR /app
ENV HOME=/tmp \
    NPM_CONFIG_CACHE=/tmp/.npm \
    PNPM_HOME=/tmp/.pnpm \
    pnpm_config_store_dir=/tmp/.pnpm-store \
    pnpm_config_manage_package_manager_versions=false

COPY package.json pnpm-lock.yaml .npmrc LICENSE ./
RUN pnpm install --frozen-lockfile --ignore-scripts
COPY tsconfig.json tsconfig.build.json ./
COPY src ./src
COPY assets ./assets
COPY schemas ./schemas
RUN pnpm run build && pnpm prune --prod --ignore-scripts && mkdir -p /app/output && chmod 700 /app/output

FROM sinfallas/base-node-ionic:26@sha256:6f47c02a88b79e8123ee461b2098fedc553ab253df81e13f9bb9a21e5a6b2a77 AS runtime

LABEL org.opencontainers.image.title="mcp-nginx-proxy-manager" \
      org.opencontainers.image.description="Zero-trust standalone MCP server for Nginx Proxy Manager fleets over native REST API (/api)" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app
COPY --from=builder --chown=10001:10001 /app/output ./output
COPY --from=builder --chown=10001:10001 /app/package.json /app/LICENSE ./
COPY --from=builder --chown=10001:10001 /app/node_modules ./node_modules
COPY --from=builder --chown=10001:10001 /app/dist ./dist
COPY --from=builder --chown=10001:10001 /app/assets ./assets
COPY --from=builder --chown=10001:10001 /app/schemas ./schemas

ENV NODE_ENV=production \
    HOME=/tmp \
    NPM_ALLOW_WRITES=false \
    NPM_TOOLSET_PROFILE=sre-ro \
    NPM_OUTPUT_DIR=/app/output \
    MCP_HTTP_PORT=3000

USER 10001:10001

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["node", "-e", "const port = process.env.MCP_HTTP_PORT || '3000'; fetch('http://127.0.0.1:' + port + '/healthz').then((r) => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1));"]

ENTRYPOINT ["node", "/app/dist/cli.js"]
CMD ["--help"]
