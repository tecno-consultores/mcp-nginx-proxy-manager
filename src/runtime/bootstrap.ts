// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { AddressInfo } from 'node:net';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import type { Transport } from '@modelcontextprotocol/sdk/shared/transport.js';
import { loadRuntimeConfig, type RuntimeConfig } from '../config/inventory.js';
import { readSecureTextFile } from '../security/fileGuard.js';
import { createNdjsonAuditSink, HttpSlidingWindowRateLimiter } from '../security/httpSecurity.js';
import { assertHttpAuthConfigured, type HttpAuthConfig } from '../security/rbac.js';
import {
  createStreamableHttpServer,
  LOOPBACK_V4,
  type CertExpiryMetricSample,
  type StreamableHttpServerOptions,
} from '../server/httpServer.js';
import { createNpmMcpServer, type NpmMcpServerOptions } from '../server/mcpServer.js';

export type TransportMode = 'stdio' | 'http';
export type EnvMap = Readonly<Record<string, string | undefined>>;

export interface HttpRuntimeEnvConfig {
  readonly host: string;
  readonly port: number;
  readonly auth?: HttpAuthConfig;
  readonly allowedHosts?: readonly string[];
  readonly allowedClientCidrs?: readonly string[];
  readonly auditLogPath?: string;
}

export interface StartRuntimeOptions {
  readonly mode: TransportMode;
  readonly env?: EnvMap;
  readonly runtime?: RuntimeConfig;
  readonly hostOverride?: string;
  readonly portOverride?: number;
  readonly stdioTransport?: Transport;
  readonly serverDeps?: Omit<
    NpmMcpServerOptions,
    'runtime' | 'profileOverride' | 'principalHasMutate'
  >;
  readonly getCertMetrics?: () => readonly CertExpiryMetricSample[];
}

export interface RunningMcpRuntime {
  readonly mode: TransportMode;
  readonly host?: string;
  readonly port?: number;
  readonly close: () => Promise<void>;
}

function getEnv(env: EnvMap, key: string): string | undefined {
  const val = new Map(Object.entries(env)).get(key)?.trim();
  return val !== undefined && val !== '' ? val : undefined;
}

function parseCsv(raw: string | undefined): readonly string[] | undefined {
  if (raw === undefined) {
    return undefined;
  }
  const list = raw
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  return list.length > 0 ? list : undefined;
}

function parseHttpPort(raw: string | undefined): number {
  const n = Number(raw ?? '3000');
  return Number.isInteger(n) && n >= 0 && n <= 65_535 ? n : 3000;
}

function parseJwtAlg(raw: string | undefined): 'ES256' | 'RS256' | undefined {
  return raw === 'ES256' || raw === 'RS256' ? raw : undefined;
}

function assignDefined<T extends object>(
  target: T,
  entries: readonly (readonly [keyof T, unknown])[]
): T {
  const mutable = target as Record<string, unknown>;
  for (const [key, val] of entries) {
    if (val !== undefined) {
      mutable[String(key)] = val;
    }
  }
  return target;
}

function parseJwtFields(env: EnvMap): Partial<HttpAuthConfig> {
  return assignDefined<Partial<HttpAuthConfig>>({}, [
    ['jwtPubkeyFile', getEnv(env, 'MCP_JWT_PUBLIC_KEY_FILE')],
    ['jwtIssuer', getEnv(env, 'MCP_JWT_ISSUER')],
    ['jwtAudience', getEnv(env, 'MCP_JWT_AUDIENCE')],
    ['jwtAlg', parseJwtAlg(getEnv(env, 'MCP_JWT_ALG'))],
  ]);
}

function parseHttpAuthFromEnv(env: EnvMap): HttpAuthConfig | undefined {
  const auth = assignDefined<HttpAuthConfig>({ ...parseJwtFields(env), env }, [
    ['bearerToken', getEnv(env, 'MCP_HTTP_TOKEN')],
    ['scopedTokensFile', getEnv(env, 'MCP_RBAC_TOKENS_FILE')],
  ]);
  return Object.keys(auth).length > 1 ? auth : undefined;
}

export function loadHttpServerConfigFromEnv(env: EnvMap = process.env): HttpRuntimeEnvConfig {
  return assignDefined<HttpRuntimeEnvConfig>(
    {
      host: getEnv(env, 'MCP_HTTP_HOST') ?? LOOPBACK_V4,
      port: parseHttpPort(getEnv(env, 'MCP_HTTP_PORT')),
    },
    [
      ['auth', parseHttpAuthFromEnv(env)],
      ['allowedHosts', parseCsv(getEnv(env, 'MCP_HTTP_ALLOWED_HOSTS'))],
      ['allowedClientCidrs', parseCsv(getEnv(env, 'MCP_HTTP_ALLOWED_CIDRS'))],
      ['auditLogPath', getEnv(env, 'MCP_HTTP_AUDIT_LOG_PATH')],
    ]
  );
}

function preloadAuthSecrets(auth: HttpAuthConfig): HttpAuthConfig {
  const preloadedScopedTokensRaw = auth.scopedTokensFile
    ? readSecureTextFile(auth.scopedTokensFile)
    : undefined;
  const preloadedJwtPublicKeyPem = auth.jwtPubkeyFile
    ? readSecureTextFile(auth.jwtPubkeyFile)
    : undefined;
  return assignDefined<HttpAuthConfig>({ ...auth }, [
    ['preloadedScopedTokensRaw', preloadedScopedTokensRaw],
    ['preloadedJwtPublicKeyPem', preloadedJwtPublicKeyPem],
  ]);
}

async function startStdio(
  runtime: RuntimeConfig,
  options: StartRuntimeOptions
): Promise<RunningMcpRuntime> {
  const created = createNpmMcpServer({ runtime, ...(options.serverDeps ?? {}) });
  const transport = options.stdioTransport ?? new StdioServerTransport();
  await created.server.connect(transport);
  return {
    mode: 'stdio',
    close: async () => {
      await created.server.close();
    },
  };
}

function buildStreamableHttpOptions(
  runtime: RuntimeConfig,
  httpCfg: HttpRuntimeEnvConfig,
  validatedAuth: HttpAuthConfig,
  options: StartRuntimeOptions
): StreamableHttpServerOptions {
  return assignDefined<StreamableHttpServerOptions>(
    {
      runtime,
      auth: validatedAuth,
      rateLimiter: new HttpSlidingWindowRateLimiter(),
    },
    [
      ['serverDeps', options.serverDeps],
      ['allowedHosts', httpCfg.allowedHosts],
      ['allowedClientCidrs', httpCfg.allowedClientCidrs],
      ['auditSink', httpCfg.auditLogPath ? createNdjsonAuditSink(httpCfg.auditLogPath) : undefined],
      ['authorizationServers', validatedAuth.jwtIssuer ? [validatedAuth.jwtIssuer] : undefined],
      ['getCertMetrics', options.getCertMetrics],
    ]
  );
}

function listenHttpServer(
  httpServer: ReturnType<typeof createStreamableHttpServer>,
  bindHost: string,
  bindPort: number
): Promise<number> {
  return new Promise<number>((resolve, reject) => {
    httpServer.once('error', reject);
    httpServer.listen(bindPort, bindHost, () => {
      httpServer.removeListener('error', reject);
      resolve((httpServer.address() as AddressInfo).port);
    });
  });
}

async function startHttp(
  runtime: RuntimeConfig,
  env: EnvMap,
  options: StartRuntimeOptions
): Promise<RunningMcpRuntime> {
  const httpCfg = loadHttpServerConfigFromEnv(env);
  const validatedAuth = preloadAuthSecrets(assertHttpAuthConfigured(httpCfg.auth));
  const httpServer = createStreamableHttpServer(
    buildStreamableHttpOptions(runtime, httpCfg, validatedAuth, options)
  );
  const bindHost = options.hostOverride ?? httpCfg.host;
  const port = await listenHttpServer(httpServer, bindHost, options.portOverride ?? httpCfg.port);
  return {
    mode: 'http',
    host: bindHost,
    port,
    close: () =>
      new Promise<void>((resolve, reject) => {
        httpServer.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

export async function startMcpRuntime(options: StartRuntimeOptions): Promise<RunningMcpRuntime> {
  const env = options.env ?? process.env;
  const runtime = options.runtime ?? loadRuntimeConfig(env);
  if (options.mode === 'http') {
    return startHttp(runtime, env, options);
  }
  return startStdio(runtime, options);
}
