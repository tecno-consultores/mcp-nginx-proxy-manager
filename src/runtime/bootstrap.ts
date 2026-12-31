// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { AddressInfo } from 'node:net';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import type { Transport } from '@modelcontextprotocol/sdk/shared/transport.js';
import type { NpmClient } from '../client/npmClient.js';
import { loadRuntimeConfig, type RuntimeConfig, type ToolsetProfile } from '../config/inventory.js';
import { NpmConfigError } from '../security/errors.js';
import {
  createNdjsonAuditSink,
  formatRedactedErrorLog,
  HttpSlidingWindowRateLimiter,
  type AuditSinkFn,
} from '../security/httpSecurity.js';
import { isValidCidrOrIp } from '../security/ipCidr.js';
import type { JwtSupportedAlg } from '../security/jwtVerifier.js';
import {
  NPM_TOOLSET_PROFILES,
  OPERATOR_ROLES,
  prepareHttpAuthConfig,
  type HttpAuthConfig,
  type OperatorRole,
} from '../security/rbac.js';
import {
  createStreamableHttpServer,
  LOOPBACK_V4,
  type CertExpiryMetricSample,
  type CertMetricsProvider,
  type StreamableHttpServerOptions,
} from '../server/httpServer.js';
import {
  buildClientsMap,
  createNpmMcpServer,
  type NpmMcpServerOptions,
} from '../server/mcpServer.js';

export type TransportMode = 'stdio' | 'http';
export type EnvMap = Readonly<Record<string, string | undefined>>;

export const DEFAULT_CERT_METRICS_TTL_MS = 60_000;

export interface HttpRuntimeEnvConfig {
  readonly host: string;
  readonly port: number;
  readonly certMetricsTtlMs: number;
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
    'runtime' | 'profileOverride' | 'principalHasMutate' | 'principalHasAudit'
  >;
  readonly getCertMetrics?: CertMetricsProvider;
}

export interface RunningMcpRuntime {
  readonly mode: TransportMode;
  readonly host?: string;
  readonly port?: number;
  readonly close: () => Promise<void>;
}

const ROLE_SET: ReadonlySet<string> = new Set(OPERATOR_ROLES);
const PROFILE_SET: ReadonlySet<string> = new Set(NPM_TOOLSET_PROFILES);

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
  if (raw === undefined) {
    return 3000;
  }
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 0 || n > 65_535) {
    throw new NpmConfigError(`Invalid MCP_HTTP_PORT "${raw}" (expected integer 0..65535).`);
  }
  return n;
}

function parseCertMetricsTtl(raw: string | undefined): number {
  if (raw === undefined) {
    return DEFAULT_CERT_METRICS_TTL_MS;
  }
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1_000 || n > 3_600_000) {
    throw new NpmConfigError(
      `Invalid MCP_HTTP_CERT_METRICS_TTL_MS "${raw}" (expected integer 1000..3600000).`
    );
  }
  return n;
}

function parseJwtAlg(raw: string | undefined): JwtSupportedAlg | undefined {
  if (raw === undefined) {
    return undefined;
  }
  if (raw !== 'ES256' && raw !== 'RS256') {
    throw new NpmConfigError(`Invalid MCP_JWT_ALG "${raw}" (expected ES256 or RS256).`);
  }
  return raw;
}

function parseJwtJwksTtlSeconds(raw: string | undefined): number | undefined {
  if (raw === undefined) {
    return undefined;
  }
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1 || n > 3_600) {
    throw new NpmConfigError(
      `Invalid MCP_JWT_JWKS_TTL_SECONDS "${raw}" (expected integer 1..3600).`
    );
  }
  return n;
}

function parseStaticRole(raw: string | undefined): OperatorRole | undefined {
  if (raw === undefined) {
    return undefined;
  }
  if (!ROLE_SET.has(raw)) {
    throw new NpmConfigError(`Invalid MCP_HTTP_STATIC_ROLE "${raw}".`);
  }
  return raw as OperatorRole;
}

function parseStaticProfile(raw: string | undefined): ToolsetProfile | undefined {
  if (raw === undefined) {
    return undefined;
  }
  if (!PROFILE_SET.has(raw)) {
    throw new NpmConfigError(`Invalid MCP_HTTP_STATIC_PROFILE "${raw}".`);
  }
  return raw as ToolsetProfile;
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
    ['jwtJwksUrl', getEnv(env, 'MCP_JWT_JWKS_URL')],
    ['jwtJwksAllowedHosts', parseCsv(getEnv(env, 'MCP_JWT_JWKS_ALLOWED_HOSTS'))],
    ['jwtJwksTtlSeconds', parseJwtJwksTtlSeconds(getEnv(env, 'MCP_JWT_JWKS_TTL_SECONDS'))],
    ['jwtIssuer', getEnv(env, 'MCP_JWT_ISSUER')],
    ['jwtAudience', getEnv(env, 'MCP_JWT_AUDIENCE')],
    ['jwtAlg', parseJwtAlg(getEnv(env, 'MCP_JWT_ALG'))],
  ]);
}

function parseHttpAuthFromEnv(env: EnvMap): HttpAuthConfig | undefined {
  const auth = assignDefined<HttpAuthConfig>({ ...parseJwtFields(env), env }, [
    ['bearerToken', getEnv(env, 'MCP_HTTP_TOKEN')],
    ['defaultRole', parseStaticRole(getEnv(env, 'MCP_HTTP_STATIC_ROLE'))],
    ['defaultToolsetProfile', parseStaticProfile(getEnv(env, 'MCP_HTTP_STATIC_PROFILE'))],
    ['scopedTokensFile', getEnv(env, 'MCP_RBAC_TOKENS_FILE')],
  ]);
  return Object.keys(auth).length > 1 ? auth : undefined;
}

function parseAllowedCidrs(raw: string | undefined): readonly string[] | undefined {
  const cidrs = parseCsv(raw);
  if (cidrs === undefined) {
    return undefined;
  }
  const invalid = cidrs.find((entry) => !isValidCidrOrIp(entry));
  if (invalid !== undefined) {
    throw new NpmConfigError(`Invalid CIDR or IP in MCP_HTTP_ALLOWED_CIDRS: "${invalid}".`);
  }
  return cidrs;
}

export function loadHttpServerConfigFromEnv(env: EnvMap = process.env): HttpRuntimeEnvConfig {
  return assignDefined<HttpRuntimeEnvConfig>(
    {
      host: getEnv(env, 'MCP_HTTP_HOST') ?? LOOPBACK_V4,
      port: parseHttpPort(getEnv(env, 'MCP_HTTP_PORT')),
      certMetricsTtlMs: parseCertMetricsTtl(getEnv(env, 'MCP_HTTP_CERT_METRICS_TTL_MS')),
    },
    [
      ['auth', parseHttpAuthFromEnv(env)],
      ['allowedHosts', parseCsv(getEnv(env, 'MCP_HTTP_ALLOWED_HOSTS'))],
      ['allowedClientCidrs', parseAllowedCidrs(getEnv(env, 'MCP_HTTP_ALLOWED_CIDRS'))],
      ['auditLogPath', getEnv(env, 'MCP_HTTP_AUDIT_LOG_PATH')],
    ]
  );
}

function formatCertFallbackId(rawId: unknown): string {
  return typeof rawId === 'number' || typeof rawId === 'string'
    ? `cert-${String(rawId)}`
    : 'cert-unknown';
}

function firstNonEmptyDomain(domains: unknown): string | undefined {
  if (!Array.isArray(domains)) {
    return undefined;
  }
  return domains.find((d): d is string => typeof d === 'string' && d.length > 0);
}

function extractSamplesForCert(
  instanceId: string,
  cert: Record<string, unknown>
): CertExpiryMetricSample[] {
  const expMs = typeof cert.expires_on === 'string' ? Date.parse(cert.expires_on) : Number.NaN;
  if (Number.isNaN(expMs)) {
    return [];
  }
  const domain = firstNonEmptyDomain(cert.domain_names) ?? formatCertFallbackId(cert.id);
  return [{ instance: instanceId, domain, expiresEpochSeconds: Math.floor(expMs / 1000) }];
}

async function fetchInstanceCertSamples(client: NpmClient): Promise<CertExpiryMetricSample[]> {
  try {
    const certs = await client.get<Record<string, unknown>[]>('/nginx/certificates');
    return Array.isArray(certs)
      ? certs.flatMap((c) => extractSamplesForCert(client.config.id, c))
      : [];
  } catch {
    return [];
  }
}

export function createCertMetricsCollector(
  clients: ReadonlyMap<string, NpmClient>,
  ttlMs: number = DEFAULT_CERT_METRICS_TTL_MS,
  nowMs: () => number = Date.now
): CertMetricsProvider {
  let cached: readonly CertExpiryMetricSample[] = [];
  let cachedAtMs = 0;
  let inFlight: Promise<readonly CertExpiryMetricSample[]> | null = null;

  return () => {
    const now = nowMs();
    if (cachedAtMs > 0 && now - cachedAtMs < ttlMs) {
      return cached;
    }
    inFlight ??= Promise.all([...clients.values()].map(fetchInstanceCertSamples))
      .then((groups) => {
        cached = groups.flat();
        cachedAtMs = nowMs();
        return cached;
      })
      .finally(() => {
        inFlight = null;
      });
    return inFlight;
  };
}

async function startStdio(
  runtime: RuntimeConfig,
  options: StartRuntimeOptions
): Promise<RunningMcpRuntime> {
  const created = createNpmMcpServer({ runtime, ...(options.serverDeps ?? {}) });
  try {
    const transport = options.stdioTransport ?? new StdioServerTransport();
    await created.server.connect(transport);
  } catch (err) {
    await created.closeClients();
    throw err;
  }
  return {
    mode: 'stdio',
    close: async () => {
      try {
        await created.server.close();
      } finally {
        await created.closeClients();
      }
    },
  };
}

function logBootstrapAuditError(err: unknown): void {
  process.stderr.write(`[mcp-npm-http] audit sink error: ${formatRedactedErrorLog(err)}\n`);
}

function buildHttpOptionalEntries(
  httpCfg: HttpRuntimeEnvConfig,
  validatedAuth: HttpAuthConfig
): Array<[keyof StreamableHttpServerOptions, unknown]> {
  const auditSink = httpCfg.auditLogPath
    ? createNdjsonAuditSink(httpCfg.auditLogPath, logBootstrapAuditError)
    : undefined;
  const authServers = validatedAuth.jwtIssuer ? [validatedAuth.jwtIssuer] : undefined;
  return [
    ['allowedHosts', httpCfg.allowedHosts],
    ['allowedClientCidrs', httpCfg.allowedClientCidrs],
    ['auditSink', auditSink],
    ['authorizationServers', authServers],
  ];
}

function buildStreamableHttpOptions(params: {
  readonly runtime: RuntimeConfig;
  readonly httpCfg: HttpRuntimeEnvConfig;
  readonly validatedAuth: HttpAuthConfig;
  readonly sharedClients: ReadonlyMap<string, NpmClient>;
  readonly options: StartRuntimeOptions;
}): StreamableHttpServerOptions {
  const serverDeps = { ...(params.options.serverDeps ?? {}), clients: params.sharedClients };
  const certMetrics =
    params.options.getCertMetrics ??
    createCertMetricsCollector(
      params.sharedClients,
      params.httpCfg.certMetricsTtlMs,
      serverDeps.nowMs
    );
  return assignDefined<StreamableHttpServerOptions>(
    {
      runtime: params.runtime,
      auth: params.validatedAuth,
      rateLimiter: new HttpSlidingWindowRateLimiter(),
      serverDeps,
      getCertMetrics: certMetrics,
    },
    buildHttpOptionalEntries(params.httpCfg, params.validatedAuth)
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

async function closeOwnedClients(
  clients: ReadonlyMap<string, NpmClient>,
  ownsClients: boolean
): Promise<void> {
  if (ownsClients) {
    await Promise.all([...clients.values()].map((c) => c.close()));
  }
}

function closeHttpServerAsync(
  httpServer: ReturnType<typeof createStreamableHttpServer>
): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    httpServer.close((err) => (err ? reject(err) : resolve()));
  });
}

function createHttpCloseHandler(
  httpServer: ReturnType<typeof createStreamableHttpServer>,
  sharedClients: ReadonlyMap<string, NpmClient>,
  ownsClients: boolean,
  auditSink?: AuditSinkFn
): () => Promise<void> {
  return async () => {
    try {
      await closeHttpServerAsync(httpServer);
    } finally {
      await auditSink?.flush?.();
      await closeOwnedClients(sharedClients, ownsClients);
    }
  };
}

function resolveSharedHttpClients(
  runtime: RuntimeConfig,
  options: StartRuntimeOptions
): { readonly clients: ReadonlyMap<string, NpmClient>; readonly ownsClients: boolean } {
  const provided = options.serverDeps?.clients;
  if (provided) {
    return { clients: provided, ownsClients: false };
  }
  return {
    clients: buildClientsMap(runtime, options.serverDeps?.clientDeps),
    ownsClients: true,
  };
}

async function startHttp(
  runtime: RuntimeConfig,
  env: EnvMap,
  options: StartRuntimeOptions
): Promise<RunningMcpRuntime> {
  const httpCfg = loadHttpServerConfigFromEnv(env);
  const authInput = httpCfg.auth ? { ...httpCfg.auth, offlineMode: runtime.offline } : undefined;
  const validatedAuth = prepareHttpAuthConfig(authInput);
  const { clients: sharedClients, ownsClients } = resolveSharedHttpClients(runtime, options);
  try {
    const httpOptions = buildStreamableHttpOptions({
      runtime,
      httpCfg,
      validatedAuth,
      sharedClients,
      options,
    });
    const httpServer = createStreamableHttpServer(httpOptions);
    const bindHost = options.hostOverride ?? httpCfg.host;
    const port = await listenHttpServer(httpServer, bindHost, options.portOverride ?? httpCfg.port);
    return {
      mode: 'http',
      host: bindHost,
      port,
      close: createHttpCloseHandler(httpServer, sharedClients, ownsClients, httpOptions.auditSink),
    };
  } catch (err) {
    await closeOwnedClients(sharedClients, ownsClients);
    throw err;
  }
}

export async function startMcpRuntime(options: StartRuntimeOptions): Promise<RunningMcpRuntime> {
  const env = options.env ?? process.env;
  const runtime = options.runtime ?? loadRuntimeConfig(env);
  if (options.mode === 'http') {
    return startHttp(runtime, env, options);
  }
  return startStdio(runtime, options);
}
