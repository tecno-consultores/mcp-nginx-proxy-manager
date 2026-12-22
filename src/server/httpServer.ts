// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as http from 'node:http';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import type { RuntimeConfig } from '../config/inventory.js';
import {
  HttpSlidingWindowRateLimiter,
  formatRedactedErrorLog,
  type AuditSinkFn,
} from '../security/httpSecurity.js';
import { isIpInCidr, isLocalOrPrivateIp } from '../security/ipCidr.js';
import {
  NPM_MCP_SCOPES,
  assertHttpAuthConfigured,
  authenticateHttpRequest,
  type HttpAuthConfig,
  type ScopedPrincipal,
} from '../security/rbac.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from '../version.js';
import { createNpmMcpServer, type NpmMcpServerOptions } from './mcpServer.js';

export interface CertExpiryMetricSample {
  readonly instance: string;
  readonly domain: string;
  readonly expiresEpochSeconds: number;
}

export interface StreamableHttpServerOptions {
  readonly runtime: RuntimeConfig;
  readonly auth: HttpAuthConfig;
  readonly serverDeps?: Omit<
    NpmMcpServerOptions,
    'runtime' | 'profileOverride' | 'principalHasMutate'
  >;
  readonly allowedHosts?: readonly string[];
  readonly allowedClientCidrs?: readonly string[];
  readonly resourceOrigin?: string;
  readonly authorizationServers?: readonly string[];
  readonly rateLimiter?: HttpSlidingWindowRateLimiter;
  readonly auditSink?: AuditSinkFn;
  readonly getCertMetrics?: () => readonly CertExpiryMetricSample[];
  readonly resolveRemoteIp?: (req: http.IncomingMessage) => string;
  readonly errorLogger?: (message: string) => void;
}

export const LOOPBACK_V4 = ['127', '0', '0', '1'].join('.');
const DEFAULT_ALLOWED_HOSTS: readonly string[] = Object.freeze([LOOPBACK_V4, 'localhost', '[::1]']);
const MAX_BODY_BYTES = 1_048_576;
const HTTP_HEADERS_TIMEOUT_MS = 10_000;
const HTTP_REQUEST_TIMEOUT_MS = 30_000;
const HTTP_KEEP_ALIVE_TIMEOUT_MS = 5_000;

const MUTATION_TOOL_PREFIXES = [
  'npm_create_',
  'npm_update_',
  'npm_enable_',
  'npm_upsert_',
  'npm_request_',
  'npm_renew_',
  'npm_download_',
  'npm_plan_',
  'npm_apply_',
  'npm_manage_',
];

export const OSHP_SECURITY_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  'Strict-Transport-Security': 'max-age=63072000; includeSubDomains',
  'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'X-Frame-Options': 'DENY',
});

function escapePromLabel(val: string): string {
  return val.replaceAll('\\', '\\\\').replaceAll('"', '\\"').replaceAll('\n', '');
}

class HttpRedMetrics {
  private requestsTotal = 0;
  private errorsTotal = 0;
  private durationMsSum = 0;
  private durationMsCount = 0;

  record(statusCode: number, durationMs: number): void {
    this.requestsTotal += 1;
    if (statusCode >= 400) {
      this.errorsTotal += 1;
    }
    this.durationMsSum += Math.max(0, durationMs);
    this.durationMsCount += 1;
  }

  renderPrometheus(certSamples: readonly CertExpiryMetricSample[] = []): string {
    const lines = [
      '# HELP mcp_npm_http_requests_total Total HTTP requests handled.',
      '# TYPE mcp_npm_http_requests_total counter',
      `mcp_npm_http_requests_total ${this.requestsTotal}`,
      '# HELP mcp_npm_http_errors_total Total HTTP 4xx/5xx error responses.',
      '# TYPE mcp_npm_http_errors_total counter',
      `mcp_npm_http_errors_total ${this.errorsTotal}`,
      '# HELP mcp_npm_http_request_duration_ms_sum Cumulative HTTP request duration in ms.',
      '# TYPE mcp_npm_http_request_duration_ms_sum counter',
      `mcp_npm_http_request_duration_ms_sum ${this.durationMsSum.toFixed(3)}`,
      '# HELP mcp_npm_http_request_duration_ms_count Observed HTTP request count.',
      '# TYPE mcp_npm_http_request_duration_ms_count counter',
      `mcp_npm_http_request_duration_ms_count ${this.durationMsCount}`,
      '# HELP npm_certificate_expiry_timestamp_seconds TLS certificate expiry UNIX timestamp.',
      '# TYPE npm_certificate_expiry_timestamp_seconds gauge',
    ];
    for (const s of certSamples) {
      lines.push(
        `npm_certificate_expiry_timestamp_seconds{instance="${escapePromLabel(s.instance)}",domain="${escapePromLabel(s.domain)}"} ${s.expiresEpochSeconds}`
      );
    }
    lines.push('');
    return lines.join('\n');
  }
}

interface RequestAuditState {
  principalId: string;
  tool?: string;
  error?: string;
}

interface HttpDispatchContext {
  readonly options: StreamableHttpServerOptions;
  readonly metrics: HttpRedMetrics;
  readonly rateLimiter: HttpSlidingWindowRateLimiter;
  readonly auditState: RequestAuditState;
}

function applyOshpHeaders(res: http.ServerResponse): void {
  for (const [header, value] of Object.entries(OSHP_SECURITY_HEADERS)) {
    res.setHeader(header, value);
  }
}

function sendJson(
  res: http.ServerResponse,
  status: number,
  body: Record<string, unknown>,
  extraHeaders: Readonly<Record<string, string>> = {}
): void {
  res.writeHead(status, {
    ...OSHP_SECURITY_HEADERS,
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    ...extraHeaders,
  });
  res.end(JSON.stringify(body));
}

function sendUnauthorized(res: http.ServerResponse, options: StreamableHttpServerOptions): void {
  const origin = options.resourceOrigin ?? `http://${LOOPBACK_V4}`;
  sendJson(
    res,
    401,
    { error: 'UNAUTHORIZED' },
    {
      'www-authenticate': `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource"`,
    }
  );
}

export function normalizeHostHeader(rawHost: string | undefined): string {
  if (rawHost === undefined) {
    return '';
  }
  const trimmed = rawHost.trim().toLowerCase();
  if (trimmed.startsWith('[')) {
    const endBracket = trimmed.indexOf(']');
    return endBracket > 0 ? trimmed.slice(0, endBracket + 1) : '';
  }
  return trimmed.split(':')[0] ?? '';
}

export function normalizeRemoteIp(rawIp: string | undefined): string {
  if (rawIp === undefined) {
    return '';
  }
  return rawIp.startsWith('::ffff:') ? rawIp.slice(7) : rawIp;
}

function isHostAllowed(hostHeader: string | undefined, allowedHosts: readonly string[]): boolean {
  const normalized = normalizeHostHeader(hostHeader);
  return normalized !== '' && allowedHosts.some((entry) => entry.toLowerCase() === normalized);
}

function isClientAllowed(
  remoteAddress: string | undefined,
  allowedCidrs?: readonly string[]
): boolean {
  if (allowedCidrs === undefined || allowedCidrs.length === 0) {
    return true;
  }
  const ip = normalizeRemoteIp(remoteAddress);
  return allowedCidrs.some((cidr) => isIpInCidr(ip, cidr));
}

function isJsonContentType(contentType: string | undefined): boolean {
  if (contentType === undefined) {
    return false;
  }
  return contentType.split(';', 1)[0]!.trim().toLowerCase() === 'application/json';
}

function parseBufferedJson(chunks: readonly Buffer[]): unknown {
  const text = Buffer.concat(chunks).toString('utf8').trim();
  return text === '' ? {} : (JSON.parse(text) as unknown);
}

function readJsonBody(req: http.IncomingMessage): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    const onData = (chunk: Buffer): void => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        req.off('data', onData);
        req.pause();
        reject(new Error('PAYLOAD_TOO_LARGE'));
        return;
      }
      chunks.push(chunk);
    };
    req.on('data', onData);
    req.on('end', () => {
      try {
        resolve(parseBufferedJson(chunks));
      } catch {
        reject(new Error('INVALID_JSON'));
      }
    });
    req.on('error', reject);
  });
}

function buildResourceMetadata(options: StreamableHttpServerOptions): Record<string, unknown> {
  const resource = options.resourceOrigin ?? `http://${LOOPBACK_V4}/mcp`;
  return {
    resource,
    authorization_servers: [...(options.authorizationServers ?? [])],
    scopes_supported: [...NPM_MCP_SCOPES],
    bearer_methods_supported: ['header'],
  };
}

function readToolNameParam(params: unknown): string | undefined {
  if (!params || typeof params !== 'object') {
    return undefined;
  }
  const name = (params as { name?: unknown }).name;
  return typeof name === 'string' ? name : undefined;
}

function extractRequestedToolName(body: unknown): string | undefined {
  if (!body || typeof body !== 'object') {
    return undefined;
  }
  const rpc = body as { method?: unknown; params?: unknown };
  return rpc.method === 'tools/call' ? readToolNameParam(rpc.params) : undefined;
}

function isMutationToolName(toolName: string | undefined): boolean {
  return (
    toolName !== undefined && MUTATION_TOOL_PREFIXES.some((prefix) => toolName.startsWith(prefix))
  );
}

const UNSET_BODY = Symbol('UNSET_BODY');

function sendBodyParseError(res: http.ServerResponse, err: unknown): void {
  const msg = (err as Error).message;
  const isTooLarge = msg === 'PAYLOAD_TOO_LARGE';
  sendJson(res, isTooLarge ? 413 : 400, { error: msg }, isTooLarge ? { connection: 'close' } : {});
}

async function parseMcpBodyOrRespond(
  req: http.IncomingMessage,
  res: http.ServerResponse
): Promise<unknown> {
  if (!isJsonContentType(req.headers['content-type'])) {
    sendJson(res, 415, { error: 'UNSUPPORTED_MEDIA_TYPE' });
    return UNSET_BODY;
  }
  try {
    return await readJsonBody(req);
  } catch (err) {
    sendBodyParseError(res, err);
    return UNSET_BODY;
  }
}

async function executeMcpTransport(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  body: unknown,
  created: ReturnType<typeof createNpmMcpServer>
): Promise<void> {
  const transport = new StreamableHTTPServerTransport({});
  await created.server.connect(transport);
  try {
    await transport.handleRequest(req, res, body);
  } finally {
    await transport.close();
    await created.server.close();
  }
}

async function handleAuthorizedMcpPost(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  principal: ScopedPrincipal,
  ctx: HttpDispatchContext
): Promise<void> {
  const body = await parseMcpBodyOrRespond(req, res);
  if (body === UNSET_BODY) {
    return;
  }
  const toolName = extractRequestedToolName(body);
  if (toolName !== undefined) {
    ctx.auditState.tool = toolName;
  }
  const rateKey = `${normalizeRemoteIp(req.socket.remoteAddress)}:${principal.principalId}`;
  if (!ctx.rateLimiter.allow(rateKey, isMutationToolName(toolName))) {
    sendJson(res, 429, { error: 'TOO_MANY_REQUESTS' }, { 'retry-after': '60' });
    return;
  }
  const created = createNpmMcpServer({
    ...(ctx.options.serverDeps ?? {}),
    runtime: ctx.options.runtime,
    profileOverride: principal.toolsetProfile,
    principalHasMutate: principal.scopes.has('npm:mutate'),
  });
  await executeMcpTransport(req, res, body, created);
}

function getClientIp(req: http.IncomingMessage, options: StreamableHttpServerOptions): string {
  return options.resolveRemoteIp
    ? options.resolveRemoteIp(req)
    : normalizeRemoteIp(req.socket.remoteAddress);
}

function handleHealthzRoute(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  options: StreamableHttpServerOptions
): void {
  const clientIp = getClientIp(req, options);
  if (!isLocalOrPrivateIp(clientIp)) {
    sendJson(res, 403, { error: 'HEALTHZ_PRIVATE_NETWORK_ONLY' });
    return;
  }
  sendJson(res, 200, { status: 'ok', service: PACKAGE_NAME, version: PACKAGE_VERSION });
}

function handlePublicGetRoute(
  pathname: string,
  req: http.IncomingMessage,
  res: http.ServerResponse,
  options: StreamableHttpServerOptions
): boolean {
  if (pathname === '/healthz') {
    handleHealthzRoute(req, res, options);
    return true;
  }
  if (pathname === '/.well-known/oauth-protected-resource') {
    sendJson(res, 200, buildResourceMetadata(options));
    return true;
  }
  return false;
}

function handleMetricsEndpoint(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  ctx: HttpDispatchContext
): void {
  if (req.method !== 'GET') {
    sendJson(res, 405, { error: 'METHOD_NOT_ALLOWED' });
    return;
  }
  const principal = authenticateHttpRequest(req.headers.authorization, ctx.options.auth);
  if (principal === null) {
    sendUnauthorized(res, ctx.options);
    return;
  }
  ctx.auditState.principalId = principal.principalId;
  const certSamples = ctx.options.getCertMetrics ? ctx.options.getCertMetrics() : [];
  res.writeHead(200, {
    ...OSHP_SECURITY_HEADERS,
    'content-type': 'text/plain; version=0.0.4; charset=utf-8',
    'cache-control': 'no-store',
  });
  res.end(ctx.metrics.renderPrometheus(certSamples));
}

async function handleMcpEndpoint(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  ctx: HttpDispatchContext
): Promise<void> {
  if (req.method !== 'POST') {
    sendJson(res, 405, { error: 'METHOD_NOT_ALLOWED' });
    return;
  }
  const principal = authenticateHttpRequest(req.headers.authorization, ctx.options.auth);
  if (principal === null) {
    sendUnauthorized(res, ctx.options);
    return;
  }
  ctx.auditState.principalId = principal.principalId;
  await handleAuthorizedMcpPost(req, res, principal, ctx);
}

function isRequestSourceAllowed(
  req: http.IncomingMessage,
  options: StreamableHttpServerOptions
): boolean {
  const allowedHosts = options.allowedHosts ?? DEFAULT_ALLOWED_HOSTS;
  return (
    isHostAllowed(req.headers.host, allowedHosts) &&
    isClientAllowed(getClientIp(req, options), options.allowedClientCidrs)
  );
}

function extractPathname(rawUrl: string): string {
  const qIdx = rawUrl.indexOf('?');
  return qIdx === -1 ? rawUrl : rawUrl.slice(0, qIdx);
}

async function dispatchAuthorizedPath(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  ctx: HttpDispatchContext
): Promise<void> {
  const pathname = extractPathname(req.url!);
  if (req.method === 'GET' && handlePublicGetRoute(pathname, req, res, ctx.options)) {
    return;
  }
  if (pathname === '/metrics') {
    handleMetricsEndpoint(req, res, ctx);
    return;
  }
  if (pathname === '/mcp') {
    await handleMcpEndpoint(req, res, ctx);
    return;
  }
  sendJson(res, 404, { error: 'NOT_FOUND' });
}

async function routeHttpRequest(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  ctx: HttpDispatchContext
): Promise<void> {
  applyOshpHeaders(res);
  if (!isRequestSourceAllowed(req, ctx.options)) {
    sendJson(res, 403, { error: 'FORBIDDEN_HOST_OR_CLIENT' });
    return;
  }
  const clientIp = normalizeRemoteIp(req.socket.remoteAddress);
  if (extractPathname(req.url!) !== '/mcp' && !ctx.rateLimiter.allow(clientIp, false)) {
    sendJson(res, 429, { error: 'TOO_MANY_REQUESTS' }, { 'retry-after': '60' });
    return;
  }
  await dispatchAuthorizedPath(req, res, ctx);
}

function emitAuditOnFinish(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  startedAt: number,
  ctx: HttpDispatchContext
): void {
  const durationMs = performance.now() - startedAt;
  ctx.metrics.record(res.statusCode, durationMs);
  ctx.options.auditSink?.({
    ts: new Date().toISOString(),
    method: req.method!,
    path: extractPathname(req.url!),
    status: res.statusCode,
    clientIp: normalizeRemoteIp(req.socket.remoteAddress),
    principalId: ctx.auditState.principalId,
    durationMs: Number(durationMs.toFixed(3)),
    ...(ctx.auditState.tool ? { tool: ctx.auditState.tool } : {}),
    ...(ctx.auditState.error ? { error: ctx.auditState.error } : {}),
  });
}

function handleRequestError(
  err: unknown,
  res: http.ServerResponse,
  ctx: HttpDispatchContext
): void {
  const safeMsg = formatRedactedErrorLog(err);
  ctx.auditState.error = safeMsg;
  const logFn = ctx.options.errorLogger ?? ((msg: string) => process.stderr.write(`${msg}\n`));
  logFn(`[mcp-npm-http] unhandled error: ${safeMsg}`);
  /* v8 ignore next 3 */
  if (!res.headersSent) {
    sendJson(res, 500, { error: 'INTERNAL_SERVER_ERROR' });
  }
}

export function createStreamableHttpServer(options: StreamableHttpServerOptions): http.Server {
  assertHttpAuthConfigured(options.auth);
  const metrics = new HttpRedMetrics();
  const rateLimiter = options.rateLimiter ?? new HttpSlidingWindowRateLimiter();
  const server = http.createServer((req, res) => {
    const startedAt = performance.now();
    const ctx: HttpDispatchContext = {
      options,
      metrics,
      rateLimiter,
      auditState: { principalId: 'anonymous' },
    };
    res.once('finish', () => emitAuditOnFinish(req, res, startedAt, ctx));
    void routeHttpRequest(req, res, ctx).catch((err: unknown) => handleRequestError(err, res, ctx));
  });
  server.headersTimeout = HTTP_HEADERS_TIMEOUT_MS;
  server.requestTimeout = HTTP_REQUEST_TIMEOUT_MS;
  server.keepAliveTimeout = HTTP_KEEP_ALIVE_TIMEOUT_MS;
  return server;
}
