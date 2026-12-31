// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as http from 'node:http';
import * as net from 'node:net';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import type { NpmClient } from '../client/npmClient.js';
import type { RuntimeConfig } from '../config/inventory.js';
import {
  HttpSlidingWindowRateLimiter,
  formatRedactedErrorLog,
  type AuditSinkFn,
  type HttpAuditRecord,
} from '../security/httpSecurity.js';
import { isIpInCidr, isLocalOrPrivateIp } from '../security/ipCidr.js';
import {
  NPM_MCP_SCOPES,
  authenticateHttpRequestAsync,
  prepareHttpAuthConfig,
  type HttpAuthConfig,
  type ScopedPrincipal,
} from '../security/rbac.js';
import { DocsIndexCache } from '../services/docsGrounding.js';
import { HybridSafeModePlanner } from '../services/safeMode.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from '../version.js';
import { buildClientsMap, createNpmMcpServer, type NpmMcpServerOptions } from './mcpServer.js';

export interface CertExpiryMetricSample {
  readonly instance: string;
  readonly domain: string;
  readonly expiresEpochSeconds: number;
}

export type CertMetricsProvider = () =>
  readonly CertExpiryMetricSample[] | Promise<readonly CertExpiryMetricSample[]>;

export interface StreamableHttpServerOptions {
  readonly runtime: RuntimeConfig;
  readonly auth: HttpAuthConfig;
  readonly serverDeps?: Omit<
    NpmMcpServerOptions,
    'runtime' | 'profileOverride' | 'principalHasMutate' | 'principalHasAudit'
  >;
  readonly allowedHosts?: readonly string[];
  readonly allowedClientCidrs?: readonly string[];
  readonly resourceOrigin?: string;
  readonly authorizationServers?: readonly string[];
  readonly rateLimiter?: HttpSlidingWindowRateLimiter;
  readonly auditSink?: AuditSinkFn;
  readonly getCertMetrics?: CertMetricsProvider;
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
  'npm_test_',
  'npm_download_',
  'npm_plan_',
  'npm_apply_',
  'npm_manage_',
  'npm_export_',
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
  resource?: string;
  targetId?: string | number;
  error?: string;
}

interface SharedHttpRuntimeState {
  readonly clients: ReadonlyMap<string, NpmClient>;
  readonly planner: HybridSafeModePlanner;
  readonly docsCache: DocsIndexCache;
  readonly ownsClients: boolean;
}

interface HttpDispatchContext {
  readonly options: StreamableHttpServerOptions;
  readonly preparedAuth: HttpAuthConfig;
  readonly shared: SharedHttpRuntimeState;
  readonly metrics: HttpRedMetrics;
  readonly rateLimiter: HttpSlidingWindowRateLimiter;
  readonly auditState: RequestAuditState;
  readonly getServerOrigin: () => string;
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

function sendUnauthorized(res: http.ServerResponse, origin: string): void {
  sendJson(
    res,
    401,
    { error: 'UNAUTHORIZED' },
    {
      'www-authenticate': `Bearer resource_metadata="${origin}/.well-known/oauth-protected-resource"`,
    }
  );
}

const HOST_PORT_RE = /^\d{1,5}$/;
const WHITESPACE_OR_BRACKET_RE = /[\s[\]]/;

function isValidHostPort(portStr: string): boolean {
  if (!HOST_PORT_RE.test(portStr)) {
    return false;
  }
  const port = Number(portStr);
  return port >= 1 && port <= 65_535;
}

function isValidBracketSuffix(rest: string): boolean {
  return rest === '' || (rest.startsWith(':') && isValidHostPort(rest.slice(1)));
}

function normalizeBracketedHost(trimmed: string): string {
  const endBracket = trimmed.indexOf(']');
  if (endBracket <= 1) {
    return '';
  }
  const inner = trimmed.slice(1, endBracket);
  if (net.isIP(inner) !== 6) {
    return '';
  }
  return isValidBracketSuffix(trimmed.slice(endBracket + 1)) ? `[${inner}]` : '';
}

function splitHostAndPort(trimmed: string): string {
  const colonIdx = trimmed.indexOf(':');
  if (colonIdx === -1) {
    return trimmed;
  }
  const host = trimmed.slice(0, colonIdx);
  return host !== '' && isValidHostPort(trimmed.slice(colonIdx + 1)) ? host : '';
}

function normalizeUnbracketedHost(trimmed: string): string {
  if (trimmed === '' || WHITESPACE_OR_BRACKET_RE.test(trimmed)) {
    return '';
  }
  return splitHostAndPort(trimmed);
}

export function normalizeHostHeader(rawHost: string | undefined): string {
  if (rawHost === undefined) {
    return '';
  }
  const trimmed = rawHost.trim().toLowerCase();
  return trimmed.startsWith('[')
    ? normalizeBracketedHost(trimmed)
    : normalizeUnbracketedHost(trimmed);
}

export function normalizeRemoteIp(rawIp: string | undefined): string {
  if (rawIp === undefined) {
    return '';
  }
  return rawIp.startsWith('::ffff:') ? rawIp.slice(7) : rawIp;
}

function normalizeAllowedHostEntry(entry: string): string {
  const trimmed = entry.trim().toLowerCase();
  if (net.isIP(trimmed) === 6) {
    return `[${trimmed}]`;
  }
  return normalizeHostHeader(trimmed);
}

function isHostAllowed(hostHeader: string | undefined, allowedHosts: readonly string[]): boolean {
  const normalized = normalizeHostHeader(hostHeader);
  return (
    normalized !== '' &&
    allowedHosts.some((entry) => normalizeAllowedHostEntry(entry) === normalized)
  );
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

interface BodyReaderState {
  readonly chunks: Buffer[];
  total: number;
  settled: boolean;
  readonly resolve: (value: unknown) => void;
  readonly reject: (err: Error) => void;
}

function rejectBodyOnce(state: BodyReaderState, err: Error): void {
  if (!state.settled) {
    state.settled = true;
    state.reject(err);
  }
}

function finalizeBodyOnce(state: BodyReaderState): void {
  if (state.settled) {
    return;
  }
  state.settled = true;
  try {
    state.resolve(parseBufferedJson(state.chunks));
  } catch {
    state.reject(new Error('INVALID_JSON'));
  }
}

function handleBodyChunk(
  req: http.IncomingMessage,
  state: BodyReaderState,
  chunk: Buffer,
  onData: (chunk: Buffer) => void
): void {
  state.total += chunk.length;
  if (state.total > MAX_BODY_BYTES) {
    req.off('data', onData);
    req.pause();
    rejectBodyOnce(state, new Error('PAYLOAD_TOO_LARGE'));
    return;
  }
  state.chunks.push(chunk);
}

function handleBodyClose(req: http.IncomingMessage, state: BodyReaderState): void {
  if (!req.complete) {
    rejectBodyOnce(state, new Error('REQUEST_ABORTED'));
  }
}

function readJsonBody(req: http.IncomingMessage): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const state: BodyReaderState = { chunks: [], total: 0, settled: false, resolve, reject };
    const onData = (chunk: Buffer): void => handleBodyChunk(req, state, chunk, onData);
    req.on('data', onData);
    req.on('end', () => finalizeBodyOnce(state));
    req.on('error', (err) => rejectBodyOnce(state, err));
    req.on('aborted', () => rejectBodyOnce(state, new Error('REQUEST_ABORTED')));
    req.on('close', () => handleBodyClose(req, state));
  });
}

function buildResourceMetadata(
  options: StreamableHttpServerOptions,
  serverOrigin: string
): Record<string, unknown> {
  return {
    resource: `${serverOrigin}/mcp`,
    authorization_servers: [...(options.authorizationServers ?? [])],
    scopes_supported: [...NPM_MCP_SCOPES],
    bearer_methods_supported: ['header'],
  };
}

interface ParsedToolCallInfo {
  readonly name: string;
  readonly isMutation: boolean;
  readonly resource?: string;
  readonly targetId?: string | number;
}

function isMutationCall(name: string, args: Record<string, unknown> | undefined): boolean {
  if (name === 'npm_diff_config' && args?.mode === 'save_golden') {
    return true;
  }
  return MUTATION_TOOL_PREFIXES.some((prefix) => name.startsWith(prefix));
}

function extractCallResource(args: Record<string, unknown> | undefined): string | undefined {
  if (!args) {
    return undefined;
  }
  for (const key of ['resource_path', 'family', 'target']) {
    if (typeof args[key] === 'string') {
      return args[key];
    }
  }
  return undefined;
}

function extractCallTargetId(args: Record<string, unknown> | undefined): string | undefined {
  if (!args) {
    return undefined;
  }
  for (const key of ['target_id', 'id', 'certificate_id', 'plan_id']) {
    const val = args[key];
    if (typeof val === 'number' || typeof val === 'string') {
      return String(val);
    }
  }
  return undefined;
}

function extractOptionalArgs(raw: unknown): Record<string, unknown> | undefined {
  return raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : undefined;
}

function parseParamsRecord(
  raw: unknown
): { readonly name: string; readonly args: Record<string, unknown> | undefined } | null {
  if (!raw || typeof raw !== 'object') {
    return null;
  }
  const params = raw as { name?: unknown; arguments?: unknown };
  if (typeof params.name !== 'string') {
    return null;
  }
  return { name: params.name, args: extractOptionalArgs(params.arguments) };
}

function extractToolCallParams(
  rpc: unknown
): { readonly name: string; readonly args: Record<string, unknown> | undefined } | null {
  if (!rpc || typeof rpc !== 'object' || Array.isArray(rpc)) {
    return null;
  }
  const obj = rpc as { method?: unknown; params?: unknown };
  return obj.method === 'tools/call' ? parseParamsRecord(obj.params) : null;
}

function parseSingleToolCall(rpc: unknown): ParsedToolCallInfo | null {
  const parsed = extractToolCallParams(rpc);
  if (!parsed) {
    return null;
  }
  const resource = extractCallResource(parsed.args);
  const targetId = extractCallTargetId(parsed.args);
  return {
    name: parsed.name,
    isMutation: isMutationCall(parsed.name, parsed.args),
    ...(resource !== undefined ? { resource } : {}),
    ...(targetId !== undefined ? { targetId } : {}),
  };
}

function analyzeRpcCalls(body: unknown): {
  readonly calls: readonly ParsedToolCallInfo[];
  readonly readCost: number;
  readonly mutationCost: number;
} {
  const items = Array.isArray(body) ? body : [body];
  const calls = items.map(parseSingleToolCall).filter((c): c is ParsedToolCallInfo => c !== null);
  const mutationCost = calls.filter((c) => c.isMutation).length;
  const rawReadCost = Math.max(0, items.length - mutationCost);
  const readCost = mutationCost === 0 ? Math.max(1, rawReadCost) : rawReadCost;
  return { calls, readCost, mutationCost };
}

interface BodyParseFailure {
  readonly ok: false;
  readonly status: number;
  readonly errorBody: Record<string, unknown>;
  readonly destroyOnFinish: boolean;
}

type ParsedMcpBody = { readonly ok: true; readonly body: unknown } | BodyParseFailure;

function isEmptyBatch(body: unknown): boolean {
  return Array.isArray(body) && body.length === 0;
}

function classifyBodyParseError(err: unknown): BodyParseFailure {
  const msg = (err as Error).message;
  if (msg === 'PAYLOAD_TOO_LARGE') {
    return {
      ok: false,
      status: 413,
      errorBody: { error: 'PAYLOAD_TOO_LARGE' },
      destroyOnFinish: true,
    };
  }
  const safeError = msg === 'INVALID_JSON' ? 'INVALID_JSON' : 'Invalid request body.';
  return { ok: false, status: 400, errorBody: { error: safeError }, destroyOnFinish: false };
}

async function parseMcpBody(req: http.IncomingMessage): Promise<ParsedMcpBody> {
  if (!isJsonContentType(req.headers['content-type'])) {
    return {
      ok: false,
      status: 415,
      errorBody: { error: 'UNSUPPORTED_MEDIA_TYPE' },
      destroyOnFinish: false,
    };
  }
  try {
    const body = await readJsonBody(req);
    if (isEmptyBatch(body)) {
      return {
        ok: false,
        status: 400,
        errorBody: {
          error: 'EMPTY_BATCH',
          message: 'JSON-RPC batch array must not be empty.',
        },
        destroyOnFinish: false,
      };
    }
    return { ok: true, body };
  } catch (err) {
    return classifyBodyParseError(err);
  }
}

function sendBodyParseError(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  failure: BodyParseFailure,
  rateLimited: boolean
): void {
  if (failure.destroyOnFinish) {
    res.once('finish', () => req.destroy());
  }
  const closeHdr: Record<string, string> = failure.destroyOnFinish ? { connection: 'close' } : {};
  if (rateLimited) {
    sendJson(res, 429, { error: 'TOO_MANY_REQUESTS' }, { 'retry-after': '60', ...closeHdr });
    return;
  }
  sendJson(res, failure.status, failure.errorBody, closeHdr);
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

function joinUniqueAuditValues(
  values: readonly (string | number | undefined)[]
): string | undefined {
  const unique = [
    ...new Set(values.map((v) => (v === undefined ? '' : String(v).trim())).filter(Boolean)),
  ];
  return unique.length > 0 ? unique.join(',') : undefined;
}

function recordToolAuditMetadata(
  auditState: RequestAuditState,
  calls: readonly ParsedToolCallInfo[]
): void {
  if (calls.length === 0) {
    return;
  }
  auditState.tool = calls.map((c) => c.name).join(',');
  const resource = joinUniqueAuditValues(calls.map((c) => c.resource));
  const targetId = joinUniqueAuditValues(calls.map((c) => c.targetId));
  if (resource !== undefined) {
    auditState.resource = resource;
  }
  if (targetId !== undefined) {
    auditState.targetId = targetId;
  }
}

function checkMcpRateLimits(
  limiter: HttpSlidingWindowRateLimiter,
  rateKey: string,
  readCost: number,
  mutationCost: number
): boolean {
  return limiter.allowDual(rateKey, readCost, mutationCost);
}

async function handleAuthorizedMcpPost(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  principal: ScopedPrincipal,
  ctx: HttpDispatchContext
): Promise<void> {
  const rateKey = `${getClientIp(req, ctx.options)}:${principal.principalId}`;
  const parsed = await parseMcpBody(req);
  if (!parsed.ok) {
    const rateLimited = !ctx.rateLimiter.allow(rateKey, false, 1);
    sendBodyParseError(req, res, parsed, rateLimited);
    return;
  }
  const analyzed = analyzeRpcCalls(parsed.body);
  recordToolAuditMetadata(ctx.auditState, analyzed.calls);
  if (!checkMcpRateLimits(ctx.rateLimiter, rateKey, analyzed.readCost, analyzed.mutationCost)) {
    sendJson(res, 429, { error: 'TOO_MANY_REQUESTS' }, { 'retry-after': '60' });
    return;
  }
  const created = createNpmMcpServer({
    ...(ctx.options.serverDeps ?? {}),
    runtime: ctx.options.runtime,
    clients: ctx.shared.clients,
    planner: ctx.shared.planner,
    docsCache: ctx.shared.docsCache,
    profileOverride: principal.toolsetProfile,
    principalHasMutate: principal.scopes.has('npm:mutate'),
    principalHasAudit: principal.scopes.has('npm:audit'),
  });
  await executeMcpTransport(req, res, parsed.body, created);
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
  ctx: HttpDispatchContext
): boolean {
  if (pathname === '/healthz') {
    handleHealthzRoute(req, res, ctx.options);
    return true;
  }
  if (pathname === '/.well-known/oauth-protected-resource') {
    sendJson(res, 200, buildResourceMetadata(ctx.options, ctx.getServerOrigin()));
    return true;
  }
  return false;
}

async function handleMetricsEndpoint(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  ctx: HttpDispatchContext
): Promise<void> {
  if (req.method !== 'GET') {
    sendJson(res, 405, { error: 'METHOD_NOT_ALLOWED' });
    return;
  }
  const principal = await authenticateHttpRequestAsync(req.headers.authorization, ctx.preparedAuth);
  if (principal === null) {
    sendUnauthorized(res, ctx.getServerOrigin());
    return;
  }
  ctx.auditState.principalId = principal.principalId;
  if (!principal.scopes.has('npm:audit')) {
    sendJson(res, 403, { error: 'FORBIDDEN_SCOPE', required_scope: 'npm:audit' });
    return;
  }
  const certSamples = ctx.options.getCertMetrics ? await ctx.options.getCertMetrics() : [];
  res.writeHead(200, {
    ...OSHP_SECURITY_HEADERS,
    'content-type': 'text/plain; version=0.0.4; charset=utf-8',
    'cache-control': 'no-store',
  });
  res.end(ctx.metrics.renderPrometheus(certSamples));
}

function rejectUnauthenticatedMcp(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  ctx: HttpDispatchContext
): void {
  const unauthKey = `unauth:${getClientIp(req, ctx.options)}`;
  if (!ctx.rateLimiter.allow(unauthKey, false, 1)) {
    sendJson(res, 429, { error: 'TOO_MANY_REQUESTS' }, { 'retry-after': '60' });
    return;
  }
  sendUnauthorized(res, ctx.getServerOrigin());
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
  if (!req.headers.authorization) {
    rejectUnauthenticatedMcp(req, res, ctx);
    return;
  }
  const principal = await authenticateHttpRequestAsync(req.headers.authorization, ctx.preparedAuth);
  if (principal === null) {
    rejectUnauthenticatedMcp(req, res, ctx);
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
  if (req.method === 'GET' && handlePublicGetRoute(pathname, req, res, ctx)) {
    return;
  }
  if (pathname === '/metrics') {
    await handleMetricsEndpoint(req, res, ctx);
    return;
  }
  if (pathname === '/mcp') {
    await handleMcpEndpoint(req, res, ctx);
    return;
  }
  sendJson(res, 404, { error: 'NOT_FOUND' });
}

function isMcpPostRequest(req: http.IncomingMessage): boolean {
  return req.method === 'POST' && extractPathname(req.url!) === '/mcp';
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
  const clientIp = getClientIp(req, ctx.options);
  if (!isMcpPostRequest(req) && !ctx.rateLimiter.allow(clientIp, false)) {
    sendJson(res, 429, { error: 'TOO_MANY_REQUESTS' }, { 'retry-after': '60' });
    return;
  }
  await dispatchAuthorizedPath(req, res, ctx);
}

function buildAuditOptionalFields(
  state: HttpDispatchContext['auditState']
): Partial<Pick<HttpAuditRecord, 'tool' | 'resource' | 'targetId' | 'error'>> {
  const out: { tool?: string; resource?: string; targetId?: string | number; error?: string } = {};
  if (state.tool) {
    out.tool = state.tool;
  }
  if (state.resource) {
    out.resource = state.resource;
  }
  if (state.targetId !== undefined) {
    out.targetId = state.targetId;
  }
  if (state.error) {
    out.error = state.error;
  }
  return out;
}

function logHttpError(options: StreamableHttpServerOptions, prefix: string, err: unknown): string {
  const safeMsg = formatRedactedErrorLog(err);
  const logFn = options.errorLogger ?? ((msg: string) => process.stderr.write(`${msg}\n`));
  logFn(`[mcp-npm-http] ${prefix}: ${safeMsg}`);
  return safeMsg;
}

function invokeAuditSinkSafely(
  options: StreamableHttpServerOptions,
  record: HttpAuditRecord
): void {
  if (!options.auditSink) {
    return;
  }
  try {
    options.auditSink(record);
  } catch (err) {
    logHttpError(options, 'audit sink error', err);
  }
}

function flushAuditSinkSafely(options: StreamableHttpServerOptions): Promise<void> {
  const flush = options.auditSink?.flush;
  if (!flush) {
    return Promise.resolve();
  }
  return Promise.resolve()
    .then(() => flush())
    .catch((err: unknown) => {
      logHttpError(options, 'audit flush error', err);
    });
}

function attachAuditFlushOnClose(server: http.Server, options: StreamableHttpServerOptions): void {
  const originalClose = server.close.bind(server);
  server.close = (cb?: (err?: Error) => void) =>
    originalClose((err?: Error) => {
      void flushAuditSinkSafely(options).finally(() => {
        if (err) {
          cb?.(err);
        } else {
          cb?.();
        }
      });
    });
}

function emitAuditOnFinish(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  startedAt: number,
  ctx: HttpDispatchContext
): void {
  const durationMs = performance.now() - startedAt;
  ctx.metrics.record(res.statusCode, durationMs);
  invokeAuditSinkSafely(ctx.options, {
    ts: new Date().toISOString(),
    method: req.method!,
    path: extractPathname(req.url!),
    status: res.statusCode,
    clientIp: getClientIp(req, ctx.options),
    principalId: ctx.auditState.principalId,
    durationMs: Number(durationMs.toFixed(3)),
    ...buildAuditOptionalFields(ctx.auditState),
  });
}

function handleRequestError(
  err: unknown,
  res: http.ServerResponse,
  ctx: HttpDispatchContext
): void {
  ctx.auditState.error = logHttpError(ctx.options, 'unhandled error', err);
  if (!res.headersSent) {
    sendJson(res, 500, { error: 'INTERNAL_SERVER_ERROR' });
  }
}

function buildPlannerInitOptions(
  signingSecret: string | undefined,
  nowMs: (() => number) | undefined
) {
  return {
    ...(signingSecret ? { signingSecret } : {}),
    ...(nowMs ? { now: nowMs } : {}),
  };
}

function resolveSharedPlanner(options: StreamableHttpServerOptions): HybridSafeModePlanner {
  if (options.serverDeps?.planner) {
    return options.serverDeps.planner;
  }
  return new HybridSafeModePlanner(
    buildPlannerInitOptions(options.runtime.planSigningSecret, options.serverDeps?.nowMs)
  );
}

function createSharedHttpState(options: StreamableHttpServerOptions): SharedHttpRuntimeState {
  const deps = options.serverDeps ?? {};
  const ownsClients = deps.clients === undefined;
  const clients = deps.clients ?? buildClientsMap(options.runtime, deps.clientDeps);
  return {
    clients,
    planner: resolveSharedPlanner(options),
    docsCache: deps.docsCache ?? new DocsIndexCache(),
    ownsClients,
  };
}

function formatBoundAddress(info: net.AddressInfo): string {
  const isWildcard = info.address === '0.0.0.0' || info.address === '::';
  const host = isWildcard ? LOOPBACK_V4 : info.address;
  const formatted = host.includes(':') ? `[${host}]` : host;
  return `http://${formatted}:${info.port}`;
}

function trimTrailingSlashes(value: string): string {
  let out = value.trim();
  while (out.endsWith('/')) {
    out = out.slice(0, -1);
  }
  return out;
}

function normalizeResourceOrigin(raw: string): string {
  const noSlash = trimTrailingSlashes(raw);
  return noSlash.endsWith('/mcp') ? trimTrailingSlashes(noSlash.slice(0, -4)) : noSlash;
}

function resolveServerAddressOrigin(server: http.Server): string {
  const addr = server.address();
  return addr && typeof addr === 'object' ? formatBoundAddress(addr) : `http://${LOOPBACK_V4}`;
}

function resolveBoundOrigin(server: http.Server, explicit?: string): string {
  const normalized = explicit ? normalizeResourceOrigin(explicit) : '';
  return normalized !== '' ? normalized : resolveServerAddressOrigin(server);
}

export function createStreamableHttpServer(options: StreamableHttpServerOptions): http.Server {
  const preparedAuth = prepareHttpAuthConfig(options.auth);
  const shared = createSharedHttpState(options);
  const metrics = new HttpRedMetrics();
  const rateLimiter = options.rateLimiter ?? new HttpSlidingWindowRateLimiter();
  const server = http.createServer((req, res) => {
    const startedAt = performance.now();
    const ctx: HttpDispatchContext = {
      options,
      preparedAuth,
      shared,
      metrics,
      rateLimiter,
      auditState: { principalId: 'anonymous' },
      getServerOrigin: () => resolveBoundOrigin(server, options.resourceOrigin),
    };
    res.once('finish', () => emitAuditOnFinish(req, res, startedAt, ctx));
    void routeHttpRequest(req, res, ctx).catch((err: unknown) => handleRequestError(err, res, ctx));
  });
  server.on('close', () => {
    if (shared.ownsClients) {
      for (const client of shared.clients.values()) {
        void client.close();
      }
    }
  });
  attachAuditFlushOnClose(server, options);
  server.headersTimeout = HTTP_HEADERS_TIMEOUT_MS;
  server.requestTimeout = HTTP_REQUEST_TIMEOUT_MS;
  server.keepAliveTimeout = HTTP_KEEP_ALIVE_TIMEOUT_MS;
  return server;
}
