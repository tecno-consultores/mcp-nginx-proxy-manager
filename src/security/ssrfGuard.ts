// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as dns from 'node:dns';
import * as net from 'node:net';
import { Agent, fetch as undiciFetch, type Dispatcher } from 'undici';
import { PACKAGE_VERSION } from '../version.js';
import { NpmSecurityError, NpmTransportError } from './errors.js';
import { isBlockedNonPublicIp } from './ipCidr.js';
import { hasControlCharacters } from './validators.js';

export const NPM_DOCS_ORIGIN = 'https://nginxproxymanager.com';
export const NPM_SITEMAP_URL = 'https://nginxproxymanager.com/sitemap.xml';
export const NVD_CVE_API_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
export const NPM_REGISTRY_ORIGIN = 'https://registry.npmjs.org';
export const NPM_PACKAGE_LATEST_PATH = '/@sinfallas/mcp-nginx-proxy-manager/latest';
export const NPM_PACKAGE_LATEST_URL = `${NPM_REGISTRY_ORIGIN}${NPM_PACKAGE_LATEST_PATH}`;
export const MAX_NPM_REGISTRY_BYTES = 64 * 1024;

const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_BYTES = 1024 * 1024;
const DEFAULT_USER_AGENT = `mcp-nginx-proxy-manager/${PACKAGE_VERSION}`;
const REDIRECT_CODES = new Set([301, 302, 303, 307, 308]);

export interface DnsAddressRecord {
  readonly address: string;
  readonly family?: number;
}

export type DnsLookupAllFn = (hostname: string) => Promise<readonly DnsAddressRecord[]>;

export interface ExternalFetchOptions {
  readonly timeoutMs?: number;
  readonly maxBytes?: number;
  readonly maxRedirects?: number;
  readonly offline?: boolean;
  readonly allowedRedirectValidator?: (rawUrl: string) => URL;
  readonly fetchFn?: typeof fetch | undefined;
  readonly dnsLookupFn?: DnsLookupAllFn | undefined;
}

export interface ExternalFetchResponse {
  readonly status: number;
  readonly url: string;
  readonly body: string;
}

function decodeOnce(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    throw new NpmSecurityError('Malformed percent-encoding in external URL.', 'SSRF_BLOCKED');
  }
}

function decodeRepeatedly(raw: string): string {
  let current = raw;
  for (let i = 0; i < 3; i += 1) {
    const next = decodeOnce(current);
    if (next === current) {
      return current;
    }
    current = next;
  }
  return current;
}

function assertCleanInput(raw: string): void {
  if (raw.length === 0 || hasControlCharacters(raw) || raw.includes('\\')) {
    throw new NpmSecurityError(
      'External URL contains forbidden control characters or backslashes.',
      'SSRF_BLOCKED'
    );
  }
}

function assertNoTraversal(pathname: string): void {
  const decoded = decodeRepeatedly(pathname).normalize('NFKC');
  if (decoded.includes('\\') || hasControlCharacters(decoded)) {
    throw new NpmSecurityError('External URL path contains forbidden characters.', 'SSRF_BLOCKED');
  }
  const hasDotSegment = decoded.split('/').some((seg) => seg === '.' || seg === '..');
  if (hasDotSegment) {
    throw new NpmSecurityError('Path traversal detected in external URL.', 'SSRF_BLOCKED');
  }
}

function assertHttpsAndPort(parsed: URL): void {
  if (parsed.protocol !== 'https:') {
    throw new NpmSecurityError('Only HTTPS is permitted for external requests.', 'SSRF_BLOCKED');
  }
  if (parsed.port !== '' && parsed.port !== '443') {
    throw new NpmSecurityError('Only standard HTTPS port 443 is permitted.', 'SSRF_BLOCKED');
  }
}

function assertSafeHttpsHost(parsed: URL, allowedHost: string): void {
  assertHttpsAndPort(parsed);
  if (parsed.username !== '' || parsed.password !== '') {
    throw new NpmSecurityError('Userinfo is forbidden in external URLs.', 'SSRF_BLOCKED');
  }
  const host = parsed.hostname.toLowerCase();
  if (net.isIP(host) !== 0 || host !== allowedHost) {
    throw new NpmSecurityError(`Host '${host}' is not on the external allowlist.`, 'SSRF_BLOCKED');
  }
}

function parseUrlOrThrow(candidate: string, label: string): URL {
  try {
    return new URL(candidate);
  } catch {
    throw new NpmSecurityError(`Invalid ${label}.`, 'SSRF_BLOCKED');
  }
}

function extractRawPath(candidate: string): string {
  const schemeIdx = candidate.indexOf('://');
  if (schemeIdx === -1) {
    return candidate.split(/[?#]/, 1)[0] ?? candidate;
  }
  const pathStart = candidate.indexOf('/', schemeIdx + 3);
  return pathStart === -1 ? '/' : (candidate.slice(pathStart).split(/[?#]/, 1)[0] ?? '/');
}

function buildDocsCandidate(docPathOrUrl: string): string {
  const trimmed = docPathOrUrl.trim();
  assertCleanInput(trimmed);
  if (trimmed.startsWith('http://') || trimmed.startsWith('https://')) {
    return trimmed;
  }
  let cleanRel = trimmed;
  while (cleanRel.startsWith('/')) {
    cleanRel = cleanRel.slice(1);
  }
  return `${NPM_DOCS_ORIGIN}/${cleanRel}`;
}

export function assertAllowedDocsUrl(docPathOrUrl: string): URL {
  const candidate = buildDocsCandidate(docPathOrUrl);
  assertNoTraversal(extractRawPath(candidate));
  const parsed = parseUrlOrThrow(candidate, 'Nginx Proxy Manager docs URL');
  assertSafeHttpsHost(parsed, 'nginxproxymanager.com');
  assertNoTraversal(parsed.pathname);
  return parsed;
}

export function assertAllowedSitemapUrl(rawUrl: string = NPM_SITEMAP_URL): URL {
  assertCleanInput(rawUrl);
  const parsed = parseUrlOrThrow(rawUrl, 'sitemap URL');
  assertSafeHttpsHost(parsed, 'nginxproxymanager.com');
  if (parsed.pathname !== '/sitemap.xml' || parsed.search !== '' || parsed.hash !== '') {
    throw new NpmSecurityError(
      'Only /sitemap.xml is permitted for docs index fetch.',
      'SSRF_BLOCKED'
    );
  }
  return parsed;
}

export function assertAllowedNvdUrl(rawUrl: string): URL {
  assertCleanInput(rawUrl);
  const parsed = parseUrlOrThrow(rawUrl, 'NIST NVD URL');
  assertSafeHttpsHost(parsed, 'services.nvd.nist.gov');
  assertNoTraversal(parsed.pathname);
  if (parsed.pathname !== '/rest/json/cves/2.0') {
    throw new NpmSecurityError(
      'Only /rest/json/cves/2.0 is permitted on services.nvd.nist.gov.',
      'SSRF_BLOCKED'
    );
  }
  return parsed;
}

function isExactNpmRegistryPath(parsed: URL): boolean {
  return parsed.pathname === NPM_PACKAGE_LATEST_PATH && parsed.search === '' && parsed.hash === '';
}

export function assertAllowedNpmRegistryUrl(rawUrl: string = NPM_PACKAGE_LATEST_URL): URL {
  const candidate = rawUrl.trim();
  assertCleanInput(candidate);
  assertNoTraversal(extractRawPath(candidate));
  const parsed = parseUrlOrThrow(candidate, 'npm registry URL');
  assertSafeHttpsHost(parsed, 'registry.npmjs.org');
  if (!isExactNpmRegistryPath(parsed)) {
    throw new NpmSecurityError(
      `External URL '${parsed.origin}${parsed.pathname}' is outside the npm registry allowlist.`,
      'SSRF_BLOCKED'
    );
  }
  return parsed;
}

async function defaultDnsLookup(hostname: string): Promise<readonly DnsAddressRecord[]> {
  return dns.promises.lookup(hostname, { all: true });
}

async function resolvePublicDns(
  hostname: string,
  lookupFn: DnsLookupAllFn
): Promise<readonly DnsAddressRecord[]> {
  const records = await lookupFn(hostname);
  if (records.length === 0) {
    throw new NpmSecurityError(`DNS returned no records for '${hostname}'.`, 'SSRF_BLOCKED');
  }
  if (records.some((record) => isBlockedNonPublicIp(record.address))) {
    throw new NpmSecurityError(
      `DNS for '${hostname}' resolved to blocked non-public IP.`,
      'SSRF_BLOCKED'
    );
  }
  return records;
}

function toLookupEntries(records: readonly DnsAddressRecord[]): dns.LookupAddress[] {
  return records.map((r) => ({
    address: r.address,
    family: r.family ?? (net.isIPv6(r.address) ? 6 : 4),
  }));
}

export function createPinnedDnsAgent(records: readonly DnsAddressRecord[]): Dispatcher {
  const entries = toLookupEntries(records);
  const first = entries[0]!;
  return new Agent({
    connect: {
      lookup: (_host, opts, cb) => {
        if (opts.all) {
          cb(null, entries);
          return;
        }
        cb(null, first.address, first.family);
      },
    },
  });
}

function assertContentLengthWithinCap(response: Response, maxBytes: number): void {
  const contentLen = Number(response.headers.get('content-length') ?? '0');
  if (Number.isFinite(contentLen) && contentLen > maxBytes) {
    throw new NpmTransportError(`Response exceeded ${maxBytes} bytes.`, 'RESPONSE_TOO_LARGE');
  }
}

async function collectBoundedChunks(
  reader: ReadableStreamDefaultReader<Uint8Array>,
  maxBytes: number
): Promise<Uint8Array[]> {
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const step = await reader.read();
    if (step.done) {
      return chunks;
    }
    total += step.value.byteLength;
    if (total > maxBytes) {
      await reader.cancel();
      throw new NpmTransportError(`Response exceeded ${maxBytes} bytes.`, 'RESPONSE_TOO_LARGE');
    }
    chunks.push(step.value);
  }
}

async function readBoundedBody(response: Response, maxBytes: number): Promise<string> {
  assertContentLengthWithinCap(response, maxBytes);
  if (!response.body) {
    return '';
  }
  const reader = response.body.getReader() as ReadableStreamDefaultReader<Uint8Array>;
  const chunks = await collectBoundedChunks(reader, maxBytes);
  return Buffer.concat(chunks).toString('utf8');
}

function resolveNextRedirect(
  currentUrl: URL,
  response: Response,
  validator?: (rawUrl: string) => URL
): URL {
  const location = response.headers.get('location');
  if (!location || !validator) {
    throw new NpmSecurityError('Unexpected or disallowed external redirect.', 'SSRF_BLOCKED');
  }
  return validator(new URL(location, currentUrl).toString());
}

interface FetchLoopContext {
  readonly url: URL;
  readonly redirectsLeft: number;
  readonly timeoutMs: number;
  readonly maxBytes: number;
  readonly customFetchFn?: typeof fetch;
  readonly lookupFn: DnsLookupAllFn;
  readonly allowedRedirectValidator?: (rawUrl: string) => URL;
}

function resolveFetchLimits(options: ExternalFetchOptions) {
  return {
    redirectsLeft: options.maxRedirects ?? 1,
    timeoutMs: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    maxBytes: options.maxBytes ?? DEFAULT_MAX_BYTES,
  };
}

function buildFetchLoopContext(initialUrl: URL, options: ExternalFetchOptions): FetchLoopContext {
  return {
    ...resolveFetchLimits(options),
    url: initialUrl,
    lookupFn: options.dnsLookupFn ?? defaultDnsLookup,
    ...(options.fetchFn ? { customFetchFn: options.fetchFn } : {}),
    ...(options.allowedRedirectValidator
      ? { allowedRedirectValidator: options.allowedRedirectValidator }
      : {}),
  };
}

export async function safeExternalFetch(
  initialUrl: URL,
  options: ExternalFetchOptions = {}
): Promise<ExternalFetchResponse> {
  if (options.offline === true) {
    throw new NpmSecurityError(
      'OFFLINE_MODE_ACTIVE: External fetches are disabled when NPM_OFFLINE=true.',
      'OFFLINE_MODE_ACTIVE'
    );
  }
  return executeExternalLoop(buildFetchLoopContext(initialUrl, options));
}

async function performPinnedExternalGet(
  ctx: FetchLoopContext,
  records: readonly DnsAddressRecord[]
): Promise<Response> {
  const headers = {
    'User-Agent': DEFAULT_USER_AGENT,
    Accept: 'text/html,application/xml,application/json',
  };
  if (ctx.customFetchFn) {
    return ctx.customFetchFn(ctx.url, {
      method: 'GET',
      headers,
      redirect: 'manual',
      signal: AbortSignal.timeout(ctx.timeoutMs),
    });
  }
  const dispatcher = createPinnedDnsAgent(records);
  try {
    return await undiciFetch(ctx.url, {
      method: 'GET',
      headers,
      redirect: 'manual',
      signal: AbortSignal.timeout(ctx.timeoutMs),
      dispatcher,
    });
  } finally {
    await dispatcher.close();
  }
}

async function executeExternalLoop(ctx: FetchLoopContext): Promise<ExternalFetchResponse> {
  const records = await resolvePublicDns(ctx.url.hostname, ctx.lookupFn);
  const response = await performPinnedExternalGet(ctx, records);
  if (REDIRECT_CODES.has(response.status)) {
    return followValidatedRedirect(ctx, response);
  }
  const body = await readBoundedBody(response, ctx.maxBytes);
  return { status: response.status, url: ctx.url.toString(), body };
}

async function followValidatedRedirect(
  ctx: FetchLoopContext,
  response: Response
): Promise<ExternalFetchResponse> {
  await response.body?.cancel().catch(() => undefined);
  if (ctx.redirectsLeft <= 0) {
    throw new NpmSecurityError('External redirect limit exceeded.', 'SSRF_BLOCKED');
  }
  const nextUrl = resolveNextRedirect(ctx.url, response, ctx.allowedRedirectValidator);
  return executeExternalLoop({ ...ctx, url: nextUrl, redirectsLeft: ctx.redirectsLeft - 1 });
}
