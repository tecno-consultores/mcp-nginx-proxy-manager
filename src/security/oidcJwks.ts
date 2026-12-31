// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as dns from 'node:dns';
import * as net from 'node:net';
import { fetch as undiciFetch, type Dispatcher } from 'undici';
import { NpmSecurityError, NpmTransportError } from './errors.js';
import { isBlockedNonPublicIp } from './ipCidr.js';
import {
  isStrongJwtPublicKey,
  parseJwtHeaderForLookup,
  verifyJwtWithKey,
  type JwtSupportedAlg,
  type VerifiedJwtClaims,
} from './jwtVerifier.js';
import { createPinnedDnsAgent, type DnsAddressRecord, type DnsLookupAllFn } from './ssrfGuard.js';
import { hasControlCharacters } from './validators.js';

export interface JwksFetchResponse {
  readonly ok: boolean;
  readonly status: number;
  readonly body?: ReadableStream<Uint8Array> | null;
  readonly text: () => Promise<string>;
}

export type JwksFetchFn = (
  url: string,
  init: {
    readonly signal: AbortSignal;
    readonly redirect: 'error';
    readonly dispatcher?: Dispatcher;
  }
) => Promise<JwksFetchResponse>;

export interface OidcJwksConfig {
  readonly jwksUrl: string;
  readonly allowedHosts: readonly string[];
  readonly issuer: string;
  readonly audience: string;
  readonly expectedAlg?: JwtSupportedAlg;
  readonly offlineMode?: boolean;
  readonly allowNonStandardPort?: boolean;
  readonly allowLoopbackForTest?: boolean;
  readonly cacheTtlSeconds?: number;
  readonly refreshCooldownMs?: number;
  readonly staleIfErrorMs?: number;
  readonly maxResponseBytes?: number;
  readonly timeoutMs?: number;
  readonly nowMs?: () => number;
  readonly fetchFn?: JwksFetchFn;
  readonly dnsLookupFn?: DnsLookupAllFn;
}

interface JwkEntry {
  readonly kid?: string;
  readonly kty?: string;
  readonly use?: string;
  readonly alg?: string;
  readonly [key: string]: unknown;
}

interface CachedJwks {
  readonly expiresAtMs: number;
  readonly staleUntilMs: number;
  readonly keys: readonly JwkEntry[];
}

const MAX_CACHE_TTL_SECONDS = 3600;
const DEFAULT_CACHE_TTL_SECONDS = 300;
const DEFAULT_REFRESH_COOLDOWN_MS = 30_000;
const DEFAULT_STALE_IF_ERROR_MS = 15 * 60_000;
const DEFAULT_MAX_JWKS_BYTES = 256 * 1024;
const DEFAULT_TIMEOUT_MS = 10_000;
const MAX_UNKNOWN_KID_ENTRIES = 64;

function defaultJwksFetch(
  url: string,
  init: {
    readonly signal: AbortSignal;
    readonly redirect: 'error';
    readonly dispatcher?: Dispatcher;
  }
): Promise<JwksFetchResponse> {
  return undiciFetch(url, {
    method: 'GET',
    redirect: init.redirect,
    signal: init.signal,
    ...(init.dispatcher ? { dispatcher: init.dispatcher } : {}),
  });
}

function defaultDnsLookup(hostname: string): Promise<readonly DnsAddressRecord[]> {
  return dns.promises.lookup(hostname, { all: true, verbatim: true });
}

function normalizeAllowedHosts(hosts: readonly string[]): Set<string> {
  const out = new Set<string>();
  for (const h of hosts) {
    const clean = h.trim().toLowerCase();
    if (clean.length > 0 && !hasControlCharacters(clean)) {
      out.add(clean);
    }
  }
  return out;
}

function assertCleanJwksInput(raw: string): void {
  if (raw.length === 0 || hasControlCharacters(raw) || raw.includes('\\')) {
    throw new NpmSecurityError(
      'OIDC JWKS URL contains forbidden control characters or backslashes.',
      'SSRF_BLOCKED'
    );
  }
}

function assertNoJwksTraversal(pathname: string): void {
  let decoded: string;
  try {
    decoded = decodeURIComponent(pathname).normalize('NFKC');
  } catch {
    throw new NpmSecurityError('Malformed percent-encoding in OIDC JWKS URL.', 'SSRF_BLOCKED');
  }
  if (decoded.includes('\\') || hasControlCharacters(decoded)) {
    throw new NpmSecurityError('OIDC JWKS URL path contains forbidden characters.', 'SSRF_BLOCKED');
  }
  if (decoded.split('/').some((seg) => seg === '.' || seg === '..')) {
    throw new NpmSecurityError('Path traversal detected in OIDC JWKS URL.', 'SSRF_BLOCKED');
  }
}

function parseHttpsJwksUrl(trimmed: string): URL {
  try {
    return new URL(trimmed);
  } catch {
    throw new NpmSecurityError('Invalid OIDC JWKS URL.', 'SSRF_BLOCKED');
  }
}

function assertJwksPort(parsed: URL, allowNonStandardPort: boolean): void {
  if (allowNonStandardPort || parsed.port === '' || parsed.port === '443') {
    return;
  }
  throw new NpmSecurityError(
    'Only standard HTTPS port 443 is permitted for OIDC JWKS URLs.',
    'SSRF_BLOCKED'
  );
}

function assertJwksSchemeAndPort(parsed: URL, allowNonStandardPort: boolean): void {
  if (parsed.protocol !== 'https:') {
    throw new NpmSecurityError('OIDC JWKS URL must use HTTPS.', 'SSRF_BLOCKED');
  }
  if (parsed.username !== '' || parsed.password !== '') {
    throw new NpmSecurityError('Userinfo is forbidden in OIDC JWKS URLs.', 'SSRF_BLOCKED');
  }
  assertJwksPort(parsed, allowNonStandardPort);
}

function assertJwksHostAllowed(parsed: URL, allowedHosts: readonly string[]): void {
  const allowset = normalizeAllowedHosts(allowedHosts);
  const host = parsed.hostname.toLowerCase();
  if (allowset.size === 0 || !allowset.has(host)) {
    throw new NpmSecurityError(
      `OIDC JWKS host '${host}' is not on the configured allowlist.`,
      'SSRF_BLOCKED'
    );
  }
}

function extractRawUrlPath(rawUrl: string): string {
  const schemeEnd = rawUrl.indexOf('://');
  if (schemeEnd === -1) {
    return rawUrl;
  }
  const pathStart = rawUrl.indexOf('/', schemeEnd + 3);
  if (pathStart === -1) {
    return '/';
  }
  const cut = rawUrl.slice(pathStart).split(/[?#]/, 1)[0] ?? '/';
  return cut;
}

export function assertAllowedJwksUrl(
  rawUrl: string,
  allowedHosts: readonly string[],
  allowNonStandardPort: boolean = false
): URL {
  const trimmed = rawUrl.trim();
  assertCleanJwksInput(trimmed);
  assertNoJwksTraversal(extractRawUrlPath(trimmed));
  const parsed = parseHttpsJwksUrl(trimmed);
  assertJwksSchemeAndPort(parsed, allowNonStandardPort);
  assertNoJwksTraversal(parsed.pathname);
  assertJwksHostAllowed(parsed, allowedHosts);
  return parsed;
}

function isJwkCompatible(jwk: JwkEntry, expectedAlg: JwtSupportedAlg): boolean {
  if (jwk.use !== undefined && jwk.use !== 'sig') {
    return false;
  }
  if (jwk.alg !== undefined && jwk.alg !== expectedAlg) {
    return false;
  }
  return true;
}

function parseJwkKeyObject(jwk: JwkEntry, expectedAlg: JwtSupportedAlg): crypto.KeyObject | null {
  if (!isJwkCompatible(jwk, expectedAlg)) {
    return null;
  }
  try {
    const key = crypto.createPublicKey({ key: jwk as crypto.JsonWebKey, format: 'jwk' });
    return isStrongJwtPublicKey(key, expectedAlg) ? key : null;
  } catch {
    return null;
  }
}

function selectJwk(keys: readonly JwkEntry[], kid?: string): JwkEntry | null {
  if (kid !== undefined) {
    return keys.find((k) => k.kid === kid) ?? null;
  }
  return keys.length === 1 ? (keys[0] ?? null) : null;
}

function parseJwksDocument(rawJson: string): readonly JwkEntry[] {
  const parsed: unknown = JSON.parse(rawJson);
  if (parsed === null || typeof parsed !== 'object') {
    return [];
  }
  const keys = (parsed as Record<string, unknown>).keys;
  return Array.isArray(keys) ? (keys as JwkEntry[]) : [];
}

async function readJwksStreamBounded(
  body: ReadableStream<Uint8Array>,
  maxBytes: number,
  controller: AbortController
): Promise<string> {
  const chunks: Buffer[] = [];
  let total = 0;
  const iterable = body as unknown as AsyncIterable<Uint8Array>;
  for await (const chunk of iterable) {
    const buf = Buffer.from(chunk);
    total += buf.byteLength;
    if (total > maxBytes) {
      controller.abort();
      throw new NpmTransportError(
        `OIDC JWKS response exceeded ${maxBytes} bytes.`,
        'RESPONSE_TOO_LARGE'
      );
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function readJwksResponse(
  res: JwksFetchResponse,
  maxBytes: number,
  controller: AbortController
): Promise<string> {
  if (res.body !== undefined && res.body !== null) {
    return readJwksStreamBounded(res.body, maxBytes, controller);
  }
  const raw = await res.text();
  if (Buffer.byteLength(raw, 'utf8') > maxBytes) {
    throw new NpmTransportError(
      `OIDC JWKS response exceeded ${maxBytes} bytes.`,
      'RESPONSE_TOO_LARGE'
    );
  }
  return raw;
}

function isLoopbackIp(address: string): boolean {
  return address === '127.0.0.1' || address === '::1';
}

async function resolvePinnedJwksDns(
  hostname: string,
  lookupFn: DnsLookupAllFn,
  allowLoopbackForTest: boolean
): Promise<readonly DnsAddressRecord[]> {
  const cleanHost = hostname.replace(/^\[|\]$/g, '');
  const records = await lookupFn(cleanHost);
  if (records.length === 0) {
    throw new NpmSecurityError(
      `DNS returned no records for OIDC JWKS host '${cleanHost}'.`,
      'SSRF_BLOCKED'
    );
  }
  const blocked = records.some(
    (r) => isBlockedNonPublicIp(r.address) && !(allowLoopbackForTest && isLoopbackIp(r.address))
  );
  if (blocked) {
    throw new NpmSecurityError(
      `OIDC JWKS host '${cleanHost}' resolved to a blocked non-public IP.`,
      'SSRF_BLOCKED'
    );
  }
  return records.map((r) => ({
    address: r.address,
    family: r.family ?? (net.isIPv6(r.address) ? 6 : 4),
  }));
}

function clampCacheTtlMs(rawSeconds?: number): number {
  const sec = rawSeconds ?? DEFAULT_CACHE_TTL_SECONDS;
  return Math.min(Math.max(1, Math.trunc(sec)), MAX_CACHE_TTL_SECONDS) * 1000;
}

function resolveJwksBounds(config: OidcJwksConfig): {
  readonly refreshCooldownMs: number;
  readonly staleIfErrorMs: number;
  readonly maxResponseBytes: number;
  readonly timeoutMs: number;
} {
  return {
    refreshCooldownMs: Math.max(0, config.refreshCooldownMs ?? DEFAULT_REFRESH_COOLDOWN_MS),
    staleIfErrorMs: Math.max(0, config.staleIfErrorMs ?? DEFAULT_STALE_IF_ERROR_MS),
    maxResponseBytes: Math.max(1024, config.maxResponseBytes ?? DEFAULT_MAX_JWKS_BYTES),
    timeoutMs: Math.max(250, config.timeoutMs ?? DEFAULT_TIMEOUT_MS),
  };
}

export class OidcJwksVerifier {
  private readonly parsedUrl: URL;
  private readonly expectedAlg: JwtSupportedAlg;
  private readonly issuer: string;
  private readonly audience: string;
  private readonly offlineMode: boolean;
  private readonly allowLoopbackForTest: boolean;
  private readonly cacheTtlMs: number;
  private readonly refreshCooldownMs: number;
  private readonly staleIfErrorMs: number;
  private readonly maxResponseBytes: number;
  private readonly timeoutMs: number;
  private readonly nowMs: () => number;
  private readonly fetchFn: JwksFetchFn;
  private readonly dnsLookupFn: DnsLookupAllFn;
  private readonly usesDefaultFetch: boolean;
  private cache: CachedJwks | null = null;
  private inFlightFetch: Promise<readonly JwkEntry[]> | null = null;
  private lastFailureMs = -Infinity;
  private readonly unknownKidCooldown = new Map<string, number>();

  constructor(config: OidcJwksConfig) {
    this.parsedUrl = assertAllowedJwksUrl(
      config.jwksUrl,
      config.allowedHosts,
      config.allowNonStandardPort === true
    );
    this.expectedAlg = config.expectedAlg ?? 'ES256';
    this.issuer = config.issuer;
    this.audience = config.audience;
    this.offlineMode = config.offlineMode === true;
    this.allowLoopbackForTest = config.allowLoopbackForTest === true;
    this.cacheTtlMs = clampCacheTtlMs(config.cacheTtlSeconds);
    const bounds = resolveJwksBounds(config);
    this.refreshCooldownMs = bounds.refreshCooldownMs;
    this.staleIfErrorMs = bounds.staleIfErrorMs;
    this.maxResponseBytes = bounds.maxResponseBytes;
    this.timeoutMs = bounds.timeoutMs;
    this.nowMs = config.nowMs ?? Date.now;
    this.usesDefaultFetch = config.fetchFn === undefined;
    this.fetchFn = config.fetchFn ?? defaultJwksFetch;
    this.dnsLookupFn = config.dnsLookupFn ?? defaultDnsLookup;
  }

  private getUsableStaleKeys(): readonly JwkEntry[] {
    return this.cache !== null && this.nowMs() <= this.cache.staleUntilMs ? this.cache.keys : [];
  }

  private isInFailureCooldown(): boolean {
    return this.nowMs() - this.lastFailureMs < this.refreshCooldownMs;
  }

  private isKidInCooldown(kid: string): boolean {
    const failedAt = this.unknownKidCooldown.get(kid);
    if (failedAt === undefined) {
      return false;
    }
    if (this.nowMs() - failedAt < this.refreshCooldownMs) {
      return true;
    }
    this.unknownKidCooldown.delete(kid);
    return false;
  }

  private recordUnknownKid(kid: string): void {
    if (this.unknownKidCooldown.size >= MAX_UNKNOWN_KID_ENTRIES) {
      const oldest = this.unknownKidCooldown.keys().next().value;
      if (oldest !== undefined) {
        this.unknownKidCooldown.delete(oldest);
      }
    }
    this.unknownKidCooldown.set(kid, this.nowMs());
  }

  private commitParsedKeys(keys: readonly JwkEntry[]): readonly JwkEntry[] {
    const usable = keys.filter((k) => isJwkCompatible(k, this.expectedAlg));
    if (usable.length === 0) {
      this.lastFailureMs = this.nowMs();
      return this.getUsableStaleKeys();
    }
    const now = this.nowMs();
    this.cache = {
      expiresAtMs: now + this.cacheTtlMs,
      staleUntilMs: now + this.cacheTtlMs + this.staleIfErrorMs,
      keys: usable,
    };
    return usable;
  }

  private handleFetchFailure(err: unknown): readonly JwkEntry[] {
    this.lastFailureMs = this.nowMs();
    const isSecurityErr = err instanceof NpmSecurityError || err instanceof NpmTransportError;
    const stale = this.getUsableStaleKeys();
    if (!isSecurityErr && stale.length > 0) {
      return stale;
    }
    throw err;
  }

  private async invokePinnedFetch(
    signal: AbortSignal,
    records: readonly DnsAddressRecord[]
  ): Promise<JwksFetchResponse> {
    if (!this.usesDefaultFetch) {
      return this.fetchFn(this.parsedUrl.toString(), { signal, redirect: 'error' });
    }
    const dispatcher = createPinnedDnsAgent(records);
    try {
      return await this.fetchFn(this.parsedUrl.toString(), {
        signal,
        redirect: 'error',
        dispatcher,
      });
    } finally {
      void dispatcher.close().catch(() => undefined);
    }
  }

  private async downloadKeys(): Promise<readonly JwkEntry[]> {
    if (this.offlineMode) {
      throw new NpmSecurityError(
        'OFFLINE_MODE_ACTIVE: Remote OIDC JWKS fetch disabled when NPM_OFFLINE=true.',
        'OFFLINE_MODE_ACTIVE'
      );
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const records = await resolvePinnedJwksDns(
        this.parsedUrl.hostname,
        this.dnsLookupFn,
        this.allowLoopbackForTest
      );
      const res = await this.invokePinnedFetch(controller.signal, records);
      if (!res.ok) {
        this.lastFailureMs = this.nowMs();
        return this.getUsableStaleKeys();
      }
      const rawJson = await readJwksResponse(res, this.maxResponseBytes, controller);
      return this.commitParsedKeys(parseJwksDocument(rawJson));
    } catch (err) {
      return this.handleFetchFailure(err);
    } finally {
      clearTimeout(timer);
    }
  }

  private fetchRemoteKeys(): Promise<readonly JwkEntry[]> {
    if (this.inFlightFetch !== null) {
      return this.inFlightFetch;
    }
    const task = this.downloadKeys().finally(() => {
      this.inFlightFetch = null;
    });
    this.inFlightFetch = task;
    return task;
  }

  private async loadCachedOrFetchKeys(): Promise<{
    readonly keys: readonly JwkEntry[];
    readonly fromCache: boolean;
  }> {
    if (this.cache !== null && this.nowMs() < this.cache.expiresAtMs) {
      return { keys: this.cache.keys, fromCache: true };
    }
    if (this.isInFailureCooldown()) {
      return { keys: this.getUsableStaleKeys(), fromCache: true };
    }
    return { keys: await this.fetchRemoteKeys(), fromCache: false };
  }

  private async refreshForUnknownKid(kid: string): Promise<JwkEntry | null> {
    if (this.isInFailureCooldown() || this.isKidInCooldown(kid)) {
      return selectJwk(this.getUsableStaleKeys(), kid);
    }
    const keys = await this.fetchRemoteKeys();
    const match = selectJwk(keys, kid);
    if (match === null) {
      this.recordUnknownKid(kid);
    }
    return match;
  }

  private async resolveMissingKid(kid: string, fromCache: boolean): Promise<JwkEntry | null> {
    if (fromCache) {
      return this.refreshForUnknownKid(kid);
    }
    this.recordUnknownKid(kid);
    return null;
  }

  private async findKeyObject(kid?: string): Promise<crypto.KeyObject | null> {
    const loaded = await this.loadCachedOrFetchKeys();
    let match = selectJwk(loaded.keys, kid);
    if (match === null && kid !== undefined) {
      match = await this.resolveMissingKid(kid, loaded.fromCache);
    }
    return match === null ? null : parseJwkKeyObject(match, this.expectedAlg);
  }

  async verifyToken(token: string): Promise<VerifiedJwtClaims | null> {
    const header = parseJwtHeaderForLookup(token, this.expectedAlg);
    if (!header.valid) {
      return null;
    }
    const key = await this.findKeyObject(header.kid);
    if (key === null) {
      return null;
    }
    return verifyJwtWithKey(token, key, {
      expectedAlg: this.expectedAlg,
      issuer: this.issuer,
      audience: this.audience,
      nowSeconds: () => Math.floor(this.nowMs() / 1000),
    });
  }
}
