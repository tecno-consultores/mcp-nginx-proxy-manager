// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as path from 'node:path';
import type * as tls from 'node:tls';
import { Agent, buildConnector, fetch as undiciFetch, type Dispatcher } from 'undici';
import type { NpmInstanceConfig } from '../config/inventory.js';
import {
  NpmApiError,
  NpmAuthError,
  NpmSecurityError,
  NpmTransportError,
} from '../security/errors.js';
import {
  assertNoParentSymlinkEscape,
  assertNoSymlinkPathComponent,
} from '../security/fileGuard.js';
import { redactErrorMessage } from '../security/redactor.js';
import { InstanceCircuitBreaker } from './circuitBreaker.js';
import { generateTotpCode } from './totp.js';
import {
  mergeUpdatePayload,
  parseNpmVersionResponse,
  ResourceUpdateMutex,
  type MutableResourceKind,
  type NpmVersionTuple,
} from './versionCompat.js';

const TOKEN_REFRESH_MARGIN_MS = 60_000;
const DEFAULT_TOKEN_LIFETIME_MS = 60 * 60 * 1000;
const MAX_CA_FILE_BYTES = 1024 * 1024;
const INSPECT_SYMBOL = Symbol.for('nodejs.util.inspect.custom');
const AUTH_ERROR_STATUSES = new Set([400, 401, 403]);
const GATEWAY_FAILURE_STATUSES = new Set([502, 503, 504]);
const TIMEOUT_NAMES = new Set(['TimeoutError', 'AbortError']);

export type QueryParams = Readonly<Record<string, string | number | boolean | undefined>>;

export interface NpmRequestOptions {
  readonly query?: QueryParams;
  readonly body?: unknown;
}

export interface NpmClientDeps {
  readonly fetchFn?: typeof fetch;
  readonly now?: () => number;
  readonly circuitBreaker?: InstanceCircuitBreaker;
  readonly updateMutex?: ResourceUpdateMutex;
}

interface TokenApiResponse {
  readonly token?: string;
  readonly expires?: string;
  readonly requires_2fa?: boolean;
  readonly requireTwoFactor?: boolean;
  readonly challenge_token?: string;
}

const CA_OPEN_FLAGS = fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK;

function openCaFd(resolved: string): number {
  try {
    return fs.openSync(resolved, CA_OPEN_FLAGS);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ELOOP') {
      throw new NpmSecurityError(`Refusing unsafe TLS CA file: ${resolved}`, 'SYMLINK_BLOCKED');
    }
    throw new NpmSecurityError(`TLS CA file does not exist: ${resolved}`, 'FILE_NOT_FOUND');
  }
}

function readSafeCaBundle(caFile: string): string {
  const resolved = path.resolve(caFile);
  assertNoSymlinkPathComponent(path.dirname(resolved));
  const fd = openCaFd(resolved);
  try {
    assertNoParentSymlinkEscape(resolved);
    const stats = fs.fstatSync(fd);
    if (!stats.isFile() || stats.size > MAX_CA_FILE_BYTES) {
      throw new NpmSecurityError(`Refusing unsafe TLS CA file: ${resolved}`, 'UNSAFE_CA_FILE');
    }
    return fs.readFileSync(fd, 'utf8');
  } finally {
    fs.closeSync(fd);
  }
}

function buildConnectorOptions(config: NpmInstanceConfig): buildConnector.BuildOptions {
  const opts: buildConnector.BuildOptions = {};
  if (config.tlsCaFile) {
    opts.ca = readSafeCaBundle(config.tlsCaFile);
  }
  if (config.tlsFingerprintSha256) {
    opts.maxCachedSessions = 0;
    if (!config.tlsCaFile) {
      opts.rejectUnauthorized = false;
    }
  }
  return opts;
}

function verifySocketPinAndDispatch(
  socket: tls.TLSSocket,
  pin: string,
  cb: buildConnector.Callback
): void {
  const pinErr = verifyCertPin(socket.getPeerCertificate(), pin);
  if (pinErr) {
    socket.destroy(pinErr);
    cb(pinErr, null);
    return;
  }
  cb(null, socket);
}

function buildPinnedConnector(config: NpmInstanceConfig): buildConnector.connector {
  const baseConnect = buildConnector(buildConnectorOptions(config));
  const pin = config.tlsFingerprintSha256;
  if (!pin) {
    return baseConnect;
  }
  return (opts, cb) => {
    baseConnect(opts, (err, socket) => {
      if (err) {
        cb(err, null);
        return;
      }
      verifySocketPinAndDispatch(socket as tls.TLSSocket, pin, cb);
    });
  };
}

export function buildTlsDispatcher(config: NpmInstanceConfig): Dispatcher | undefined {
  const needsCustomTls =
    config.url.startsWith('https://') && Boolean(config.tlsCaFile || config.tlsFingerprintSha256);
  return needsCustomTls ? new Agent({ connect: buildPinnedConnector(config) }) : undefined;
}

export function verifyCertPin(cert: tls.PeerCertificate, expectedHex: string): Error | undefined {
  const actual = (cert.fingerprint256 ?? '').replaceAll(':', '').toLowerCase();
  if (actual.length === 0 || actual !== expectedHex.toLowerCase()) {
    return new NpmSecurityError(
      'TLS SHA-256 TOFU fingerprint mismatch for NPM instance.',
      'TLS_PIN_MISMATCH'
    );
  }
  return undefined;
}

function buildBaseHeaders(config: NpmInstanceConfig): Record<string, string> {
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (config.cfAccessClientId && config.cfAccessClientSecret) {
    headers['CF-Access-Client-Id'] = config.cfAccessClientId;
    headers['CF-Access-Client-Secret'] = config.cfAccessClientSecret;
  }
  return headers;
}

function buildRequestUrl(baseUrl: string, apiPath: string, query?: QueryParams): URL {
  const url = new URL(`${baseUrl}/api${apiPath}`);
  for (const [key, value] of Object.entries(query ?? {})) {
    if (value !== undefined) {
      url.searchParams.set(key, String(value));
    }
  }
  return url;
}

function extractApiErrorMessage(parsed: unknown): string {
  if (parsed && typeof parsed === 'object') {
    const err = (parsed as { error?: { message?: unknown } }).error;
    if (err && typeof err.message === 'string') {
      return `: ${redactErrorMessage(err.message)}`;
    }
  }
  return '';
}

function parseJsonOrText(rawText: string): unknown {
  if (rawText.length === 0) {
    return undefined;
  }
  try {
    return JSON.parse(rawText) as unknown;
  } catch {
    return rawText;
  }
}

async function performUndiciFetch(
  url: URL,
  init: RequestInit,
  dispatcher: Dispatcher
): Promise<Response> {
  return undiciFetch(url, {
    method: init.method ?? 'GET',
    headers: init.headers as Record<string, string>,
    redirect: 'manual',
    signal: init.signal ?? null,
    ...(typeof init.body === 'string' ? { body: init.body } : {}),
    dispatcher,
  });
}

function unwrapSecurityCause(error: unknown): NpmSecurityError | null {
  if (error instanceof NpmSecurityError) {
    return error;
  }
  const cause = error instanceof Error ? (error as { cause?: unknown }).cause : undefined;
  return cause instanceof NpmSecurityError ? cause : null;
}

interface ResolvedClientDeps {
  readonly fetchFn: typeof fetch;
  readonly now: () => number;
  readonly circuitBreaker: InstanceCircuitBreaker;
  readonly updateMutex: ResourceUpdateMutex;
  readonly dispatcher: Dispatcher | undefined;
}

function resolveTransportDeps(config: NpmInstanceConfig, deps: NpmClientDeps) {
  return {
    fetchFn: deps.fetchFn ?? fetch,
    dispatcher: deps.fetchFn ? undefined : buildTlsDispatcher(config),
  };
}

function resolveClientDeps(config: NpmInstanceConfig, deps: NpmClientDeps): ResolvedClientDeps {
  const now = deps.now ?? Date.now;
  return {
    ...resolveTransportDeps(config, deps),
    now,
    circuitBreaker: deps.circuitBreaker ?? new InstanceCircuitBreaker({ now }),
    updateMutex: deps.updateMutex ?? new ResourceUpdateMutex(),
  };
}

function parseTokenJsonSafely(rawText: string): TokenApiResponse {
  try {
    const parsed: unknown = JSON.parse(rawText);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed;
    }
  } catch {
    // Fall through to structured auth error
  }
  throw new NpmAuthError('NPM authentication returned non-JSON response.');
}

interface TransportRequest {
  readonly method: string;
  readonly apiPath: string;
  readonly options?: NpmRequestOptions;
  readonly bearerToken?: string;
}

type RequestOutcome =
  | { readonly kind: 'retry_auth' }
  | { readonly kind: 'done'; readonly status: number; readonly ok: boolean; readonly text: string };

type BinaryOutcome =
  | { readonly kind: 'retry_auth' }
  | { readonly kind: 'error'; readonly status: number }
  | { readonly kind: 'ok'; readonly data: Buffer };

type TokenStepOutcome =
  | { readonly kind: 'error'; readonly status: number }
  | { readonly kind: 'ok'; readonly text: string };

async function cancelBodyQuietly(response: Response): Promise<void> {
  await response.body?.cancel().catch(() => undefined);
}

async function consumeApiTextResponse(
  response: Response,
  retryAuth: boolean
): Promise<RequestOutcome> {
  if (response.status === 401 && retryAuth) {
    await cancelBodyQuietly(response);
    return { kind: 'retry_auth' };
  }
  return { kind: 'done', status: response.status, ok: response.ok, text: await response.text() };
}

async function consumeBinaryResponse(
  response: Response,
  retryAuth: boolean
): Promise<BinaryOutcome> {
  if (response.status === 401 && retryAuth) {
    await cancelBodyQuietly(response);
    return { kind: 'retry_auth' };
  }
  if (!response.ok) {
    await cancelBodyQuietly(response);
    return { kind: 'error', status: response.status };
  }
  return { kind: 'ok', data: Buffer.from(await response.arrayBuffer()) };
}

async function consumeTokenResponse(response: Response): Promise<TokenStepOutcome> {
  if (!response.ok) {
    await cancelBodyQuietly(response);
    return { kind: 'error', status: response.status };
  }
  return { kind: 'ok', text: await response.text() };
}

export class NpmClient {
  readonly config: NpmInstanceConfig;
  readonly circuitBreaker: InstanceCircuitBreaker;
  private readonly fetchFn: typeof fetch;
  private readonly now: () => number;
  private readonly updateMutex: ResourceUpdateMutex;
  private readonly dispatcher: Dispatcher | undefined;
  private token: string | undefined;
  private tokenExpiresAt = 0;
  private pendingLogin: Promise<string> | undefined;
  private cachedVersion: NpmVersionTuple | undefined;

  constructor(config: NpmInstanceConfig, deps: NpmClientDeps = {}) {
    const resolved = resolveClientDeps(config, deps);
    this.config = config;
    this.fetchFn = resolved.fetchFn;
    this.now = resolved.now;
    this.circuitBreaker = resolved.circuitBreaker;
    this.updateMutex = resolved.updateMutex;
    this.dispatcher = resolved.dispatcher;
  }

  toString(): string {
    const state = this.token ? 'authenticated' : 'unauthenticated';
    return `<NpmClient id=${this.config.id} url=${this.config.url} [${state}]>`;
  }

  [INSPECT_SYMBOL](): string {
    return this.toString();
  }

  async close(): Promise<void> {
    if (this.dispatcher) {
      await this.dispatcher.close();
    }
  }

  invalidateToken(failedToken?: string): void {
    if (!failedToken || this.token === failedToken) {
      this.token = undefined;
      this.tokenExpiresAt = 0;
    }
  }

  async get<T = unknown>(apiPath: string, query?: QueryParams): Promise<T> {
    return this.request<T>('GET', apiPath, query ? { query } : {});
  }

  async getBinary(apiPath: string, retryAuth = true): Promise<Buffer> {
    this.circuitBreaker.assertCanRequest(this.config.id);
    const token = await this.ensureToken();
    const outcome = await this.sendAndConsume(
      { method: 'GET', apiPath, bearerToken: token },
      (res) => consumeBinaryResponse(res, retryAuth)
    );
    if (outcome.kind === 'retry_auth') {
      this.invalidateToken(token);
      return this.getBinary(apiPath, false);
    }
    if (outcome.kind === 'error') {
      throw new NpmApiError(
        `NPM API GET ${apiPath} failed with HTTP ${outcome.status}`,
        outcome.status
      );
    }
    return outcome.data;
  }

  async post<T = unknown>(apiPath: string, body?: unknown): Promise<T> {
    return this.request<T>('POST', apiPath, body !== undefined ? { body } : {});
  }

  async put<T = unknown>(apiPath: string, body: unknown): Promise<T> {
    return this.request<T>('PUT', apiPath, { body });
  }

  async delete<T = unknown>(apiPath: string): Promise<T> {
    return this.request<T>('DELETE', apiPath, {});
  }

  async getVersion(): Promise<NpmVersionTuple> {
    if (this.cachedVersion) {
      return this.cachedVersion;
    }
    const root = await this.get<unknown>('/');
    this.cachedVersion = parseNpmVersionResponse(root);
    return this.cachedVersion;
  }

  async updateResourceMerged<T = unknown>(
    resource: MutableResourceKind,
    id: number,
    updates: Record<string, unknown>
  ): Promise<T> {
    const lockKey = `${this.config.id}:${resource}:${id}`;
    return this.updateMutex.runExclusive(lockKey, async () => {
      const query = resource === 'access-lists' ? { expand: 'items,clients' } : undefined;
      const existing = await this.get<Record<string, unknown>>(`/nginx/${resource}/${id}`, query);
      const payload = mergeUpdatePayload(resource, existing, updates);
      return this.put<T>(`/nginx/${resource}/${id}`, payload);
    });
  }

  async request<T = unknown>(
    method: string,
    apiPath: string,
    options: NpmRequestOptions = {},
    retryAuth = true
  ): Promise<T> {
    this.circuitBreaker.assertCanRequest(this.config.id);
    const token = await this.ensureToken();
    const outcome = await this.sendAndConsume(
      { method, apiPath, options, bearerToken: token },
      (res) => consumeApiTextResponse(res, retryAuth)
    );
    if (outcome.kind === 'retry_auth') {
      this.invalidateToken(token);
      return this.request<T>(method, apiPath, options, false);
    }
    return this.handleApiResponse<T>(method, apiPath, outcome);
  }

  private async ensureToken(): Promise<string> {
    if (this.token && this.now() < this.tokenExpiresAt - TOKEN_REFRESH_MARGIN_MS) {
      return this.token;
    }
    this.pendingLogin ??= this.authenticate().finally(() => {
      this.pendingLogin = undefined;
    });
    return this.pendingLogin;
  }

  private async authenticate(): Promise<string> {
    const data = await this.postTokenStep('/tokens', {
      identity: this.config.email,
      secret: this.config.password,
    });
    const finalData = await this.maybeCompleteTwoFactor(data);
    return this.storeToken(finalData);
  }

  private async maybeCompleteTwoFactor(data: TokenApiResponse): Promise<TokenApiResponse> {
    const needs2fa = data.requires_2fa === true || data.requireTwoFactor === true;
    if (!needs2fa) {
      return data;
    }
    if (!this.config.totpSecret || !data.challenge_token) {
      throw new NpmAuthError(
        'NPM user requires 2FA; configure NPM_TOTP_SECRET or use a dedicated non-2FA user.'
      );
    }
    const code = generateTotpCode(this.config.totpSecret, this.now());
    return this.postTokenStep('/tokens/2fa', {
      challenge_token: data.challenge_token,
      code,
    });
  }

  private storeToken(data: TokenApiResponse): string {
    if (!data.token) {
      throw new NpmAuthError('NPM authentication response did not include a JWT token.');
    }
    const parsedExp = data.expires ? Date.parse(data.expires) : Number.NaN;
    this.token = data.token;
    this.tokenExpiresAt = Number.isNaN(parsedExp)
      ? this.now() + DEFAULT_TOKEN_LIFETIME_MS
      : parsedExp;
    return data.token;
  }

  private async postTokenStep(tokenPath: string, payload: unknown): Promise<TokenApiResponse> {
    const outcome = await this.sendAndConsume(
      { method: 'POST', apiPath: tokenPath, options: { body: payload } },
      consumeTokenResponse
    );
    if (outcome.kind === 'error') {
      const msg = AUTH_ERROR_STATUSES.has(outcome.status)
        ? 'Authentication against Nginx Proxy Manager failed.'
        : `NPM login failed with HTTP ${outcome.status}.`;
      throw new NpmAuthError(msg, outcome.status);
    }
    return parseTokenJsonSafely(outcome.text);
  }

  private buildFetchInit(
    method: string,
    options: NpmRequestOptions,
    bearerToken?: string
  ): RequestInit {
    const headers = buildBaseHeaders(this.config);
    if (bearerToken) {
      headers.Authorization = `Bearer ${bearerToken}`;
    }
    const hasBody = options.body !== undefined;
    if (hasBody) {
      headers['Content-Type'] = 'application/json';
    }
    return {
      method,
      headers,
      redirect: 'manual',
      signal: AbortSignal.timeout(this.config.timeoutMs),
      ...(hasBody ? { body: JSON.stringify(options.body) } : {}),
    };
  }

  private async sendAndConsume<T>(
    req: TransportRequest,
    consume: (response: Response) => Promise<T>
  ): Promise<T> {
    const opts = req.options ?? {};
    const url = buildRequestUrl(this.config.url, req.apiPath, opts.query);
    const init = this.buildFetchInit(req.method, opts, req.bearerToken);
    return this.executeTransport(url, init, consume);
  }

  private recordResponseOutcome(status: number): void {
    if (GATEWAY_FAILURE_STATUSES.has(status)) {
      this.circuitBreaker.recordFailure();
      return;
    }
    this.circuitBreaker.recordSuccess();
  }

  private async executeTransport<T>(
    url: URL,
    init: RequestInit,
    consume: (response: Response) => Promise<T>
  ): Promise<T> {
    let response: Response | undefined;
    try {
      response = this.dispatcher
        ? await performUndiciFetch(url, init, this.dispatcher)
        : await this.fetchFn(url, init);
      const result = await consume(response);
      this.recordResponseOutcome(response.status);
      return result;
    } catch (error) {
      if (response) {
        await cancelBodyQuietly(response);
      }
      this.circuitBreaker.recordFailure();
      throw this.wrapTransportError(error);
    }
  }

  private wrapTransportError(error: unknown): Error {
    const secErr = unwrapSecurityCause(error);
    if (secErr) {
      return secErr;
    }
    if (error instanceof Error && TIMEOUT_NAMES.has(error.name)) {
      return new NpmTransportError(
        `Request to NPM instance "${this.config.id}" timed out after ${this.config.timeoutMs}ms.`,
        'TIMEOUT'
      );
    }
    const detail = error instanceof Error ? redactErrorMessage(error.message) : 'Unknown error';
    return new NpmTransportError(
      `Cannot reach NPM instance "${this.config.id}": ${detail}`,
      'TRANSPORT_ERROR'
    );
  }

  private handleApiResponse<T>(
    method: string,
    apiPath: string,
    outcome: Extract<RequestOutcome, { readonly kind: 'done' }>
  ): T {
    const parsed = parseJsonOrText(outcome.text);
    if (!outcome.ok) {
      const suffix = extractApiErrorMessage(parsed);
      throw new NpmApiError(
        `NPM API ${method} ${apiPath} failed with HTTP ${outcome.status}${suffix}`,
        outcome.status
      );
    }
    return parsed as T;
  }
}
