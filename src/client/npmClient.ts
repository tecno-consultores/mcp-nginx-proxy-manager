// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as tls from 'node:tls';
import { Agent, fetch as undiciFetch, type Dispatcher } from 'undici';
import type { NpmInstanceConfig } from '../config/inventory.js';
import {
  NpmApiError,
  NpmAuthError,
  NpmSecurityError,
  NpmTransportError,
} from '../security/errors.js';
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
const INSPECT_SYMBOL = Symbol.for('nodejs.util.inspect.custom');
const AUTH_ERROR_STATUSES = new Set([400, 401, 403]);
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

function buildTlsConnectOptions(config: NpmInstanceConfig): Record<string, unknown> {
  const opts: Record<string, unknown> = {};
  if (config.tlsCaFile) {
    opts.ca = fs.readFileSync(config.tlsCaFile, 'utf8');
  }
  if (config.tlsFingerprintSha256) {
    const pin = config.tlsFingerprintSha256;
    opts.rejectUnauthorized = false;
    opts.checkServerIdentity = (_host: string, cert: tls.PeerCertificate) =>
      verifyCertPin(cert, pin);
  }
  return opts;
}

export function buildTlsDispatcher(config: NpmInstanceConfig): Dispatcher | undefined {
  const needsCustomTls =
    config.url.startsWith('https://') && Boolean(config.tlsCaFile || config.tlsFingerprintSha256);
  return needsCustomTls ? new Agent({ connect: buildTlsConnectOptions(config) }) : undefined;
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

/* v8 ignore start */
async function performUndiciFetch(
  url: URL,
  init: RequestInit,
  dispatcher: Dispatcher
): Promise<Response> {
  const res = await undiciFetch(url, {
    method: init.method ?? 'GET',
    headers: init.headers as Record<string, string>,
    redirect: 'manual',
    signal: init.signal ?? null,
    ...(typeof init.body === 'string' ? { body: init.body } : {}),
    dispatcher,
  });
  return res;
}
/* v8 ignore stop */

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

  invalidateToken(): void {
    this.token = undefined;
    this.tokenExpiresAt = 0;
  }

  async get<T = unknown>(apiPath: string, query?: QueryParams): Promise<T> {
    return this.request<T>('GET', apiPath, query ? { query } : {});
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
      const existing = await this.get<Record<string, unknown>>(`/nginx/${resource}/${id}`);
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
    const response = await this.sendRaw(method, apiPath, options, token);
    if (response.status === 401 && retryAuth) {
      this.invalidateToken();
      return this.request<T>(method, apiPath, options, false);
    }
    return this.handleApiResponse<T>(method, apiPath, response);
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
    const response = await this.sendRaw('POST', tokenPath, { body: payload });
    if (AUTH_ERROR_STATUSES.has(response.status)) {
      throw new NpmAuthError('Authentication against Nginx Proxy Manager failed.', response.status);
    }
    if (!response.ok) {
      throw new NpmAuthError(`NPM login failed with HTTP ${response.status}.`, response.status);
    }
    return (await response.json()) as TokenApiResponse;
  }

  private async sendRaw(
    method: string,
    apiPath: string,
    options: NpmRequestOptions,
    bearerToken?: string
  ): Promise<Response> {
    const url = buildRequestUrl(this.config.url, apiPath, options.query);
    const headers = buildBaseHeaders(this.config);
    if (bearerToken) {
      headers.Authorization = `Bearer ${bearerToken}`;
    }
    const hasBody = options.body !== undefined;
    if (hasBody) {
      headers['Content-Type'] = 'application/json';
    }
    return this.executeFetch(url, {
      method,
      headers,
      redirect: 'manual',
      signal: AbortSignal.timeout(this.config.timeoutMs),
      ...(hasBody ? { body: JSON.stringify(options.body) } : {}),
    });
  }

  private async executeFetch(url: URL, init: RequestInit): Promise<Response> {
    try {
      const response = this.dispatcher
        ? await performUndiciFetch(url, init, this.dispatcher)
        : await this.fetchFn(url, init);
      this.circuitBreaker.recordSuccess();
      return response;
    } catch (error) {
      this.circuitBreaker.recordFailure();
      throw this.wrapTransportError(error);
    }
  }

  private wrapTransportError(error: unknown): Error {
    if (error instanceof NpmSecurityError) {
      return error;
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

  private async handleApiResponse<T>(
    method: string,
    apiPath: string,
    response: Response
  ): Promise<T> {
    const parsed = parseJsonOrText(await response.text());
    if (!response.ok) {
      const suffix = extractApiErrorMessage(parsed);
      throw new NpmApiError(
        `NPM API ${method} ${apiPath} failed with HTTP ${response.status}${suffix}`,
        response.status
      );
    }
    return parsed as T;
  }
}
