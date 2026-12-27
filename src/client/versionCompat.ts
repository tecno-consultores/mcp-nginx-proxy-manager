// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { NpmValidationError } from '../security/errors.js';
import { validateDomainNames, validateEmail } from '../security/validators.js';

export interface NpmVersionTuple {
  readonly major: number;
  readonly minor: number;
  readonly revision: number;
}

export type MutableResourceKind =
  'proxy-hosts' | 'redirection-hosts' | 'dead-hosts' | 'streams' | 'access-lists';

export const UPDATE_FIELDS: Readonly<Record<MutableResourceKind, ReadonlySet<string>>> = {
  'proxy-hosts': new Set([
    'domain_names',
    'forward_scheme',
    'forward_host',
    'forward_port',
    'certificate_id',
    'ssl_forced',
    'hsts_enabled',
    'hsts_subdomains',
    'trust_forwarded_proto',
    'http2_support',
    'block_exploits',
    'caching_enabled',
    'allow_websocket_upgrade',
    'access_list_id',
    'advanced_config',
    'enabled',
    'meta',
    'locations',
  ]),
  'redirection-hosts': new Set([
    'domain_names',
    'forward_http_code',
    'forward_scheme',
    'forward_domain_name',
    'preserve_path',
    'certificate_id',
    'ssl_forced',
    'hsts_enabled',
    'hsts_subdomains',
    'http2_support',
    'block_exploits',
    'advanced_config',
    'enabled',
    'meta',
  ]),
  'dead-hosts': new Set([
    'domain_names',
    'certificate_id',
    'ssl_forced',
    'hsts_enabled',
    'hsts_subdomains',
    'http2_support',
    'advanced_config',
    'enabled',
    'meta',
  ]),
  streams: new Set([
    'incoming_port',
    'forwarding_host',
    'forwarding_port',
    'tcp_forwarding',
    'udp_forwarding',
    'certificate_id',
    'enabled',
    'meta',
  ]),
  'access-lists': new Set(['name', 'satisfy_any', 'pass_auth', 'items', 'clients']),
};

const CREATE_FIELDS_EXCLUDE = new Set(['enabled']);

function readNumOr(obj: Record<string, unknown>, key: string, fallback: number): number {
  const val = obj[key];
  return typeof val === 'number' ? val : fallback;
}

export function parseNpmVersionResponse(raw: unknown): NpmVersionTuple {
  const versionObj = raw && typeof raw === 'object' ? (raw as { version?: unknown }).version : null;
  if (!versionObj || typeof versionObj !== 'object') {
    return { major: 2, minor: 13, revision: 0 };
  }
  const v = versionObj as Record<string, unknown>;
  return {
    major: readNumOr(v, 'major', 2),
    minor: readNumOr(v, 'minor', 13),
    revision: readNumOr(v, 'revision', 0),
  };
}

export function isVersionAtLeast(current: NpmVersionTuple, major: number, minor: number): boolean {
  return current.major !== major ? current.major > major : current.minor >= minor;
}

export function supportsNativeRestLogs(version: NpmVersionTuple): boolean {
  return isVersionAtLeast(version, 2, 17);
}

export interface LetsEncryptRequestInput {
  readonly domainNames: readonly string[];
  readonly email?: string;
  readonly dnsChallenge?: boolean;
  readonly dnsProvider?: string;
  readonly dnsProviderCredentials?: string;
  readonly propagationSeconds?: number;
}

function assertNonNegativePropagation(prop: number | undefined): void {
  if (prop !== undefined && (!Number.isInteger(prop) || prop < 0)) {
    throw new NpmValidationError('propagation_seconds must be a non-negative integer');
  }
}

function validateDnsChallengeInput(input: LetsEncryptRequestInput): void {
  if (!input.dnsProvider || !input.dnsProviderCredentials) {
    throw new NpmValidationError(
      'dns_challenge requires dns_provider and dns_provider_credentials'
    );
  }
  assertNonNegativePropagation(input.propagationSeconds);
}

function validateHttpChallengeInput(input: LetsEncryptRequestInput): void {
  const hasDnsFields = Boolean(
    input.dnsProvider || input.dnsProviderCredentials || input.propagationSeconds !== undefined
  );
  if (hasDnsFields) {
    throw new NpmValidationError('DNS challenge options require dns_challenge=true');
  }
  if (input.domainNames.some((domain) => domain.startsWith('*.'))) {
    throw new NpmValidationError('Wildcard domains require dns_challenge=true');
  }
}

function appendDnsMeta(meta: Record<string, unknown>, input: LetsEncryptRequestInput): void {
  meta.dns_provider = input.dnsProvider;
  meta.dns_provider_credentials = input.dnsProviderCredentials;
  if (input.propagationSeconds !== undefined) {
    meta.propagation_seconds = input.propagationSeconds;
  }
}

function appendLegacyEmailMeta(
  meta: Record<string, unknown>,
  version: NpmVersionTuple,
  email: string | undefined
): void {
  if (isVersionAtLeast(version, 2, 13)) {
    return;
  }
  if (!email) {
    throw new NpmValidationError("email is required for Let's Encrypt on NPM < 2.13");
  }
  meta.letsencrypt_email = validateEmail(email);
  meta.letsencrypt_agree = true;
}

export function buildLetsEncryptPayload(
  version: NpmVersionTuple,
  input: LetsEncryptRequestInput
): Record<string, unknown> {
  const domains = validateDomainNames(input.domainNames);
  const dnsChallenge = input.dnsChallenge === true;
  const meta: Record<string, unknown> = { dns_challenge: dnsChallenge };
  if (dnsChallenge) {
    validateDnsChallengeInput(input);
    appendDnsMeta(meta, input);
  } else {
    validateHttpChallengeInput(input);
  }
  appendLegacyEmailMeta(meta, version, input.email);
  return { provider: 'letsencrypt', domain_names: domains, meta };
}

function sanitizeAccessEntry(
  entry: unknown,
  allowedKeys: readonly string[]
): Record<string, unknown> {
  if (!entry || typeof entry !== 'object') {
    return {};
  }
  const src = entry as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const key of allowedKeys) {
    if (key in src) {
      out[key] = src[key];
    }
  }
  return out;
}

function sanitizeAccessListEntries(payload: Record<string, unknown>): void {
  if (Array.isArray(payload.items)) {
    payload.items = payload.items.map((item) =>
      sanitizeAccessEntry(item, ['username', 'password'])
    );
  }
  if (Array.isArray(payload.clients)) {
    payload.clients = payload.clients.map((item) =>
      sanitizeAccessEntry(item, ['address', 'directive'])
    );
  }
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function sanitizeMetaForWrite(meta: unknown): Record<string, unknown> {
  if (!isPlainRecord(meta)) {
    return {};
  }
  return Object.fromEntries(
    Object.entries(meta).filter(([k]) => k !== 'nginx_online' && k !== 'nginx_err')
  );
}

function pickAllowedFields(
  merged: Record<string, unknown>,
  allowed: ReadonlySet<string>
): Record<string, unknown> {
  const entries = Object.entries(merged)
    .filter(([key, value]) => allowed.has(key) && value !== undefined)
    .map(([key, value]): [string, unknown] => [
      key,
      key === 'meta' ? sanitizeMetaForWrite(value) : value,
    ]);
  return Object.fromEntries(entries);
}

export function mergeUpdatePayload(
  resource: MutableResourceKind,
  existing: Record<string, unknown>,
  updates: Record<string, unknown>
): Record<string, unknown> {
  const out = pickAllowedFields({ ...existing, ...updates }, UPDATE_FIELDS[resource]);
  if (resource === 'access-lists') {
    sanitizeAccessListEntries(out);
  }
  return out;
}

export function sanitizeCreatePayload(
  resource: MutableResourceKind,
  snapshot: Record<string, unknown>
): Record<string, unknown> {
  const merged = mergeUpdatePayload(resource, snapshot, {});
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(merged)) {
    if (!CREATE_FIELDS_EXCLUDE.has(key)) {
      out[key] = value;
    }
  }
  return out;
}

export class ResourceUpdateMutex {
  private readonly queues = new Map<string, Promise<void>>();

  async runExclusive<T>(key: string, task: () => Promise<T>): Promise<T> {
    const previous = this.queues.get(key) ?? Promise.resolve();
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const nextChain = previous.then(() => gate);
    this.queues.set(key, nextChain);
    await previous;
    try {
      return await task();
    } finally {
      release();
      if (this.queues.get(key) === nextChain) {
        this.queues.delete(key);
      }
    }
  }
}
