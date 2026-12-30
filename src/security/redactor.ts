// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

export const REDACTED = '[REDACTED]';

export const SENSITIVE_KEYS: ReadonlySet<string> = new Set([
  'certificate_key',
  'dns_provider_credentials',
  'password',
  'password_hash',
  'secret',
  'token',
  'challenge_token',
  'otpauth_url',
  'backup_codes',
  'private_key',
  'jwt',
  'passphrase',
  'hash',
  'authorization',
  'cookie',
  'set-cookie',
  'cf_access_client_secret',
  'cf-access-client-secret',
  'totp_secret',
  'api_key',
  'apikey',
  'api_token',
  'access_token',
  'refresh_token',
  'client_secret',
  'signing_secret',
  'npm_password',
]);

const PEM_BLOCK_RE =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g;
const BEARER_RE = /\b(Bearer)\s+[a-z0-9._~+/=-]{4,}/gi;
const BASIC_AUTH_RE = /\b(Basic)\s+[a-z0-9+/=]{4,}/gi;

function scrubString(input: string): string {
  return input
    .replace(PEM_BLOCK_RE, REDACTED)
    .replace(BEARER_RE, `$1 ${REDACTED}`)
    .replace(BASIC_AUTH_RE, `$1 ${REDACTED}`);
}

function isPlainObject(value: object): value is Record<string, unknown> {
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function redactArray(items: readonly unknown[], memo: Map<object, unknown>): unknown[] {
  const out: unknown[] = [];
  memo.set(items, out);
  for (const item of items) {
    out.push(redactNode(item, memo));
  }
  return out;
}

function redactRecord(
  record: Record<string, unknown>,
  memo: Map<object, unknown>
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  memo.set(record, out);
  for (const [key, val] of Object.entries(record)) {
    out[key] = SENSITIVE_KEYS.has(key.toLowerCase()) ? REDACTED : redactNode(val, memo);
  }
  return out;
}

function getObjectTypeName(value: object): string {
  return value.constructor?.name ?? typeof value;
}

function redactObject(value: object, memo: Map<object, unknown>): unknown {
  const existing = memo.get(value);
  if (existing !== undefined) {
    return existing;
  }
  if (Array.isArray(value)) {
    return redactArray(value, memo);
  }
  if (isPlainObject(value)) {
    return redactRecord(value, memo);
  }
  throw new TypeError(
    `redactOutbound received non-JSON-native object (${getObjectTypeName(value)}); convert to plain JSON first.`
  );
}

const PASS_THROUGH_TYPES = new Set(['number', 'boolean', 'undefined']);

function redactNode(value: unknown, memo: Map<object, unknown>): unknown {
  if (value === null || PASS_THROUGH_TYPES.has(typeof value)) {
    return value;
  }
  if (typeof value === 'string') {
    return scrubString(value);
  }
  if (typeof value === 'object') {
    return redactObject(value, memo);
  }
  throw new TypeError(`redactOutbound received unsupported type (${typeof value}).`);
}

export function redactOutbound(value: unknown): unknown {
  return redactNode(value, new Map<object, unknown>());
}

export function redactErrorMessage(message: string): string {
  return scrubString(message);
}
