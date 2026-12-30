// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { parse as parseYaml } from 'yaml';
import { z } from 'zod';
import { NpmConfigError, NpmSecurityError } from '../security/errors.js';
import { readSecureTextFile } from '../security/fileGuard.js';
import { redactErrorMessage } from '../security/redactor.js';
import { hasControlCharacters, validateEmail } from '../security/validators.js';

export type ToolsetProfile = 'sre-ro' | 'proxy-ops' | 'tls-ops' | 'full';
export type ApprovalMode = 'auto' | 'elicitation-required' | 'code-only';

export interface ProxyDefaults {
  readonly forward_scheme: 'http' | 'https';
  readonly certificate_id: number;
  readonly ssl_forced: boolean;
  readonly hsts_enabled: boolean;
  readonly hsts_subdomains: boolean;
  readonly http2_support: boolean;
  readonly caching_enabled: boolean;
  readonly block_exploits: boolean;
  readonly allow_websocket_upgrade: boolean;
  readonly access_list_id: number;
}

const ProxyDefaultsPatchSchema = z
  .object({
    forward_scheme: z.enum(['http', 'https']).optional(),
    certificate_id: z.number().int().min(0).optional(),
    ssl_forced: z.boolean().optional(),
    hsts_enabled: z.boolean().optional(),
    hsts_subdomains: z.boolean().optional(),
    http2_support: z.boolean().optional(),
    caching_enabled: z.boolean().optional(),
    block_exploits: z.boolean().optional(),
    allow_websocket_upgrade: z.boolean().optional(),
    access_list_id: z.number().int().min(0).optional(),
  })
  .strict();

export const DEFAULT_PROXY_DEFAULTS: Readonly<ProxyDefaults> = Object.freeze({
  forward_scheme: 'http',
  certificate_id: 0,
  ssl_forced: true,
  hsts_enabled: true,
  hsts_subdomains: false,
  http2_support: true,
  caching_enabled: false,
  block_exploits: true,
  allow_websocket_upgrade: true,
  access_list_id: 0,
});

export interface NpmInstanceConfig {
  readonly id: string;
  readonly url: string;
  readonly email: string;
  readonly password: string;
  readonly totpSecret?: string;
  readonly cfAccessClientId?: string;
  readonly cfAccessClientSecret?: string;
  readonly tlsCaFile?: string;
  readonly tlsFingerprintSha256?: string;
  readonly timeoutMs: number;
  readonly allowWrites: boolean;
  readonly protectedDomains: readonly string[];
  readonly logDir?: string;
  readonly proxyDefaults: Readonly<ProxyDefaults>;
}

export interface RuntimeConfig {
  readonly instances: ReadonlyMap<string, NpmInstanceConfig>;
  readonly defaultInstanceId: string;
  readonly toolsetProfile: ToolsetProfile;
  readonly toolsAllow: readonly string[];
  readonly toolsDeny: readonly string[];
  readonly allowWrites: boolean;
  readonly allowAdvancedConfig: boolean;
  readonly allowAccountMutation: boolean;
  readonly allowCertExport: boolean;
  readonly allowProtectedDomainOverride: boolean;
  readonly approvalMode: ApprovalMode;
  readonly offline: boolean;
  readonly protectedDomainsExplicit: boolean;
  readonly outputDir?: string;
  readonly baselinePubkeyPath?: string;
  readonly planSigningSecret?: string;
}

type EnvMap = Readonly<Record<string, string | undefined>>;

const FORBIDDEN_CLEARTEXT_KEYS = new Set([
  'password',
  'password_hash',
  'secret',
  'totp_secret',
  'cf_access_client_secret',
  'cf-access-client-secret',
  'token',
  'api_token',
  'api_key',
  'apikey',
  'access_token',
  'refresh_token',
  'npm_password',
  'certificate_key',
  'private_key',
  'passphrase',
  'jwt',
  'backup_codes',
  'dns_provider_credentials',
  'client_secret',
  'signing_secret',
]);

const BOOL_VALUES = new Map<string, boolean>([
  ['true', true],
  ['1', true],
  ['yes', true],
  ['on', true],
  ['false', false],
  ['0', false],
  ['no', false],
  ['off', false],
]);
const ALLOWED_PROTOCOLS = new Set(['http:', 'https:']);
const VALID_PROFILES = new Set<ToolsetProfile>(['sre-ro', 'proxy-ops', 'tls-ops', 'full']);
const VALID_APPROVALS = new Set<ApprovalMode>(['auto', 'elicitation-required', 'code-only']);
const HEX_64_RE = /^[0-9a-fA-F]{64}$/;
const MIN_SIGNING_SECRET_LEN = 32;

export function parseBoolEnv(raw: string | undefined, fallback: boolean): boolean {
  const trimmed = raw?.trim().toLowerCase() ?? '';
  if (trimmed === '') {
    return fallback;
  }
  const resolved = BOOL_VALUES.get(trimmed);
  if (resolved === undefined) {
    throw new NpmConfigError(`Invalid boolean value "${raw}".`);
  }
  return resolved;
}

export function parseCsvEnv(raw: string | undefined): string[] {
  return (raw ?? '')
    .split(',')
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

function isValidTimeoutMs(value: number): boolean {
  return Number.isInteger(value) && value >= 1000 && value <= 300_000;
}

function parseIntEnv(raw: string | undefined, fallback: number, name: string): number {
  const trimmed = raw?.trim() ?? '';
  if (trimmed === '') {
    return fallback;
  }
  const value = Number(trimmed);
  if (!isValidTimeoutMs(value)) {
    throw new NpmConfigError(`Invalid ${name}: "${raw}" (expected integer 1000..300000).`);
  }
  return value;
}

function trimTrailingSlashes(input: string): string {
  let out = input;
  while (out.endsWith('/')) {
    out = out.slice(0, -1);
  }
  return out;
}

function parseRawUrl(raw: string): URL {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    throw new NpmConfigError('NPM URL must not be empty.');
  }
  try {
    return new URL(trimmed);
  } catch {
    throw new NpmConfigError(`Invalid NPM URL: "${raw}".`);
  }
}

function stripIpv6Brackets(host: string): string {
  return host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
}

function assertValidNpmUrlParts(parsed: URL): void {
  if (!ALLOWED_PROTOCOLS.has(parsed.protocol)) {
    throw new NpmConfigError(`NPM URL must use http:// or https://, got "${parsed.protocol}".`);
  }
  if (parsed.username !== '' || parsed.password !== '') {
    throw new NpmSecurityError(
      'Embedded credentials in NPM_URL are forbidden; use NPM_EMAIL and NPM_PASSWORD.',
      'CLEARTEXT_SECRET_FORBIDDEN'
    );
  }
}

export function normalizeNpmUrl(raw: string): { readonly baseUrl: string; readonly host: string } {
  const parsed = parseRawUrl(raw);
  assertValidNpmUrlParts(parsed);
  if (parsed.search !== '' || parsed.hash !== '') {
    throw new NpmConfigError('NPM URL must not contain query parameters or URL fragments.');
  }
  const noSlash = trimTrailingSlashes(parsed.toString());
  const baseUrl = noSlash.endsWith('/api') ? noSlash.slice(0, -4) : noSlash;
  return { baseUrl, host: stripIpv6Brackets(parsed.hostname.toLowerCase()) };
}

function normalizeFingerprint(raw: string | undefined): string | undefined {
  const trimmed = raw?.trim() ?? '';
  if (trimmed === '') {
    return undefined;
  }
  const compact = trimmed.replaceAll(':', '');
  if (!HEX_64_RE.test(compact)) {
    throw new NpmConfigError('TLS SHA-256 fingerprint must be 64 hex characters.');
  }
  return compact.toLowerCase();
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value && typeof value === 'object' && !Array.isArray(value));
}

function scanValueForCleartext(value: unknown, context: string): void {
  if (Array.isArray(value)) {
    for (const item of value) {
      scanValueForCleartext(item, context);
    }
    return;
  }
  if (isPlainRecord(value)) {
    assertNoCleartextFields(value, context);
  }
}

function assertNoCleartextFields(obj: Record<string, unknown>, context: string): void {
  for (const [key, value] of Object.entries(obj)) {
    if (FORBIDDEN_CLEARTEXT_KEYS.has(key.toLowerCase())) {
      throw new NpmSecurityError(
        `Cleartext secret key "${key}" is forbidden in ${context}; use "*_env" reference instead.`,
        'CLEARTEXT_SECRET_FORBIDDEN'
      );
    }
    scanValueForCleartext(value, context);
  }
}

function optionalNonEmptyString(value: unknown): string | undefined {
  if (typeof value !== 'string') {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function lookupOwnEnvString(env: EnvMap, ref: string): string | undefined {
  if (!Object.hasOwn(env, ref)) {
    return undefined;
  }
  const value: unknown = env[ref];
  return typeof value === 'string' ? value : undefined;
}

function readOptionalEnvRef(env: EnvMap, refName: unknown): string | undefined {
  const ref = optionalNonEmptyString(refName);
  if (!ref) {
    return undefined;
  }
  const val = lookupOwnEnvString(env, ref);
  return val !== undefined && val.trim().length > 0 ? val.trim() : undefined;
}

function readRequiredEnvRef(env: EnvMap, refName: unknown, field: string): string {
  const ref = optionalNonEmptyString(refName);
  if (!ref) {
    throw new NpmConfigError(`Missing required env reference "${field}".`);
  }
  const value = lookupOwnEnvString(env, ref);
  if (!value) {
    throw new NpmConfigError(`Environment variable "${ref}" (${field}) is not set.`);
  }
  return value;
}

function mergeProtectedDomains(
  host: string,
  globalDomains: readonly string[],
  instanceDomains: readonly string[]
): string[] {
  const combined = new Set<string>([host.toLowerCase()]);
  for (const item of [...globalDomains, ...instanceDomains]) {
    const clean = item.trim().toLowerCase().replace(/\.$/, '');
    if (clean.length > 0) {
      combined.add(clean);
    }
  }
  return [...combined];
}

function assignDefinedProxyFields(patch: Record<string, unknown>): ProxyDefaults {
  const merged: Record<string, unknown> = { ...DEFAULT_PROXY_DEFAULTS };
  for (const [key, val] of Object.entries(patch)) {
    if (val !== undefined) {
      merged[key] = val;
    }
  }
  return merged as unknown as ProxyDefaults;
}

function parseProxyDefaults(raw: unknown, instanceId: string): ProxyDefaults {
  if (raw === undefined) {
    return { ...DEFAULT_PROXY_DEFAULTS };
  }
  const parsed = ProxyDefaultsPatchSchema.safeParse(raw);
  if (!parsed.success) {
    throw new NpmConfigError(`Invalid proxy_defaults in inventory instance "${instanceId}".`);
  }
  return assignDefinedProxyFields(parsed.data);
}

function strictOptionalString(value: unknown, fieldLabel: string): string | undefined {
  if (value === undefined) {
    return undefined;
  }
  if (typeof value !== 'string') {
    throw new NpmConfigError(`Invalid "${fieldLabel}" (expected string).`);
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function requireNonEmptyProtectedDomain(item: unknown, instanceId: string): string {
  if (typeof item !== 'string' || item.trim().length === 0) {
    throw new NpmConfigError(
      `Invalid protected_domains entry in inventory instance "${instanceId}" (expected non-empty strings).`
    );
  }
  return item.trim();
}

function parseStrictProtectedDomains(raw: unknown, instanceId: string): string[] {
  if (raw === undefined) {
    return [];
  }
  if (!Array.isArray(raw)) {
    throw new NpmConfigError(
      `Invalid protected_domains in inventory instance "${instanceId}" (expected string array).`
    );
  }
  return raw.map((item) => requireNonEmptyProtectedDomain(item, instanceId));
}

interface OptionalInstanceExtras {
  readonly totpSecret?: string;
  readonly cfAccessClientId?: string;
  readonly cfAccessClientSecret?: string;
  readonly tlsCaFile?: string;
  readonly tlsFingerprintSha256?: string;
  readonly logDir?: string;
}

function pickOptionalExtras(
  raw: Readonly<Record<string, string | undefined>>
): OptionalInstanceExtras {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (typeof v === 'string' && v.length > 0) {
      out[k] = v;
    }
  }
  return out;
}

function extractRecordExtras(
  raw: Record<string, unknown>,
  env: EnvMap,
  instanceId: string
): OptionalInstanceExtras {
  return pickOptionalExtras({
    totpSecret: readOptionalEnvRef(
      env,
      strictOptionalString(raw.totp_secret_env, `${instanceId}.totp_secret_env`)
    ),
    cfAccessClientId: readOptionalEnvRef(
      env,
      strictOptionalString(raw.cf_access_client_id_env, `${instanceId}.cf_access_client_id_env`)
    ),
    cfAccessClientSecret: readOptionalEnvRef(
      env,
      strictOptionalString(
        raw.cf_access_client_secret_env,
        `${instanceId}.cf_access_client_secret_env`
      )
    ),
    tlsCaFile: strictOptionalString(raw.tls_ca_file, `${instanceId}.tls_ca_file`),
    tlsFingerprintSha256: normalizeFingerprint(
      strictOptionalString(raw.tls_fingerprint_sha256, `${instanceId}.tls_fingerprint_sha256`)
    ),
    logDir: strictOptionalString(raw.log_dir, `${instanceId}.log_dir`),
  });
}

function parseRecordTimeout(raw: unknown, instanceId: string): number {
  if (raw === undefined) {
    return 15_000;
  }
  if (typeof raw !== 'number' || !isValidTimeoutMs(raw)) {
    throw new NpmConfigError(
      `Invalid timeout_ms for instance "${instanceId}" (expected integer 1000..300000).`
    );
  }
  return raw;
}

interface BuiltInstanceResult {
  readonly instance: NpmInstanceConfig;
  readonly hasExplicitProtected: boolean;
}

interface LoadedInstances {
  readonly instances: Map<string, NpmInstanceConfig>;
  readonly defaultId: string;
  readonly hasExplicitProtected: boolean;
}

function buildInstanceFromRecord(
  id: string,
  raw: Record<string, unknown>,
  env: EnvMap,
  globalProtected: readonly string[]
): BuiltInstanceResult {
  assertNoCleartextFields(raw, `inventory instance "${id}"`);
  const { baseUrl, host } = normalizeNpmUrl(optionalNonEmptyString(raw.url) ?? '');
  const email = validateEmail(optionalNonEmptyString(raw.email) ?? '');
  const password = readRequiredEnvRef(env, raw.password_env, `${id}.password_env`);
  const instanceProtected = parseStrictProtectedDomains(raw.protected_domains, id);
  return {
    hasExplicitProtected: instanceProtected.length > 0,
    instance: {
      id,
      url: baseUrl,
      email,
      password,
      timeoutMs: parseRecordTimeout(raw.timeout_ms, id),
      allowWrites: raw.allow_writes === true,
      protectedDomains: mergeProtectedDomains(host, globalProtected, instanceProtected),
      proxyDefaults: parseProxyDefaults(raw.proxy_defaults, id),
      ...extractRecordExtras(raw, env, id),
    },
  };
}

function assertValidInstanceId(id: string): void {
  if (id.trim().length === 0 || /\s/.test(id) || hasControlCharacters(id)) {
    throw new NpmConfigError(
      'Inventory instance ID must be non-empty without whitespace or control characters.'
    );
  }
}

function resolveDefaultInstanceId(
  instances: ReadonlyMap<string, NpmInstanceConfig>,
  requested: string | undefined
): string {
  const firstId = instances.keys().next().value;
  if (firstId === undefined) {
    throw new NpmConfigError('Inventory file contains zero instances.');
  }
  const defaultId = requested ?? firstId;
  if (!instances.has(defaultId)) {
    throw new NpmConfigError(`default_instance "${defaultId}" not found in inventory.`);
  }
  return defaultId;
}

function parseInstancesMap(
  rawInstances: Record<string, unknown>,
  defaultRequested: string | undefined,
  env: EnvMap,
  globalProtected: readonly string[]
): LoadedInstances {
  const instances = new Map<string, NpmInstanceConfig>();
  let hasExplicitProtected = globalProtected.length > 0;
  for (const [id, entry] of Object.entries(rawInstances)) {
    assertValidInstanceId(id);
    if (!isPlainRecord(entry)) {
      throw new NpmConfigError(`Inventory instance "${id}" must be an object.`);
    }
    const built = buildInstanceFromRecord(id, entry, env, globalProtected);
    instances.set(id, built.instance);
    hasExplicitProtected = hasExplicitProtected || built.hasExplicitProtected;
  }
  return {
    instances,
    defaultId: resolveDefaultInstanceId(instances, defaultRequested),
    hasExplicitProtected,
  };
}

function parseYamlObject(rawText: string, filePath: string): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = parseYaml(rawText);
  } catch (err) {
    const detail = redactErrorMessage(String(err));
    throw new NpmConfigError(`Failed to parse inventory YAML "${filePath}": ${detail}`);
  }
  if (!isPlainRecord(parsed)) {
    throw new NpmConfigError('Inventory file must be a YAML/JSON object.');
  }
  return parsed;
}

function loadFleetInventory(
  inventoryFile: string,
  env: EnvMap,
  globalProtected: readonly string[]
): LoadedInstances {
  const parsed = parseYamlObject(readSecureTextFile(inventoryFile), inventoryFile);
  assertNoCleartextFields(parsed, 'inventory root');
  if (!isPlainRecord(parsed.instances)) {
    throw new NpmConfigError('Inventory file must define an "instances" mapping.');
  }
  return parseInstancesMap(
    parsed.instances,
    optionalNonEmptyString(parsed.default_instance),
    env,
    globalProtected
  );
}

function extractSingleEnvExtras(env: EnvMap): OptionalInstanceExtras {
  return pickOptionalExtras({
    totpSecret: optionalNonEmptyString(env.NPM_TOTP_SECRET),
    cfAccessClientId: optionalNonEmptyString(env.CF_ACCESS_CLIENT_ID),
    cfAccessClientSecret: optionalNonEmptyString(env.CF_ACCESS_CLIENT_SECRET),
    tlsCaFile: optionalNonEmptyString(env.NPM_TLS_CA_FILE),
    tlsFingerprintSha256: normalizeFingerprint(env.NPM_TLS_FINGERPRINT_SHA256),
    logDir: optionalNonEmptyString(env.NPM_LOG_DIR),
  });
}

function loadSingleInstance(env: EnvMap, globalProtected: readonly string[]): LoadedInstances {
  const { baseUrl, host } = normalizeNpmUrl(env.NPM_URL ?? '');
  const email = validateEmail((env.NPM_EMAIL ?? '').trim());
  const password = env.NPM_PASSWORD ?? '';
  if (password.length === 0) {
    throw new NpmConfigError('NPM_PASSWORD is required when NPM_INVENTORY_FILE is not set.');
  }
  const instance: NpmInstanceConfig = {
    id: 'default',
    url: baseUrl,
    email,
    password,
    timeoutMs: parseIntEnv(env.NPM_TIMEOUT_MS, 15_000, 'NPM_TIMEOUT_MS'),
    allowWrites: parseBoolEnv(env.NPM_ALLOW_WRITES, false),
    protectedDomains: mergeProtectedDomains(host, globalProtected, []),
    proxyDefaults: { ...DEFAULT_PROXY_DEFAULTS },
    ...extractSingleEnvExtras(env),
  };
  return {
    instances: new Map([['default', instance]]),
    defaultId: 'default',
    hasExplicitProtected: globalProtected.length > 0,
  };
}

function parseProfile(raw: string | undefined): ToolsetProfile {
  const value = (raw?.trim() || 'sre-ro') as ToolsetProfile;
  if (!VALID_PROFILES.has(value)) {
    throw new NpmConfigError(`Invalid NPM_TOOLSET_PROFILE "${value}".`);
  }
  return value;
}

function parseApprovalMode(raw: string | undefined): ApprovalMode {
  const value = (raw?.trim() || 'auto') as ApprovalMode;
  if (!VALID_APPROVALS.has(value)) {
    throw new NpmConfigError(`Invalid NPM_APPROVAL_MODE "${value}".`);
  }
  return value;
}

function parsePlanSigningSecret(raw: string | undefined): string | undefined {
  const secret = optionalNonEmptyString(raw);
  if (secret !== undefined && secret.length < MIN_SIGNING_SECRET_LEN) {
    throw new NpmSecurityError(
      `NPM_PLAN_SIGNING_SECRET must be at least ${MIN_SIGNING_SECRET_LEN} characters.`,
      'WEAK_PLAN_SIGNING_SECRET'
    );
  }
  return secret;
}

function parseProtectedDomainOverride(env: EnvMap, warnFn: (msg: string) => void): boolean {
  if (optionalNonEmptyString(env.NPM_ALLOW_PROTECTED_DOMAIN_OVERRIDE) !== undefined) {
    return parseBoolEnv(env.NPM_ALLOW_PROTECTED_DOMAIN_OVERRIDE, false);
  }
  if (optionalNonEmptyString(env.NPM_ALLOW_SELF_MUTATION) !== undefined) {
    warnFn(
      '[mcp-nginx-proxy-manager] DEPRECATED: NPM_ALLOW_SELF_MUTATION only overrides S1 protected domains (never S7); migrate to NPM_ALLOW_PROTECTED_DOMAIN_OVERRIDE.'
    );
    return parseBoolEnv(env.NPM_ALLOW_SELF_MUTATION, false);
  }
  return false;
}

function buildOptionalRuntimePaths(env: EnvMap) {
  const outputDir = optionalNonEmptyString(env.NPM_OUTPUT_DIR);
  const baselinePubkeyPath = optionalNonEmptyString(env.NPM_BASELINE_PUBKEY_PATH);
  const planSigningSecret = parsePlanSigningSecret(env.NPM_PLAN_SIGNING_SECRET);
  return {
    ...(outputDir !== undefined ? { outputDir } : {}),
    ...(baselinePubkeyPath !== undefined ? { baselinePubkeyPath } : {}),
    ...(planSigningSecret !== undefined ? { planSigningSecret } : {}),
  };
}

export function loadRuntimeConfig(
  env: EnvMap = process.env,
  warnFn: (msg: string) => void = (msg) => {
    process.stderr.write(`${msg}\n`);
  }
): RuntimeConfig {
  const globalProtected = parseCsvEnv(env.NPM_PROTECTED_DOMAINS);
  const inventoryFile = optionalNonEmptyString(env.NPM_INVENTORY_FILE);
  const loaded = inventoryFile
    ? loadFleetInventory(inventoryFile, env, globalProtected)
    : loadSingleInstance(env, globalProtected);

  return {
    instances: loaded.instances,
    defaultInstanceId: loaded.defaultId,
    toolsetProfile: parseProfile(env.NPM_TOOLSET_PROFILE),
    toolsAllow: parseCsvEnv(env.NPM_TOOLS_ALLOW),
    toolsDeny: parseCsvEnv(env.NPM_TOOLS_DENY),
    allowWrites: parseBoolEnv(env.NPM_ALLOW_WRITES, false),
    allowAdvancedConfig: parseBoolEnv(env.NPM_ALLOW_ADVANCED_CONFIG, false),
    allowAccountMutation: parseBoolEnv(env.NPM_ALLOW_ACCOUNT_MUTATION, false),
    allowCertExport: parseBoolEnv(env.NPM_ALLOW_CERT_EXPORT, false),
    allowProtectedDomainOverride: parseProtectedDomainOverride(env, warnFn),
    approvalMode: parseApprovalMode(env.NPM_APPROVAL_MODE),
    offline: parseBoolEnv(env.NPM_OFFLINE, false),
    protectedDomainsExplicit: loaded.hasExplicitProtected,
    ...buildOptionalRuntimePaths(env),
  };
}
