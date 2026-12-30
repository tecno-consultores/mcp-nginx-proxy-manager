// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { NpmClient } from '../client/npmClient.js';
import type { NpmInstanceConfig, RuntimeConfig } from '../config/inventory.js';
import { NpmSecurityError } from './errors.js';
import { canonicalizeIpLiteral } from './ipCidr.js';
import { hasControlCharacters, validateStrictUserId } from './validators.js';

export type HostFamily = 'proxy-hosts' | 'redirection-hosts' | 'dead-hosts' | 'streams';
export type DependencyKind = 'certificates' | 'access-lists';

export const ACCOUNT_PATH_PREFIXES: readonly string[] = ['/users', '/settings'];
export const HOST_FAMILIES: readonly HostFamily[] = [
  'proxy-hosts',
  'redirection-hosts',
  'dead-hosts',
  'streams',
];
const DOMAIN_BEARING_FAMILIES = new Set<HostFamily>([
  'proxy-hosts',
  'redirection-hosts',
  'dead-hosts',
]);
const DEPENDENCY_FIELD_MAP: Readonly<Record<DependencyKind, string>> = {
  certificates: 'certificate_id',
  'access-lists': 'access_list_id',
};
const DEPENDENCY_FAMILIES_MAP: Readonly<Record<DependencyKind, readonly HostFamily[]>> = {
  certificates: HOST_FAMILIES,
  'access-lists': ['proxy-hosts'],
};

export class GuardrailRefusalError extends NpmSecurityError {
  readonly control: string;
  readonly remedy: string;

  constructor(options: {
    readonly control: string;
    readonly message: string;
    readonly remedy: string;
  }) {
    super(options.message, `GUARDRAIL_${options.control}`);
    this.name = 'GuardrailRefusalError';
    this.control = options.control;
    this.remedy = options.remedy;
  }
}

function normalizeDomain(domain: string): string {
  const trimmed = domain.trim().toLowerCase().replace(/\.$/, '');
  return canonicalizeIpLiteral(trimmed) ?? trimmed;
}

function wildcardCovers(pattern: string, candidate: string): boolean {
  if (!pattern.startsWith('*.')) {
    return false;
  }
  const suffix = pattern.slice(1);
  return candidate.length > suffix.length && candidate.endsWith(suffix);
}

function domainsOverlap(hostDomain: string, protectedEntry: string): boolean {
  return (
    hostDomain === protectedEntry ||
    wildcardCovers(hostDomain, protectedEntry) ||
    wildcardCovers(protectedEntry, hostDomain)
  );
}

export function matchedProtectedDomains(
  domainNames: unknown,
  protectedDomains: readonly string[]
): string[] {
  if (!Array.isArray(domainNames)) {
    return [];
  }
  const normalizedHostNames = domainNames
    .filter((entry): entry is string => typeof entry === 'string')
    .map(normalizeDomain);
  const hits: string[] = [];
  for (const rawEntry of protectedDomains) {
    const target = normalizeDomain(rawEntry);
    if (normalizedHostNames.some((name) => domainsOverlap(name, target))) {
      hits.push(target);
    }
  }
  return [...new Set(hits)].toSorted((a, b) => a.localeCompare(b));
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function decodeApiPathSafely(raw: string, control: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    throw new GuardrailRefusalError({
      control,
      message: `Upstream path "${raw}" contains malformed percent-encoding.`,
      remedy: 'Use a canonical literal NPM API path without malformed percent-encoding.',
    });
  }
}

function stripQueryAndHash(raw: string): string {
  return raw.split(/[?#]/, 1)[0]!;
}

function hasDotPathSegment(collapsed: string): boolean {
  return collapsed.split('/').some((seg) => seg === '.' || seg === '..');
}

function assertNoUnsafeApiPathChars(value: string, apiPath: string, control: string): void {
  if (hasControlCharacters(value) || value.includes('\\')) {
    throw new GuardrailRefusalError({
      control,
      message: `Upstream path "${apiPath}" contains forbidden control characters or backslashes.`,
      remedy: 'Use a canonical forward-slash NPM API path without control characters or "\\".',
    });
  }
}

function normalizeApiPath(apiPath: string, control: string): string {
  const trimmed = apiPath.trim();
  assertNoUnsafeApiPathChars(trimmed, apiPath, control);
  const decoded = decodeApiPathSafely(stripQueryAndHash(trimmed), control);
  assertNoUnsafeApiPathChars(decoded, apiPath, control);
  const collapsed = decoded.replace(/\/+/g, '/');
  if (hasDotPathSegment(collapsed)) {
    throw new GuardrailRefusalError({
      control,
      message: `Upstream path "${apiPath}" contains forbidden dot-segment path traversal.`,
      remedy: 'Use a canonical literal NPM API path without "." or ".." segments.',
    });
  }
  return collapsed.toLowerCase();
}

export function assertNotTokenOracle(apiPath: string): void {
  const clean = normalizeApiPath(apiPath, 'D13');
  if (clean === '/tokens' || clean.startsWith('/tokens/')) {
    throw new GuardrailRefusalError({
      control: 'D13',
      message: `Upstream path "${apiPath}" is permanently excluded to prevent credential-testing oracle abuse.`,
      remedy: 'Authentication is managed internally by NpmClient; callers never invoke /tokens.',
    });
  }
}

export function assertAuditScopeAllowed(principalHasAudit?: boolean): void {
  if (principalHasAudit === false) {
    throw new GuardrailRefusalError({
      control: 'RBAC_AUDIT_DENIED',
      message: 'Authenticated HTTP principal lacks the required "npm:audit" scope.',
      remedy: 'Authenticate with a secops or admin principal holding npm:audit.',
    });
  }
}

export function assertWriteGates(options: {
  readonly runtime: RuntimeConfig;
  readonly instance: NpmInstanceConfig;
  readonly principalHasMutate?: boolean;
}): void {
  if (!options.runtime.allowWrites) {
    throw new GuardrailRefusalError({
      control: 'READ_ONLY',
      message: 'Mutations are blocked because NPM_ALLOW_WRITES=false (read-only default).',
      remedy: 'Set NPM_ALLOW_WRITES=true and instance allow_writes=true to enable mutations.',
    });
  }
  if (!options.instance.allowWrites) {
    throw new GuardrailRefusalError({
      control: 'INSTANCE_READ_ONLY',
      message: `Mutations are disabled on NPM instance "${options.instance.id}".`,
      remedy: `Set allow_writes: true for instance "${options.instance.id}" in your inventory.`,
    });
  }
  if (options.principalHasMutate === false) {
    throw new GuardrailRefusalError({
      control: 'RBAC_MUTATE_DENIED',
      message: 'Authenticated HTTP principal lacks the required "npm:mutate" scope.',
      remedy: 'Authenticate with an operator or admin principal holding npm:mutate.',
    });
  }
}

function hasCustomAdvancedConfig(
  advancedConfig: string | undefined,
  locations: readonly { readonly advanced_config?: string | undefined }[] | undefined
): boolean {
  if (advancedConfig && advancedConfig.trim().length > 0) {
    return true;
  }
  return Boolean(
    locations?.some(
      (loc) => typeof loc.advanced_config === 'string' && loc.advanced_config.trim().length > 0
    )
  );
}

export function assertAdvancedConfigAllowed(
  runtime: RuntimeConfig,
  advancedConfig: string | undefined,
  locations?: readonly { readonly advanced_config?: string | undefined }[]
): void {
  if (!runtime.allowAdvancedConfig && hasCustomAdvancedConfig(advancedConfig, locations)) {
    throw new GuardrailRefusalError({
      control: 'ADVANCED_CONFIG',
      message: 'Custom Nginx directives in advanced_config are latched off by default.',
      remedy:
        'Set NPM_ALLOW_ADVANCED_CONFIG=true only when custom Nginx directives are explicitly required.',
    });
  }
}

export function isAccountOrSettingsPath(apiPath: string): boolean {
  const normalized = normalizeApiPath(apiPath, 'S6');
  return ACCOUNT_PATH_PREFIXES.some(
    (prefix) => normalized === prefix || normalized.startsWith(`${prefix}/`)
  );
}

export function assertAccountMutationAllowed(runtime: RuntimeConfig, apiPath: string): void {
  if (isAccountOrSettingsPath(apiPath) && !runtime.allowAccountMutation) {
    throw new GuardrailRefusalError({
      control: 'S6',
      message: `Write under "${apiPath}" is latched off by NPM_ALLOW_ACCOUNT_MUTATION=false.`,
      remedy: 'Set NPM_ALLOW_ACCOUNT_MUTATION=true to allow /users or /settings mutations.',
    });
  }
}

export function assertCertExportAllowed(runtime: RuntimeConfig): void {
  if (!runtime.allowCertExport) {
    throw new GuardrailRefusalError({
      control: 'S8',
      message:
        'Certificate download exports private key material and is latched off by NPM_ALLOW_CERT_EXPORT=false.',
      remedy: 'Set NPM_ALLOW_CERT_EXPORT=true only if private key export is explicitly required.',
    });
  }
}

function extractLiveUserEmail(liveUser: unknown, userId: number): string {
  const rawEmail = isPlainRecord(liveUser) ? liveUser.email : undefined;
  const email = typeof rawEmail === 'string' ? rawEmail.trim().toLowerCase() : '';
  if (email.length === 0) {
    throw new GuardrailRefusalError({
      control: 'S7',
      message: `Live /users/${userId} response lacks email; refusing fail-closed under S7.`,
      remedy: 'Inspect or modify the account directly in the Nginx Proxy Manager web UI.',
    });
  }
  return email;
}

export async function assertNotSelfAccount(
  client: NpmClient,
  userId: number | string
): Promise<void> {
  const validated = validateStrictUserId(userId);
  if (validated === 'me') {
    throw new GuardrailRefusalError({
      control: 'S7',
      message:
        'Refused mutation targeting userID="me" (self-account lockout protection, no override).',
      remedy: 'Modify the MCP service account directly in the Nginx Proxy Manager web UI.',
    });
  }
  const liveUser = await client.get<unknown>(`/users/${validated}`);
  const liveEmail = extractLiveUserEmail(liveUser, Number(validated));
  if (liveEmail === client.config.email.trim().toLowerCase()) {
    throw new GuardrailRefusalError({
      control: 'S7',
      message: `Refused mutation targeting user ${validated}, which is the authenticated MCP service account (no override).`,
      remedy: 'Modify the MCP service account directly in the Nginx Proxy Manager web UI.',
    });
  }
}

function isProtectedDomainOverrideActive(runtime: RuntimeConfig): boolean {
  return runtime.allowProtectedDomainOverride;
}

export function assertIncomingProtectedDomainsClear(
  runtime: RuntimeConfig,
  instance: NpmInstanceConfig,
  domainNames: unknown,
  context: string
): void {
  if (isProtectedDomainOverrideActive(runtime)) {
    return;
  }
  const hits = matchedProtectedDomains(domainNames, instance.protectedDomains);
  if (hits.length > 0) {
    throw new GuardrailRefusalError({
      control: 'S1',
      message: `Mutation on ${context} would affect protected domain(s): ${hits.join(', ')}.`,
      remedy:
        'Override with NPM_ALLOW_PROTECTED_DOMAIN_OVERRIDE=true only if MCP access does not traverse this host.',
    });
  }
}

function extractRequiredStreamTarget(forwardingHost: unknown, context: string): string {
  if (typeof forwardingHost !== 'string' || forwardingHost.trim().length === 0) {
    throw new GuardrailRefusalError({
      control: 'S1',
      message: `Stream object on ${context} lacks forwarding_host; refusing fail-closed under S1.`,
      remedy:
        'Inspect streams with npm_list_streams or set NPM_ALLOW_PROTECTED_DOMAIN_OVERRIDE=true if safe.',
    });
  }
  return normalizeDomain(forwardingHost);
}

export function assertStreamTargetClear(
  runtime: RuntimeConfig,
  instance: NpmInstanceConfig,
  forwardingHost: unknown,
  context: string
): void {
  if (isProtectedDomainOverrideActive(runtime)) {
    return;
  }
  const normalizedTarget = extractRequiredStreamTarget(forwardingHost, context);
  const hits = matchedProtectedDomains([normalizedTarget], instance.protectedDomains);
  if (hits.length > 0) {
    throw new GuardrailRefusalError({
      control: 'S1',
      message: `Stream mutation on ${context} targets protected host(s): ${hits.join(', ')}.`,
      remedy:
        'Override with NPM_ALLOW_PROTECTED_DOMAIN_OVERRIDE=true only if MCP access does not traverse this stream.',
    });
  }
}

function assertDomainBearingShape(family: HostFamily, live: Record<string, unknown>): void {
  if (DOMAIN_BEARING_FAMILIES.has(family) && !Array.isArray(live.domain_names)) {
    throw new GuardrailRefusalError({
      control: 'S1',
      message: `Live /nginx/${family} object lacks domain_names; refusing fail-closed under S1.`,
      remedy:
        'Inspect hosts with npm_list_* or npm_get_proxy_host, or set NPM_ALLOW_PROTECTED_DOMAIN_OVERRIDE=true if safe.',
    });
  }
}

function assertLiveHostRecord(
  raw: unknown,
  family: HostFamily,
  hostId: number
): Record<string, unknown> {
  if (!isPlainRecord(raw)) {
    throw new GuardrailRefusalError({
      control: 'S1',
      message: `Live /nginx/${family}/${hostId} response is not an object; refusing fail-closed under S1.`,
      remedy: 'Inspect upstream NPM host state before retrying this mutation.',
    });
  }
  return raw;
}

export async function assertProtectedDomainsClear(
  client: NpmClient,
  runtime: RuntimeConfig,
  family: HostFamily,
  hostId: number
): Promise<Record<string, unknown>> {
  const raw = await client.get<unknown>(`/nginx/${family}/${hostId}`);
  const live = assertLiveHostRecord(raw, family, hostId);
  if (isProtectedDomainOverrideActive(runtime)) {
    return live;
  }
  if (family === 'streams') {
    assertStreamTargetClear(
      runtime,
      client.config,
      live.forwarding_host,
      `/nginx/streams/${hostId}`
    );
    return live;
  }
  assertIncomingProtectedDomainsClear(
    runtime,
    client.config,
    live.domain_names,
    `/nginx/${family}/${hostId}`
  );
  assertDomainBearingShape(family, live);
  return live;
}

interface DependentScanContext {
  readonly family: HostFamily;
  readonly field: string;
  readonly targetId: number;
  readonly protectedDomains: readonly string[];
}

function matchDependentHostRecord(
  raw: unknown,
  field: string,
  targetId: number
): Record<string, unknown> | undefined {
  if (!isPlainRecord(raw)) {
    return undefined;
  }
  return Number(raw[field]) === targetId ? raw : undefined;
}

function assertValidDependentHostDomains(
  host: Record<string, unknown>,
  family: HostFamily
): unknown {
  if (family === 'streams') {
    return [extractRequiredStreamTarget(host.forwarding_host, '/nginx/streams')];
  }
  assertDomainBearingShape(family, host);
  return host.domain_names;
}

function hostProtectedHitsForDep(raw: unknown, ctx: DependentScanContext): string[] {
  const host = matchDependentHostRecord(raw, ctx.field, ctx.targetId);
  if (!host) {
    return [];
  }
  const candidates = assertValidDependentHostDomains(host, ctx.family);
  return matchedProtectedDomains(candidates, ctx.protectedDomains);
}

function assertHostListArray(hosts: unknown, family: HostFamily): readonly unknown[] {
  if (!Array.isArray(hosts)) {
    throw new GuardrailRefusalError({
      control: 'S1',
      message: `Live /nginx/${family} list response is not an array; refusing fail-closed under S1.`,
      remedy:
        'Inspect upstream /nginx host lists or set NPM_ALLOW_PROTECTED_DOMAIN_OVERRIDE=true if safe.',
    });
  }
  return hosts;
}

function findProtectedDependentHits(
  hosts: readonly unknown[],
  ctx: DependentScanContext
): string[] {
  const hits = hosts.flatMap((raw) => hostProtectedHitsForDep(raw, ctx));
  return [...new Set(hits)];
}

export async function assertProtectedDependentsClear(
  client: NpmClient,
  runtime: RuntimeConfig,
  depKind: DependencyKind,
  targetId: number
): Promise<void> {
  if (isProtectedDomainOverrideActive(runtime)) {
    return;
  }
  const field = DEPENDENCY_FIELD_MAP[depKind];
  const families = DEPENDENCY_FAMILIES_MAP[depKind];
  for (const family of families) {
    const rawHosts = await client.get<unknown>(`/nginx/${family}`);
    const hosts = assertHostListArray(rawHosts, family);
    const hits = findProtectedDependentHits(hosts, {
      family,
      field,
      targetId,
      protectedDomains: client.config.protectedDomains,
    });
    if (hits.length > 0) {
      throw new GuardrailRefusalError({
        control: 'S1',
        message: `Refused mutation on ${depKind}/${targetId}: protected domain(s) ${hits.join(', ')} depend on it via ${family}.`,
        remedy:
          'Detach from protected hosts first or override with NPM_ALLOW_PROTECTED_DOMAIN_OVERRIDE=true.',
      });
    }
  }
}
