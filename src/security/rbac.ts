// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';
import type { ToolsetProfile } from '../config/inventory.js';
import { NpmConfigError, NpmSecurityError } from './errors.js';
import { readSecureTextFile } from './fileGuard.js';
import {
  assertStrongJwtPublicKey,
  createJwtPublicKeyObject,
  verifyPemJwt,
  type JwtSupportedAlg,
  type VerifiedJwtClaims,
} from './jwtVerifier.js';
import { OidcJwksVerifier, type JwksFetchFn } from './oidcJwks.js';
import { redactErrorMessage } from './redactor.js';
import type { DnsLookupAllFn } from './ssrfGuard.js';
import { hasControlCharacters } from './validators.js';

export const NPM_TOOLSET_PROFILES = ['sre-ro', 'proxy-ops', 'tls-ops', 'full'] as const;
export const OPERATOR_ROLES = ['viewer', 'secops', 'operator', 'admin'] as const;
export type OperatorRole = (typeof OPERATOR_ROLES)[number];

export const NPM_MCP_SCOPES = ['npm:read', 'npm:audit', 'npm:mutate'] as const;
export type NpmMcpScope = (typeof NPM_MCP_SCOPES)[number];

export type HttpAuthMethod = 'bearer_token' | 'scoped_token_env' | 'jwt_pem' | 'jwt_jwks';

export interface ScopedPrincipal {
  readonly principalId: string;
  readonly authMethod: HttpAuthMethod;
  readonly role: OperatorRole;
  readonly scopes: ReadonlySet<NpmMcpScope>;
  readonly toolsetProfile: ToolsetProfile;
}

const ScopedTokenEntrySchema = z
  .object({
    principal_id: z
      .string()
      .min(1)
      .max(128)
      .refine((val) => val.trim().length > 0 && !hasControlCharacters(val), {
        message: 'principal_id must not be blank or contain control characters',
      }),
    token_env: z.string().regex(/^[A-Z_][A-Z0-9_]*$/),
    role: z.enum(OPERATOR_ROLES),
    scopes: z.array(z.enum(NPM_MCP_SCOPES)).min(1).optional(),
    toolset_profile: z.enum(NPM_TOOLSET_PROFILES).optional(),
  })
  .strict();

const ScopedTokensFileSchema = z
  .object({
    tokens: z.array(ScopedTokenEntrySchema).min(1),
  })
  .strict();

export type ScopedTokenEntry = z.infer<typeof ScopedTokenEntrySchema>;

export interface HttpAuthConfig {
  readonly bearerToken?: string;
  readonly defaultRole?: OperatorRole;
  readonly defaultToolsetProfile?: ToolsetProfile;
  readonly scopedTokensFile?: string;
  readonly preloadedScopedTokensRaw?: string;
  readonly preloadedScopedTokens?: readonly ScopedTokenEntry[];
  readonly jwtPubkeyFile?: string;
  readonly preloadedJwtPublicKeyPem?: string;
  readonly preloadedJwtPublicKeyObj?: crypto.KeyObject;
  readonly jwtJwksUrl?: string;
  readonly jwtJwksAllowedHosts?: readonly string[];
  readonly jwtJwksTtlSeconds?: number;
  readonly preloadedJwksVerifier?: OidcJwksVerifier;
  readonly offlineMode?: boolean;
  readonly allowJwksNonStandardPort?: boolean;
  readonly allowJwksLoopbackForTest?: boolean;
  readonly jwksFetchFn?: JwksFetchFn;
  readonly jwksDnsLookupFn?: DnsLookupAllFn;
  readonly jwtAlg?: JwtSupportedAlg;
  readonly jwtIssuer?: string;
  readonly jwtAudience?: string;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly nowSeconds?: () => number;
}

export const ROLE_DEFAULT_SCOPES: Readonly<Record<OperatorRole, readonly NpmMcpScope[]>> =
  Object.freeze({
    viewer: Object.freeze(['npm:read'] as const),
    secops: Object.freeze(['npm:read', 'npm:audit'] as const),
    operator: Object.freeze(['npm:read', 'npm:mutate'] as const),
    admin: Object.freeze(['npm:read', 'npm:audit', 'npm:mutate'] as const),
  });

export const MIN_BEARER_LENGTH = 32;

const PROFILE_SET: ReadonlySet<string> = new Set(NPM_TOOLSET_PROFILES);
const ROLE_SET: ReadonlySet<string> = new Set(OPERATOR_ROLES);
const SCOPE_SET: ReadonlySet<string> = new Set(NPM_MCP_SCOPES);

function sha256Digest(value: string): Buffer {
  return crypto.createHash('sha256').update(value, 'utf8').digest();
}

function constantTimeEquals(a: string, b: string): boolean {
  return crypto.timingSafeEqual(sha256Digest(a), sha256Digest(b));
}

function extractBearerValue(authHeader: string | undefined): string | null {
  if (authHeader === undefined) {
    return null;
  }
  const trimmed = authHeader.trim();
  if (!trimmed.toLowerCase().startsWith('bearer ')) {
    return null;
  }
  const candidate = trimmed.slice(7).trim();
  return candidate.length > 0 ? candidate : null;
}

function hasAnyJwtField(config: HttpAuthConfig): boolean {
  return [
    config.preloadedJwtPublicKeyObj,
    config.preloadedJwtPublicKeyPem,
    config.jwtPubkeyFile,
    config.preloadedJwksVerifier,
    config.jwtJwksUrl,
    config.jwtIssuer,
    config.jwtAudience,
  ].some(Boolean);
}

function hasPemJwtConfig(config: HttpAuthConfig): boolean {
  const hasKey = Boolean(
    config.preloadedJwtPublicKeyObj || config.preloadedJwtPublicKeyPem || config.jwtPubkeyFile
  );
  return Boolean(hasKey && config.jwtIssuer && config.jwtAudience);
}

function hasJwksConfig(config: HttpAuthConfig): boolean {
  if (config.preloadedJwksVerifier) {
    return true;
  }
  const hasRequired = [config.jwtJwksUrl, config.jwtIssuer, config.jwtAudience].every(Boolean);
  return hasRequired && Boolean(config.jwtJwksAllowedHosts?.length);
}

function hasJwtConfig(config: HttpAuthConfig): boolean {
  return hasPemJwtConfig(config) || hasJwksConfig(config);
}

function hasScopedConfig(config: HttpAuthConfig): boolean {
  return Boolean(
    config.preloadedScopedTokens !== undefined ||
    config.preloadedScopedTokensRaw !== undefined ||
    config.scopedTokensFile
  );
}

function hasAnyAuthMode(config: HttpAuthConfig | undefined): config is HttpAuthConfig {
  return Boolean(config && (config.bearerToken || hasScopedConfig(config) || hasJwtConfig(config)));
}

export function parseScopedTokensYaml(raw: string): readonly ScopedTokenEntry[] {
  let rawParsed: unknown;
  try {
    rawParsed = parseYaml(raw);
  } catch (err) {
    const detail = redactErrorMessage(String(err));
    throw new NpmConfigError(`Invalid scoped RBAC tokens YAML syntax: ${detail}`);
  }
  const parsed = ScopedTokensFileSchema.safeParse(rawParsed);
  if (!parsed.success) {
    throw new NpmConfigError('Invalid scoped RBAC tokens YAML file.');
  }
  return parsed.data.tokens;
}

function assertNoPartialJwtConfig(config: HttpAuthConfig): void {
  if (hasAnyJwtField(config) && !hasJwtConfig(config)) {
    throw new NpmConfigError(
      'Incomplete JWT auth config: provide MCP_JWT_ISSUER and MCP_JWT_AUDIENCE with either MCP_JWT_PUBLIC_KEY_FILE or (MCP_JWT_JWKS_URL + MCP_JWT_JWKS_ALLOWED_HOSTS).'
    );
  }
}

export function assertHttpAuthConfigured(config: HttpAuthConfig | undefined): HttpAuthConfig {
  if (config) {
    assertNoPartialJwtConfig(config);
  }
  if (!hasAnyAuthMode(config)) {
    throw new NpmSecurityError(
      'HTTP transport requires at least one authentication mode: MCP_HTTP_TOKEN (>=32 chars), MCP_RBAC_TOKENS_FILE (0600 YAML), or MCP_JWT_PUBLIC_KEY_FILE (+ issuer/audience).',
      'HTTP_AUTH_REQUIRED'
    );
  }
  if (config.bearerToken !== undefined && config.bearerToken.length < MIN_BEARER_LENGTH) {
    throw new NpmSecurityError(
      `Static bearer token must be at least ${MIN_BEARER_LENGTH} characters.`,
      'WEAK_BEARER_TOKEN'
    );
  }
  return config;
}

function preloadScopedEntries(config: HttpAuthConfig): readonly ScopedTokenEntry[] | undefined {
  if (config.preloadedScopedTokens !== undefined) {
    return config.preloadedScopedTokens;
  }
  const raw =
    config.preloadedScopedTokensRaw ??
    (config.scopedTokensFile ? readSecureTextFile(config.scopedTokensFile) : undefined);
  return raw !== undefined ? parseScopedTokensYaml(raw) : undefined;
}

function preloadJwtKey(config: HttpAuthConfig): crypto.KeyObject | undefined {
  if (!hasPemJwtConfig(config)) {
    return undefined;
  }
  const alg = config.jwtAlg ?? 'ES256';
  if (config.preloadedJwtPublicKeyObj) {
    return assertStrongJwtPublicKey(config.preloadedJwtPublicKeyObj, alg);
  }
  const pem = config.preloadedJwtPublicKeyPem ?? readSecureTextFile(config.jwtPubkeyFile!);
  return createJwtPublicKeyObject(pem, alg);
}

function assignJwksOptionalFields(
  target: Record<string, unknown>,
  entries: ReadonlyArray<readonly [string, unknown]>
): void {
  for (const [key, val] of entries) {
    if (val !== undefined) {
      target[key] = val;
    }
  }
}

function buildJwksOptionalEntries(
  config: HttpAuthConfig
): ReadonlyArray<readonly [string, unknown]> {
  const nowSeconds = config.nowSeconds;
  return [
    ['expectedAlg', config.jwtAlg],
    ['cacheTtlSeconds', config.jwtJwksTtlSeconds],
    ['offlineMode', config.offlineMode],
    ['allowNonStandardPort', config.allowJwksNonStandardPort === true ? true : undefined],
    ['allowLoopbackForTest', config.allowJwksLoopbackForTest === true ? true : undefined],
    ['fetchFn', config.jwksFetchFn],
    ['dnsLookupFn', config.jwksDnsLookupFn],
    ['nowMs', nowSeconds ? () => nowSeconds() * 1000 : undefined],
  ];
}

function preloadJwksVerifier(config: HttpAuthConfig): OidcJwksVerifier | undefined {
  if (!hasJwksConfig(config)) {
    return undefined;
  }
  if (config.preloadedJwksVerifier) {
    return config.preloadedJwksVerifier;
  }
  const opts: Record<string, unknown> = {
    jwksUrl: config.jwtJwksUrl!,
    allowedHosts: config.jwtJwksAllowedHosts!,
    issuer: config.jwtIssuer!,
    audience: config.jwtAudience!,
  };
  assignJwksOptionalFields(opts, buildJwksOptionalEntries(config));
  return new OidcJwksVerifier(opts as unknown as ConstructorParameters<typeof OidcJwksVerifier>[0]);
}

export function prepareHttpAuthConfig(config: HttpAuthConfig | undefined): HttpAuthConfig {
  const valid = assertHttpAuthConfigured(config);
  const preloadedScopedTokens = preloadScopedEntries(valid);
  const preloadedJwtPublicKeyObj = preloadJwtKey(valid);
  const preloadedJwksVerifier = preloadJwksVerifier(valid);
  return {
    ...valid,
    ...(preloadedScopedTokens ? { preloadedScopedTokens } : {}),
    ...(preloadedJwtPublicKeyObj ? { preloadedJwtPublicKeyObj } : {}),
    ...(preloadedJwksVerifier ? { preloadedJwksVerifier } : {}),
  };
}

function filterValidScopes(rawScopes: readonly string[]): Set<NpmMcpScope> {
  const valid = new Set<NpmMcpScope>();
  for (const scope of rawScopes) {
    if (SCOPE_SET.has(scope)) {
      valid.add(scope as NpmMcpScope);
    }
  }
  return valid;
}

function resolveJwtProfile(
  toolsetProfile: string | undefined,
  defaultProfile: ToolsetProfile
): ToolsetProfile {
  return toolsetProfile !== undefined && PROFILE_SET.has(toolsetProfile)
    ? (toolsetProfile as ToolsetProfile)
    : defaultProfile;
}

function buildPrincipalFromJwt(
  claims: VerifiedJwtClaims,
  defaultProfile: ToolsetProfile,
  authMethod: 'jwt_pem' | 'jwt_jwks' = 'jwt_pem'
): ScopedPrincipal | null {
  if (!ROLE_SET.has(claims.role)) {
    return null;
  }
  const scopes = filterValidScopes(claims.scopes);
  if (scopes.size === 0) {
    return null;
  }
  const profile = resolveJwtProfile(claims.toolsetProfile, defaultProfile);
  return {
    principalId: claims.principalId,
    authMethod,
    role: claims.role as OperatorRole,
    scopes,
    toolsetProfile: profile,
  };
}

function resolveJwtVerifierKey(config: HttpAuthConfig) {
  if (config.preloadedJwtPublicKeyObj) {
    return { publicKeyObject: config.preloadedJwtPublicKeyObj };
  }
  const pem = config.preloadedJwtPublicKeyPem ?? readSecureTextFile(config.jwtPubkeyFile!);
  return { publicKeyPem: pem };
}

function tryAuthenticateJwt(
  token: string,
  config: HttpAuthConfig,
  defaultProfile: ToolsetProfile
): ScopedPrincipal | null {
  if (!hasPemJwtConfig(config)) {
    return null;
  }
  const claims = verifyPemJwt(token, {
    ...resolveJwtVerifierKey(config),
    expectedAlg: config.jwtAlg ?? 'ES256',
    issuer: config.jwtIssuer!,
    audience: config.jwtAudience!,
    ...(config.nowSeconds ? { nowSeconds: config.nowSeconds } : {}),
  });
  return claims === null ? null : buildPrincipalFromJwt(claims, defaultProfile, 'jwt_pem');
}

async function tryAuthenticateJwks(
  token: string,
  config: HttpAuthConfig,
  defaultProfile: ToolsetProfile
): Promise<ScopedPrincipal | null> {
  const verifier = preloadJwksVerifier(config);
  if (!verifier) {
    return null;
  }
  try {
    const claims = await verifier.verifyToken(token);
    return claims === null ? null : buildPrincipalFromJwt(claims, defaultProfile, 'jwt_jwks');
  } catch {
    return null;
  }
}

function isMatchingScopedEntry(
  token: string,
  entry: ScopedTokenEntry,
  env: Readonly<Record<string, string | undefined>>
): boolean {
  const expected = new Map(Object.entries(env)).get(entry.token_env);
  return (
    expected !== undefined &&
    expected.length >= MIN_BEARER_LENGTH &&
    constantTimeEquals(token, expected)
  );
}

function toScopedPrincipal(
  entry: ScopedTokenEntry,
  defaultProfile: ToolsetProfile
): ScopedPrincipal {
  return {
    principalId: entry.principal_id,
    authMethod: 'scoped_token_env',
    role: entry.role,
    scopes: new Set<NpmMcpScope>(entry.scopes ?? ROLE_DEFAULT_SCOPES[entry.role]),
    toolsetProfile: entry.toolset_profile ?? defaultProfile,
  };
}

function resolveScopedEntries(config: HttpAuthConfig): readonly ScopedTokenEntry[] | null {
  if (config.preloadedScopedTokens !== undefined) {
    return config.preloadedScopedTokens;
  }
  const raw =
    config.preloadedScopedTokensRaw ??
    (config.scopedTokensFile ? readSecureTextFile(config.scopedTokensFile) : null);
  return raw !== null ? parseScopedTokensYaml(raw) : null;
}

function tryAuthenticateScopedFile(
  token: string,
  config: HttpAuthConfig,
  defaultProfile: ToolsetProfile
): ScopedPrincipal | null {
  const entries = resolveScopedEntries(config);
  if (entries === null) {
    return null;
  }
  const env = config.env ?? process.env;
  const matched = entries.find((entry) => isMatchingScopedEntry(token, entry, env));
  return matched ? toScopedPrincipal(matched, defaultProfile) : null;
}

function tryAuthenticateStaticBearer(
  token: string,
  config: HttpAuthConfig,
  defaultProfile: ToolsetProfile
): ScopedPrincipal | null {
  if (config.bearerToken === undefined) {
    return null;
  }
  if (config.bearerToken.length < MIN_BEARER_LENGTH) {
    throw new NpmSecurityError(
      `Static bearer token must be at least ${MIN_BEARER_LENGTH} characters.`,
      'WEAK_BEARER_TOKEN'
    );
  }
  if (!constantTimeEquals(token, config.bearerToken)) {
    return null;
  }
  const role = config.defaultRole ?? 'viewer';
  return {
    principalId: 'static-bearer',
    authMethod: 'bearer_token',
    role,
    scopes: new Set<NpmMcpScope>(ROLE_DEFAULT_SCOPES[role]),
    toolsetProfile: defaultProfile,
  };
}

export function authenticateHttpRequest(
  authHeader: string | undefined,
  config: HttpAuthConfig
): ScopedPrincipal | null {
  const credential = extractBearerValue(authHeader);
  if (credential === null) {
    return null;
  }
  const staticDefaultProfile = config.defaultToolsetProfile ?? 'sre-ro';
  return (
    tryAuthenticateScopedFile(credential, config, 'sre-ro') ??
    tryAuthenticateJwt(credential, config, 'sre-ro') ??
    tryAuthenticateStaticBearer(credential, config, staticDefaultProfile)
  );
}

function tryAuthenticateNonStaticSync(
  credential: string,
  config: HttpAuthConfig
): ScopedPrincipal | null {
  return (
    tryAuthenticateScopedFile(credential, config, 'sre-ro') ??
    tryAuthenticateJwt(credential, config, 'sre-ro')
  );
}

export async function authenticateHttpRequestAsync(
  authHeader: string | undefined,
  config: HttpAuthConfig
): Promise<ScopedPrincipal | null> {
  const credential = extractBearerValue(authHeader);
  if (credential === null) {
    return null;
  }
  const syncMatch = tryAuthenticateNonStaticSync(credential, config);
  if (syncMatch !== null) {
    return syncMatch;
  }
  const jwksMatch = await tryAuthenticateJwks(credential, config, 'sre-ro');
  if (jwksMatch !== null) {
    return jwksMatch;
  }
  return tryAuthenticateStaticBearer(credential, config, config.defaultToolsetProfile ?? 'sre-ro');
}
