// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';
import type { ToolsetProfile } from '../config/inventory.js';
import { NpmConfigError, NpmSecurityError } from './errors.js';
import { readSecureTextFile } from './fileGuard.js';
import { verifyPemJwt, type JwtSupportedAlg, type VerifiedJwtClaims } from './jwtVerifier.js';

export const NPM_TOOLSET_PROFILES = ['sre-ro', 'proxy-ops', 'tls-ops', 'full'] as const;
export const OPERATOR_ROLES = ['viewer', 'secops', 'operator', 'admin'] as const;
export type OperatorRole = (typeof OPERATOR_ROLES)[number];

export const NPM_MCP_SCOPES = ['npm:read', 'npm:audit', 'npm:mutate'] as const;
export type NpmMcpScope = (typeof NPM_MCP_SCOPES)[number];

export type HttpAuthMethod = 'bearer_token' | 'scoped_token_env' | 'jwt_pem';

export interface ScopedPrincipal {
  readonly principalId: string;
  readonly authMethod: HttpAuthMethod;
  readonly role: OperatorRole;
  readonly scopes: ReadonlySet<NpmMcpScope>;
  readonly toolsetProfile: ToolsetProfile;
}

export interface HttpAuthConfig {
  readonly bearerToken?: string;
  readonly defaultRole?: OperatorRole;
  readonly defaultToolsetProfile?: ToolsetProfile;
  readonly scopedTokensFile?: string;
  readonly preloadedScopedTokensRaw?: string;
  readonly jwtPubkeyFile?: string;
  readonly preloadedJwtPublicKeyPem?: string;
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

const ScopedTokenEntrySchema = z
  .object({
    principal_id: z.string().min(1).max(128),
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

type ScopedTokenEntry = z.infer<typeof ScopedTokenEntrySchema>;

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

function hasJwtConfig(config: HttpAuthConfig): boolean {
  const hasPem = Boolean(config.preloadedJwtPublicKeyPem || config.jwtPubkeyFile);
  return Boolean(hasPem && config.jwtIssuer && config.jwtAudience);
}

function hasScopedConfig(config: HttpAuthConfig): boolean {
  return Boolean(config.preloadedScopedTokensRaw !== undefined || config.scopedTokensFile);
}

function hasAnyAuthMode(config: HttpAuthConfig | undefined): config is HttpAuthConfig {
  return Boolean(config && (config.bearerToken || hasScopedConfig(config) || hasJwtConfig(config)));
}

export function assertHttpAuthConfigured(config: HttpAuthConfig | undefined): HttpAuthConfig {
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

function filterValidScopes(rawScopes: readonly string[]): Set<NpmMcpScope> {
  const valid = new Set<NpmMcpScope>();
  for (const scope of rawScopes) {
    if (SCOPE_SET.has(scope)) {
      valid.add(scope as NpmMcpScope);
    }
  }
  return valid;
}

function buildPrincipalFromJwt(
  claims: VerifiedJwtClaims,
  defaultProfile: ToolsetProfile
): ScopedPrincipal | null {
  if (!ROLE_SET.has(claims.role)) {
    return null;
  }
  const scopes = filterValidScopes(claims.scopes);
  if (scopes.size === 0) {
    return null;
  }
  const profile =
    claims.toolsetProfile !== undefined && PROFILE_SET.has(claims.toolsetProfile)
      ? (claims.toolsetProfile as ToolsetProfile)
      : defaultProfile;
  return {
    principalId: claims.principalId,
    authMethod: 'jwt_pem',
    role: claims.role as OperatorRole,
    scopes,
    toolsetProfile: profile,
  };
}

function resolveJwtPem(config: HttpAuthConfig): string {
  return config.preloadedJwtPublicKeyPem ?? readSecureTextFile(config.jwtPubkeyFile!);
}

function tryAuthenticateJwt(
  token: string,
  config: HttpAuthConfig,
  defaultProfile: ToolsetProfile
): ScopedPrincipal | null {
  if (!hasJwtConfig(config)) {
    return null;
  }
  const claims = verifyPemJwt(token, {
    publicKeyPem: resolveJwtPem(config),
    expectedAlg: config.jwtAlg ?? 'ES256',
    issuer: config.jwtIssuer!,
    audience: config.jwtAudience!,
    ...(config.nowSeconds ? { nowSeconds: config.nowSeconds } : {}),
  });
  return claims === null ? null : buildPrincipalFromJwt(claims, defaultProfile);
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

function resolveScopedRaw(config: HttpAuthConfig): string | null {
  if (config.preloadedScopedTokensRaw !== undefined) {
    return config.preloadedScopedTokensRaw;
  }
  return config.scopedTokensFile ? readSecureTextFile(config.scopedTokensFile) : null;
}

function tryAuthenticateScopedFile(
  token: string,
  config: HttpAuthConfig,
  defaultProfile: ToolsetProfile
): ScopedPrincipal | null {
  const raw = resolveScopedRaw(config);
  if (raw === null) {
    return null;
  }
  const parsed = ScopedTokensFileSchema.safeParse(parseYaml(raw));
  if (!parsed.success) {
    throw new NpmConfigError('Invalid scoped RBAC tokens YAML file.');
  }
  const env = config.env ?? process.env;
  const matched = parsed.data.tokens.find((entry) => isMatchingScopedEntry(token, entry, env));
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
  const defaultProfile = config.defaultToolsetProfile ?? 'sre-ro';
  return (
    tryAuthenticateScopedFile(credential, config, defaultProfile) ??
    tryAuthenticateJwt(credential, config, defaultProfile) ??
    tryAuthenticateStaticBearer(credential, config, defaultProfile)
  );
}
