// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { NpmClient } from '../../src/client/npmClient.js';
import { loadRuntimeConfig } from '../../src/config/inventory.js';
import { loadHttpServerConfigFromEnv, startMcpRuntime } from '../../src/runtime/bootstrap.js';
import { EXIT_SECURITY, NpmConfigError, NpmSecurityError } from '../../src/security/errors.js';
import {
  HttpSlidingWindowRateLimiter,
  createNdjsonAuditSink,
  formatRedactedErrorLog,
} from '../../src/security/httpSecurity.js';
import { isIpInCidr, isLocalOrPrivateIp, isValidCidrOrIp } from '../../src/security/ipCidr.js';
import {
  createJwtPublicKeyObject,
  isStrongJwtPublicKey,
  verifyPemJwt,
  type JwtSupportedAlg,
} from '../../src/security/jwtVerifier.js';
import {
  assertHttpAuthConfigured,
  authenticateHttpRequest,
  parseScopedTokensYaml,
  prepareHttpAuthConfig,
  type HttpAuthConfig,
} from '../../src/security/rbac.js';

const tempDirs: string[] = [];
const TEST_EC = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
const TEST_EC_PUB_PEM = TEST_EC.publicKey.export({ type: 'spki', format: 'pem' }).toString();
const TEST_RSA = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const TEST_RSA_PUB_PEM = TEST_RSA.publicKey.export({ type: 'spki', format: 'pem' }).toString();
const TEST_WEAK_EC = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
const TEST_WEAK_EC_PUB_PEM = TEST_WEAK_EC.publicKey
  .export({ type: 'spki', format: 'pem' })
  .toString();
// eslint-disable-next-line sonarjs/no-weak-keys
const TEST_WEAK_RSA = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-npm-http-auth-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

function signJwt(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  privateKey: crypto.KeyObject,
  alg: JwtSupportedAlg
): string {
  const h = Buffer.from(JSON.stringify(header)).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const input = `${h}.${p}`;
  const sig =
    alg === 'ES256'
      ? crypto.sign('sha256', Buffer.from(input), { key: privateKey, dsaEncoding: 'ieee-p1363' })
      : crypto.sign('sha256', Buffer.from(input), privateKey);
  return `${input}.${sig.toString('base64url')}`;
}

describe('REQ-021..REQ-023, REQ-032..REQ-033 & REQ-037: IP CIDR, JWT, RBAC 0600, Rate Limiter Eviction & NDJSON Audit', () => {
  it('REQ-022 & REQ-037 evaluates IPv4/IPv6 CIDR matching and private/local IP checks accurately', () => {
    expect(isLocalOrPrivateIp('127.0.0.1')).toBe(true);
    expect(isLocalOrPrivateIp(' [::1] ')).toBe(true);
    expect(isLocalOrPrivateIp('10.20.30.40')).toBe(true);
    expect(isLocalOrPrivateIp('8.8.8.8')).toBe(false);
    expect(isLocalOrPrivateIp('not-an-ip')).toBe(false);

    expect(isIpInCidr(' 10.1.2.3 ', ' 10.0.0.0/8 ')).toBe(true);
    expect(isIpInCidr('192.168.1.5', '10.0.0.0/8')).toBe(false);
    expect(isIpInCidr('127.0.0.1', '127.0.0.1')).toBe(true);
    expect(isIpInCidr('127.0.0.1', '0.0.0.0/0')).toBe(true);
    expect(isIpInCidr('::ffff:10.0.0.5', '10.0.0.0/8')).toBe(true);
    expect(isIpInCidr('::ffff:0a00:0005', '10.0.0.0/8')).toBe(true);
    expect(isIpInCidr('10.1.2.3', '::ffff:10.0.0.0/104')).toBe(true);
    expect(isIpInCidr('::ffff:10.1.2.3', '::ffff:10.0.0.0/104')).toBe(true);
    expect(isIpInCidr('11.0.0.1', '::ffff:10.0.0.0/104')).toBe(false);
    expect(isIpInCidr('10.1.2.3', '::ffff:0.0.0.0/96')).toBe(true);
    expect(isIpInCidr('10.1.2.3', '::ffff:10.1.2.3')).toBe(true);
    expect(isIpInCidr('10.1.2.3', '::ffff:10.1.2.4')).toBe(false);
    expect(isIpInCidr('::1', '::1/128')).toBe(true);
    expect(isIpInCidr('::1', '::1')).toBe(true);
    expect(isIpInCidr('fd12:3456::1', 'fc00::/7')).toBe(true);
    expect(isIpInCidr('2001:db8::1', 'fc00::/7')).toBe(false);
    expect(isIpInCidr('2001:db8::1', '::/0')).toBe(true);
    expect(isIpInCidr('2001:0db8:0000:0000:0000:0000:0000:0001', '2001:db8::/32')).toBe(true);

    // Invalid / mismatched / trailing-slash / malformed IPv4-mapped CIDR inputs fail closed
    expect(isIpInCidr('127.0.0.1', '')).toBe(false);
    expect(isIpInCidr('127.0.0.1', '10.0.0.1/')).toBe(false);
    expect(isIpInCidr('10.0.0.1', '10.0.0.1/')).toBe(false);
    expect(isIpInCidr('10.0.0.1', '10.0.0.1/ ')).toBe(false);
    expect(isIpInCidr('10.0.0.1', '10.0.0.1/abc')).toBe(false);
    expect(isIpInCidr('::1', '::1/')).toBe(false);
    expect(isIpInCidr('10.1.2.3', '::ffff:10.0.0.0/16')).toBe(false);
    expect(isIpInCidr('10.1.2.3', '::ffff:10.0.0.0/95')).toBe(false);
    expect(isIpInCidr('10.1.2.3', '::ffff:10.0.0.0/129')).toBe(false);
    expect(isIpInCidr('10.1.2.3', '::ffff:10.0.0.0/')).toBe(false);
    expect(isIpInCidr('127.0.0.1', '10.0.0.0/8/16')).toBe(false);
    expect(isIpInCidr('127.0.0.1', '::1/128')).toBe(false);
    expect(isIpInCidr('127.0.0.1', '10.0.0.0/33')).toBe(false);
    expect(isIpInCidr('127.0.0.1', '10.0.0.0/-1')).toBe(false);
    expect(isIpInCidr('127.0.0.1', '10.0.0.0/8.5')).toBe(false);
    expect(isIpInCidr('::1', '::1/129')).toBe(false);
    expect(isIpInCidr('::1', '::1/-1')).toBe(false);
    expect(isIpInCidr('invalid', '10.0.0.0/8')).toBe(false);
    expect(isIpInCidr('invalid', 'invalid')).toBe(false);
    expect(isIpInCidr('2001::db8::1', '2001::/16')).toBe(false);

    // isValidCidrOrIp strict CIDR & IP validation
    for (const validCidr of [
      '10.0.0.0/8',
      '127.0.0.1',
      '::ffff:10.0.0.0/104',
      '::ffff:10.0.0.1',
      '::1',
      '::1/128',
      'fc00::/7',
      '::/0',
    ]) {
      expect(isValidCidrOrIp(validCidr), `valid ${validCidr}`).toBe(true);
    }
    for (const invalidCidr of [
      '',
      '   ',
      '10.0.0.1/',
      '10.0.0.0/33',
      '10.0.0.0/-1',
      '::ffff:10.0.0.0/16',
      '::ffff:10.0.0.0/95',
      '::1/129',
      '::1/',
      '10.0.0.0/8/16',
      'not-an-ip',
    ]) {
      expect(isValidCidrOrIp(invalidCidr), `invalid ${invalidCidr}`).toBe(false);
    }
  });

  it('REQ-021 verifies ES256 and RS256 PEM JWTs and rejects alg:none, HS256, weak keys, and bad claims', () => {
    const ec = TEST_EC;
    const ecPubPem = TEST_EC_PUB_PEM;
    const rsa = TEST_RSA;
    const rsaPubPem = TEST_RSA_PUB_PEM;
    const weakEcPubPem = TEST_WEAK_EC_PUB_PEM;
    const weakRsa = TEST_WEAK_RSA;

    expect(isStrongJwtPublicKey(ec.publicKey, 'ES256')).toBe(true);
    expect(isStrongJwtPublicKey(rsa.publicKey, 'RS256')).toBe(true);
    expect(isStrongJwtPublicKey(weakRsa.publicKey, 'RS256')).toBe(false);
    expect(() => createJwtPublicKeyObject(weakEcPubPem, 'ES256')).toThrow(NpmSecurityError);

    const now = 1_700_000_000;
    const basePayload = {
      iss: 'https://idp.example.com',
      aud: 'mcp-npm',
      sub: 'alice@example.com',
      mcp_role: 'operator',
      scope: 'npm:read npm:mutate',
      mcp_profile: 'proxy-ops',
      nbf: now - 10,
      exp: now + 300,
    };

    const validEs = signJwt({ alg: 'ES256', typ: 'JWT' }, basePayload, ec.privateKey, 'ES256');
    const verifiedEs = verifyPemJwt(validEs, {
      publicKeyPem: ecPubPem,
      expectedAlg: 'ES256',
      issuer: 'https://idp.example.com',
      audience: 'mcp-npm',
      nowSeconds: () => now,
    });
    expect(verifiedEs?.principalId).toBe('alice@example.com');
    expect(verifiedEs?.toolsetProfile).toBe('proxy-ops');

    // Valid RS256 with array aud & array scopes and omitted optional profile/nbf/nowSeconds
    const validRs = signJwt(
      { alg: 'RS256' },
      {
        iss: 'https://idp.example.com',
        aud: ['other', 'mcp-npm'],
        preferred_username: 'bob',
        mcp_role: 'admin',
        scopes: ['npm:read', 'npm:audit'],
        exp: Math.floor(Date.now() / 1000) + 300,
      },
      rsa.privateKey,
      'RS256'
    );
    const verifiedRs = verifyPemJwt(validRs, {
      publicKeyPem: rsaPubPem,
      expectedAlg: 'RS256',
      issuer: 'https://idp.example.com',
      audience: 'mcp-npm',
    });
    expect(verifiedRs?.principalId).toBe('bob');

    // Reject alg:none, HS256, crit header, malformed sections, bad JSON, bad sig, expired, future nbf, invalid claims
    const algNone = signJwt({ alg: 'none' }, basePayload, ec.privateKey, 'ES256');
    const hs256 = signJwt({ alg: 'HS256' }, basePayload, ec.privateKey, 'ES256');
    const critJwt = signJwt({ alg: 'ES256', crit: ['exp'] }, basePayload, ec.privateKey, 'ES256');
    const badSig = `${validEs.slice(0, -4)}AAAA`;
    const expired = signJwt(
      { alg: 'ES256' },
      { ...basePayload, exp: now - 100 },
      ec.privateKey,
      'ES256'
    );
    const futureNbf = signJwt(
      { alg: 'ES256' },
      { ...basePayload, nbf: now + 100 },
      ec.privateKey,
      'ES256'
    );
    const badNbf = signJwt(
      { alg: 'ES256' },
      { ...basePayload, nbf: 'bad' },
      ec.privateKey,
      'ES256'
    );
    const missingExp = signJwt(
      { alg: 'ES256' },
      { ...basePayload, exp: undefined },
      ec.privateKey,
      'ES256'
    );
    const missingScopes = signJwt(
      { alg: 'ES256' },
      { ...basePayload, scope: undefined, scopes: undefined },
      ec.privateKey,
      'ES256'
    );
    const missingPrincipal = signJwt(
      { alg: 'ES256' },
      { ...basePayload, sub: 'bad\nuser' },
      ec.privateKey,
      'ES256'
    );
    const badRole = signJwt(
      { alg: 'ES256' },
      { ...basePayload, mcp_role: 123 },
      ec.privateKey,
      'ES256'
    );
    const badAud = signJwt(
      { alg: 'ES256' },
      { ...basePayload, aud: 'wrong' },
      ec.privateKey,
      'ES256'
    );
    const badIss = signJwt(
      { alg: 'ES256' },
      { ...basePayload, iss: 'https://rogue-idp.example.com' },
      ec.privateKey,
      'ES256'
    );

    const cfg = {
      publicKeyPem: ecPubPem,
      expectedAlg: 'ES256' as const,
      issuer: 'https://idp.example.com',
      audience: 'mcp-npm',
      nowSeconds: () => now,
    };
    for (const bad of [
      'not.a.valid.jwt',
      'bad!base64.eyJ9.sig',
      `${Buffer.from('not-json').toString('base64url')}.${Buffer.from('[]').toString('base64url')}.abc`,
      algNone,
      hs256,
      critJwt,
      badSig,
      expired,
      futureNbf,
      badNbf,
      missingExp,
      missingScopes,
      missingPrincipal,
      badRole,
      badAud,
      badIss,
    ]) {
      expect(verifyPemJwt(bad, cfg)).toBeNull();
    }

    // Exact +/-30s JWT_SKEW_SECONDS boundaries for exp and nbf
    const expAtBoundary = signJwt(
      { alg: 'ES256' },
      { ...basePayload, exp: now - 30, nbf: now },
      ec.privateKey,
      'ES256'
    );
    const expPastBoundary = signJwt(
      { alg: 'ES256' },
      { ...basePayload, exp: now - 31, nbf: now },
      ec.privateKey,
      'ES256'
    );
    const nbfAtBoundary = signJwt(
      { alg: 'ES256' },
      { ...basePayload, nbf: now + 30, exp: now + 300 },
      ec.privateKey,
      'ES256'
    );
    const nbfPastBoundary = signJwt(
      { alg: 'ES256' },
      { ...basePayload, nbf: now + 31, exp: now + 300 },
      ec.privateKey,
      'ES256'
    );
    expect(verifyPemJwt(expAtBoundary, cfg)?.principalId).toBe('alice@example.com');
    expect(verifyPemJwt(expPastBoundary, cfg)).toBeNull();
    expect(verifyPemJwt(nbfAtBoundary, cfg)?.principalId).toBe('alice@example.com');
    expect(verifyPemJwt(nbfPastBoundary, cfg)).toBeNull();

    // Direct publicKeyObject must also enforce key-strength validation (PA-R2-10)
    expect(
      verifyPemJwt(validEs, {
        publicKeyObject: ec.publicKey,
        expectedAlg: 'ES256',
        issuer: 'https://idp.example.com',
        audience: 'mcp-npm',
        nowSeconds: () => now,
      })?.principalId
    ).toBe('alice@example.com');
    const weakRsJwt = signJwt({ alg: 'RS256' }, basePayload, weakRsa.privateKey, 'RS256');
    expect(() =>
      verifyPemJwt(weakRsJwt, {
        publicKeyObject: weakRsa.publicKey,
        expectedAlg: 'RS256',
        issuer: 'https://idp.example.com',
        audience: 'mcp-npm',
        nowSeconds: () => now,
      })
    ).toThrow(NpmSecurityError);
    expect(() =>
      prepareHttpAuthConfig({
        preloadedJwtPublicKeyObj: weakRsa.publicKey,
        jwtAlg: 'RS256',
        jwtIssuer: 'https://idp.example.com',
        jwtAudience: 'mcp-npm',
      })
    ).toThrow(NpmSecurityError);
    expect(
      prepareHttpAuthConfig({
        preloadedJwtPublicKeyObj: ec.publicKey,
        jwtAlg: 'ES256',
        jwtIssuer: 'https://idp.example.com',
        jwtAudience: 'mcp-npm',
      }).preloadedJwtPublicKeyObj
    ).toBe(ec.publicKey);
  });

  it('REQ-021, REQ-032 & REQ-033 enforces fail-closed prepareHttpAuthConfig, static Bearer default viewer/sre-ro, 0600 RBAC YAML & JWT', () => {
    try {
      assertHttpAuthConfigured(undefined);
      expect.unreachable();
    } catch (err) {
      expect(err).toBeInstanceOf(NpmSecurityError);
      expect((err as NpmSecurityError).exitCode).toBe(EXIT_SECURITY);
    }

    expect(() => assertHttpAuthConfigured({ bearerToken: 'short-token' })).toThrow(
      NpmSecurityError
    );
    const strongToken = 'a'.repeat(40);
    expect(assertHttpAuthConfigured({ bearerToken: strongToken }).bearerToken).toBe(strongToken);

    // Static bearer defaults to least-privilege viewer + sre-ro (NO npm:audit, NO npm:mutate)
    expect(authenticateHttpRequest(undefined, { bearerToken: strongToken })).toBeNull();
    expect(authenticateHttpRequest('Basic abc', { bearerToken: strongToken })).toBeNull();
    expect(authenticateHttpRequest('Bearer   ', { bearerToken: strongToken })).toBeNull();
    expect(
      authenticateHttpRequest(`Bearer ${'b'.repeat(40)}`, { bearerToken: strongToken })
    ).toBeNull();
    expect(() => authenticateHttpRequest('Bearer short', { bearerToken: 'short' })).toThrow(
      NpmSecurityError
    );

    const defaultRoleP = authenticateHttpRequest(`Bearer ${strongToken}`, {
      bearerToken: strongToken,
    });
    expect(defaultRoleP?.role).toBe('viewer');
    expect(defaultRoleP?.toolsetProfile).toBe('sre-ro');
    expect(defaultRoleP?.scopes.has('npm:read')).toBe(true);
    expect(defaultRoleP?.scopes.has('npm:audit')).toBe(false);
    expect(defaultRoleP?.scopes.has('npm:mutate')).toBe(false);

    const secopsP = authenticateHttpRequest(`Bearer ${strongToken}`, {
      bearerToken: strongToken,
      defaultRole: 'secops',
    });
    expect(secopsP?.role).toBe('secops');
    expect(secopsP?.scopes.has('npm:audit')).toBe(true);
    expect(secopsP?.scopes.has('npm:mutate')).toBe(false);

    const adminP = authenticateHttpRequest(`Bearer ${strongToken}`, {
      bearerToken: strongToken,
      defaultRole: 'admin',
      defaultToolsetProfile: 'full',
    });
    expect(adminP?.role).toBe('admin');
    expect(adminP?.toolsetProfile).toBe('full');
    expect(adminP?.scopes.has('npm:audit')).toBe(true);
    expect(adminP?.scopes.has('npm:mutate')).toBe(true);

    // 0600 RBAC YAML file + prepareHttpAuthConfig fail-closed eager validation
    const dir = makeTempDir();
    const rbacPath = path.join(dir, 'rbac.yaml');
    fs.writeFileSync(
      rbacPath,
      [
        'tokens:',
        '  - principal_id: ci-operator',
        '    token_env: CI_OP_TOKEN',
        '    role: operator',
        '    toolset_profile: full',
      ].join('\n'),
      { mode: 0o600 }
    );
    const opToken = 'z'.repeat(40);
    const preparedRbac = prepareHttpAuthConfig({
      scopedTokensFile: rbacPath,
      env: { CI_OP_TOKEN: opToken },
    });
    expect(preparedRbac.preloadedScopedTokens?.[0]?.principal_id).toBe('ci-operator');
    const rbacP = authenticateHttpRequest(`Bearer ${opToken}`, preparedRbac);
    expect(rbacP?.principalId).toBe('ci-operator');
    expect(rbacP?.scopes.has('npm:mutate')).toBe(true);
    expect(rbacP?.toolsetProfile).toBe('full');
    expect(
      authenticateHttpRequest(`Bearer ${'m'.repeat(40)}`, { scopedTokensFile: rbacPath })
    ).toBeNull();

    // Corrupt RBAC YAML & malformed YAML syntax & blank/control principal_id fail closed at startup
    const badRbacPath = path.join(dir, 'bad-rbac.yaml');
    fs.writeFileSync(badRbacPath, 'tokens: []\n', { mode: 0o600 });
    expect(() => prepareHttpAuthConfig({ scopedTokensFile: badRbacPath })).toThrow(NpmConfigError);

    try {
      parseScopedTokensYaml('tokens: [unclosed Bearer leakme987654321\n');
      expect.unreachable('expected NpmConfigError');
    } catch (err) {
      expect(err).toBeInstanceOf(NpmConfigError);
      expect((err as NpmConfigError).message).toContain('[REDACTED]');
      expect((err as NpmConfigError).message).not.toContain('leakme987654321');
    }
    expect(() =>
      parseScopedTokensYaml(
        'tokens:\n  - principal_id: "   "\n    token_env: VALID_ENV\n    role: viewer\n'
      )
    ).toThrow(NpmConfigError);
    expect(() =>
      parseScopedTokensYaml(
        'tokens:\n  - principal_id: "ops\\nuser"\n    token_env: VALID_ENV\n    role: viewer\n'
      )
    ).toThrow(NpmConfigError);

    // JWT RBAC via 0600 PEM file + weak key rejected eagerly at startup
    const ec = TEST_EC;
    const ecPubPemStr = TEST_EC_PUB_PEM;
    const pemPath = path.join(dir, 'jwt.pub.pem');
    fs.writeFileSync(pemPath, ecPubPemStr, { mode: 0o600 });

    const weakPemPath = path.join(dir, 'weak.pub.pem');
    fs.writeFileSync(weakPemPath, TEST_WEAK_EC_PUB_PEM, {
      mode: 0o600,
    });
    expect(() =>
      prepareHttpAuthConfig({
        jwtPubkeyFile: weakPemPath,
        jwtAlg: 'ES256',
        jwtIssuer: 'https://idp.example.com',
        jwtAudience: 'mcp-npm',
      })
    ).toThrow(NpmSecurityError);

    const now = 1_700_000_000;
    const jwtCfg: HttpAuthConfig = prepareHttpAuthConfig({
      jwtPubkeyFile: pemPath,
      jwtIssuer: 'https://idp.example.com',
      jwtAudience: 'mcp-npm',
      nowSeconds: () => now,
    });
    expect(jwtCfg.preloadedJwtPublicKeyObj?.asymmetricKeyType).toBe('ec');
    const goodJwt = signJwt(
      { alg: 'ES256' },
      {
        iss: 'https://idp.example.com',
        aud: 'mcp-npm',
        sub: 'sre-bot',
        mcp_role: 'viewer',
        scope: 'npm:read unknown:scope',
        mcp_profile: 'nonexistent-profile',
        exp: now + 300,
      },
      ec.privateKey,
      'ES256'
    );
    const jwtP = authenticateHttpRequest(`Bearer ${goodJwt}`, jwtCfg);
    expect(jwtP?.principalId).toBe('sre-bot');
    expect(jwtP?.toolsetProfile).toBe('sre-ro');

    const validProfileJwt = signJwt(
      { alg: 'ES256' },
      {
        iss: 'https://idp.example.com',
        aud: 'mcp-npm',
        sub: 'tls-bot',
        mcp_role: 'operator',
        scope: 'npm:read npm:mutate',
        mcp_profile: 'tls-ops',
        exp: Math.floor(Date.now() / 1000) + 300,
      },
      ec.privateKey,
      'ES256'
    );
    const preloadedP = authenticateHttpRequest(`Bearer ${validProfileJwt}`, {
      preloadedJwtPublicKeyPem: ecPubPemStr,
      jwtIssuer: 'https://idp.example.com',
      jwtAudience: 'mcp-npm',
    });
    expect(preloadedP?.toolsetProfile).toBe('tls-ops');

    const badRoleJwt = signJwt(
      { alg: 'ES256' },
      {
        iss: 'https://idp.example.com',
        aud: 'mcp-npm',
        sub: 'u',
        mcp_role: 'supergod',
        scope: 'npm:read',
        exp: now + 300,
      },
      ec.privateKey,
      'ES256'
    );
    const badScopeJwt = signJwt(
      { alg: 'ES256' },
      {
        iss: 'https://idp.example.com',
        aud: 'mcp-npm',
        sub: 'u',
        mcp_role: 'viewer',
        scope: 'other:scope',
        exp: now + 300,
      },
      ec.privateKey,
      'ES256'
    );
    expect(authenticateHttpRequest(`Bearer ${badRoleJwt}`, jwtCfg)).toBeNull();
    expect(authenticateHttpRequest(`Bearer ${badScopeJwt}`, jwtCfg)).toBeNull();

    // Partial JWT config must fail closed with NpmConfigError
    expect(() => assertHttpAuthConfigured({ jwtPubkeyFile: pemPath })).toThrow(NpmConfigError);
    expect(() =>
      assertHttpAuthConfigured({ jwtPubkeyFile: pemPath, jwtIssuer: 'https://idp.example.com' })
    ).toThrow(NpmConfigError);
    expect(() =>
      assertHttpAuthConfigured({ bearerToken: strongToken, jwtAudience: 'mcp-npm' })
    ).toThrow(NpmConfigError);

    // Custom RBAC YAML scopes override + <32-char token_env rejection + NO MCP_HTTP_STATIC_PROFILE escalation to RBAC/JWT!
    const customRbacPath = path.join(dir, 'custom-rbac.yaml');
    fs.writeFileSync(
      customRbacPath,
      [
        'tokens:',
        '  - principal_id: scoped-auditor',
        '    token_env: SCOPED_AUD_TOKEN',
        '    role: viewer',
        '    scopes:',
        '      - npm:read',
        '      - npm:audit',
        '  - principal_id: short-env-user',
        '    token_env: SHORT_ENV_TOKEN',
        '    role: admin',
      ].join('\n'),
      { mode: 0o600 }
    );
    const audToken = 'k'.repeat(40);
    const mixedAuthCfg = prepareHttpAuthConfig({
      bearerToken: strongToken,
      defaultRole: 'admin',
      defaultToolsetProfile: 'full',
      scopedTokensFile: customRbacPath,
      jwtPubkeyFile: pemPath,
      jwtIssuer: 'https://idp.example.com',
      jwtAudience: 'mcp-npm',
      env: { SCOPED_AUD_TOKEN: audToken, SHORT_ENV_TOKEN: 'too-short-31-chars-xxxxxxxxxxxx' },
      nowSeconds: () => now,
    });
    const customScopeP = authenticateHttpRequest(`Bearer ${audToken}`, mixedAuthCfg);
    expect(customScopeP?.principalId).toBe('scoped-auditor');
    expect(customScopeP?.scopes.has('npm:audit')).toBe(true);
    expect(customScopeP?.scopes.has('npm:mutate')).toBe(false);
    expect(customScopeP?.toolsetProfile).toBe('sre-ro'); // MUST NOT inherit static 'full'!

    // <32-char RBAC token_env rejected
    expect(
      authenticateHttpRequest('Bearer too-short-31-chars-xxxxxxxxxxxx', mixedAuthCfg)
    ).toBeNull();

    // JWT omitting mcp_profile MUST NOT inherit static defaultToolsetProfile='full'
    const noProfileJwt = signJwt(
      { alg: 'ES256' },
      {
        iss: 'https://idp.example.com',
        aud: 'mcp-npm',
        sub: 'jwt-no-profile',
        mcp_role: 'viewer',
        scope: 'npm:read',
        exp: now + 300,
      },
      ec.privateKey,
      'ES256'
    );
    const noProfileJwtP = authenticateHttpRequest(`Bearer ${noProfileJwt}`, mixedAuthCfg);
    expect(noProfileJwtP?.principalId).toBe('jwt-no-profile');
    expect(noProfileJwtP?.toolsetProfile).toBe('sre-ro');

    // Static bearer DOES still receive defaultToolsetProfile='full'
    expect(authenticateHttpRequest(`Bearer ${strongToken}`, mixedAuthCfg)?.toolsetProfile).toBe(
      'full'
    );
  });

  it('REQ-022, REQ-023 & REQ-032 enforces batch cost sliding-window rate limits, active-key eviction, atomic allowDual & async 0600 NDJSON audit logs', async () => {
    const defaultLimiter = new HttpSlidingWindowRateLimiter();
    expect(defaultLimiter.allow('def', false)).toBe(true);
    expect(defaultLimiter.getTrackedKeyCount()).toBe(1);

    let now = 100_000;
    const limiter = new HttpSlidingWindowRateLimiter({
      maxReadsPerMinute: 3,
      maxMutationsPerMinute: 2,
      windowMs: 5_000,
      maxTrackedKeys: 2, // clamped to minimum 16
      nowMs: () => now,
    });
    expect(limiter.allow('c1', false, 0)).toBe(true); // clamped to cost=1
    expect(limiter.allow('c1', false, 2)).toBe(true);
    expect(limiter.allow('c1', false, 1)).toBe(false);
    expect(limiter.allow('c1', true)).toBe(true);
    expect(limiter.allow('c1', true)).toBe(true);
    expect(limiter.allow('c1', true)).toBe(false);
    now += 4_999;
    expect(limiter.allow('c1', true)).toBe(false);
    now += 1;
    expect(limiter.allow('c1', true)).toBe(true);

    // Exact 32-char bearer accepted; 31-char bearer rejected
    expect(() => assertHttpAuthConfigured({ bearerToken: 'a'.repeat(31) })).toThrow(
      NpmSecurityError
    );
    expect(() => assertHttpAuthConfigured({ bearerToken: 'a'.repeat(32) })).not.toThrow();
    expect(authenticateHttpRequest('bearer   ', { bearerToken: 'a'.repeat(32) })).toBeNull();
    expect(authenticateHttpRequest('Basic abc', { bearerToken: 'a'.repeat(32) })).toBeNull();
    expect(
      authenticateHttpRequest(`  bearer ${'a'.repeat(32)}  `, { bearerToken: 'a'.repeat(32) })
        ?.principalId
    ).toBe('static-bearer');

    // TTL sweep evicts stale keys to bound memory
    expect(limiter.allow('stale-client', false)).toBe(true);
    expect(limiter.getTrackedKeyCount()).toBeGreaterThanOrEqual(2);
    now += 10_000;
    expect(limiter.allow('fresh-client', false)).toBe(true);
    expect(limiter.getTrackedKeyCount()).toBe(1);

    // Active-key eviction strictly caps map size at <= maxTrackedKeys (16) without O(N) sweep per request
    let activeNow = 500_000;
    const boundedLimiter = new HttpSlidingWindowRateLimiter({
      maxReadsPerMinute: 3,
      maxMutationsPerMinute: 2,
      windowMs: 10_000,
      maxTrackedKeys: 16,
      nowMs: () => activeNow,
    });
    for (let i = 0; i < 20; i += 1) {
      expect(boundedLimiter.allow(`active-r-${i}`, false)).toBe(true);
      expect(boundedLimiter.getTrackedKeyCount()).toBeLessThanOrEqual(16);
      activeNow += 10;
    }
    expect(boundedLimiter.getTrackedKeyCount()).toBe(16);
    // Also exercise mutation-older eviction branch
    for (let i = 0; i < 18; i += 1) {
      expect(boundedLimiter.allow(`active-m-${i}`, true)).toBe(true);
      expect(boundedLimiter.getTrackedKeyCount()).toBeLessThanOrEqual(16);
      activeNow += 10;
    }
    expect(boundedLimiter.getTrackedKeyCount()).toBe(16);

    // Per-key expiry filter without global sweep + never stores empty [] bucket on rejection
    let perKeyNow = 100_000;
    const perKeyLimiter = new HttpSlidingWindowRateLimiter({
      maxReadsPerMinute: 2,
      maxMutationsPerMinute: 2,
      windowMs: 5_000,
      nowMs: () => perKeyNow,
    });
    expect(perKeyLimiter.allow('k-exp', false, 1)).toBe(true); // triggers initial sweep at t=100_000
    perKeyNow = 103_000;
    expect(perKeyLimiter.allow('k-exp', false, 1)).toBe(true); // partial expiry target: [100_000, 103_000]
    perKeyNow = 105_000;
    expect(perKeyLimiter.allow('k-keep', false, 1)).toBe(true); // triggers sweep at t=105_000 (lastSweep=105_000)
    perKeyNow = 108_500; // < lastSweep + 5_000, so NO global sweep; k-exp's 103_000 expired (>5_000 ago)!
    expect(perKeyLimiter.allow('k-exp', false, 3)).toBe(false); // cost 3 > max 2 -> rejected; empty bucket deleted!
    expect(perKeyLimiter.getTrackedKeyCount()).toBe(1); // only k-keep remains, no empty [] stored for k-exp!
    // Partial trim without deleting key
    perKeyNow = 110_000;
    expect(perKeyLimiter.allow('k-partial', false, 1)).toBe(true); // sweep at 110_000
    perKeyNow = 113_000;
    expect(perKeyLimiter.allow('k-partial', false, 1)).toBe(true);
    perKeyNow = 115_000;
    expect(perKeyLimiter.allow('k-other', false, 1)).toBe(true); // sweep at 115_000 (lastSweep=115_000)
    perKeyNow = 116_000; // 110_000 already pruned; add 2 more at 116_000 and 119_000
    expect(perKeyLimiter.allow('k-partial', false, 1)).toBe(true); // now [113_000, 116_000]
    perKeyNow = 118_500; // 113_000 expired, 116_000 still active, no global sweep!
    expect(perKeyLimiter.allow('k-partial', false, 1)).toBe(true); // trims 113_000, allows 118_500

    // Atomic allowDual: rejected mixed batch never burns read OR mutation quota
    let dualNow = 200_000;
    const dualLimiter = new HttpSlidingWindowRateLimiter({
      maxReadsPerMinute: 3,
      maxMutationsPerMinute: 2,
      windowMs: 10_000,
      nowMs: () => dualNow,
    });
    expect(dualLimiter.allowDual('batch-user', 0, 0)).toBe(true);
    expect(dualLimiter.getTrackedKeyCount()).toBe(0);
    // Read cost (4) exceeds cap (3), mutation cost (2) fits -> must reject AND burn ZERO mutation slots
    expect(dualLimiter.allowDual('batch-user', 4, 2)).toBe(false);
    expect(dualLimiter.getTrackedKeyCount()).toBe(0);
    // Mutation cost (3) exceeds cap (2), read cost (2) fits -> must reject AND burn ZERO read slots
    expect(dualLimiter.allowDual('batch-user', 2, 3)).toBe(false);
    expect(dualLimiter.getTrackedKeyCount()).toBe(0);
    // Both fit -> succeeds atomically and consumes exact quotas (2 reads, 1 mutation)
    expect(dualLimiter.allowDual('batch-user', 2, 1)).toBe(true);
    expect(dualLimiter.allowDual('batch-user', 1, 1)).toBe(true);
    expect(dualLimiter.allowDual('batch-user', 1, 0)).toBe(false);
    expect(dualLimiter.allowDual('batch-user', 0, 1)).toBe(false);
    dualNow += 10_001;
    expect(dualLimiter.allowDual('batch-user', 1, 1)).toBe(true);

    // Async NDJSON audit sink: flush(), 0600 mode, secret redaction, symlink/non-file rejection via onError
    const dir = makeTempDir();
    const auditFile = path.join(dir, 'logs', 'audit.ndjson');
    const sinkErrors: unknown[] = [];
    const sink = createNdjsonAuditSink(auditFile, (err) => sinkErrors.push(err));
    sink({
      ts: '2026-12-22T00:00:00.000Z',
      method: 'POST',
      path: '/mcp',
      status: 200,
      clientIp: '127.0.0.1',
      principalId: 'ops',
      tool: 'npm_list_instances',
      resource: '/nginx/proxy-hosts',
      targetId: 1,
      durationMs: 4.2,
      error: 'Bearer supersecrettoken12345 Basic dXNlcjpwYXNz',
    });
    await sink.flush?.();
    expect(sinkErrors).toEqual([]);
    expect(fs.statSync(auditFile).mode & 0o777).toBe(0o600);
    const written = fs.readFileSync(auditFile, 'utf8');
    expect(written.endsWith('\n')).toBe(true);
    expect(written).toContain('[REDACTED]');
    expect(written).not.toContain('supersecrettoken12345');
    expect(written).not.toContain('dXNlcjpwYXNz');

    // Symlink leaf target blocked by O_NOFOLLOW and routed to onError without unhandled rejection
    const target = path.join(dir, 'real.ndjson');
    const link = path.join(dir, 'symlink.ndjson');
    fs.writeFileSync(target, '');
    fs.symlinkSync(target, link);
    const leafErrors: unknown[] = [];
    const linkSink = createNdjsonAuditSink(link, (err) => leafErrors.push(err));
    linkSink({
      ts: '2026-12-22T00:00:00.000Z',
      method: 'GET',
      path: '/healthz',
      status: 200,
      clientIp: '127.0.0.1',
      principalId: 'anonymous',
      durationMs: 1,
    });
    await linkSink.flush?.();
    expect(leafErrors).toHaveLength(1);

    // Omitted onError still swallows rejection cleanly without unhandled rejection
    const quietLinkSink = createNdjsonAuditSink(link);
    quietLinkSink({
      ts: '2026-12-22T00:00:00.000Z',
      method: 'GET',
      path: '/healthz',
      status: 200,
      clientIp: '127.0.0.1',
      principalId: 'anonymous',
      durationMs: 1,
    });
    await quietLinkSink.flush?.();

    // Symlink parent directory rejected synchronously on creation
    const realParent = path.join(dir, 'real-parent');
    fs.mkdirSync(realParent);
    const symParent = path.join(dir, 'sym-parent');
    fs.symlinkSync(realParent, symParent);
    expect(() => createNdjsonAuditSink(path.join(symParent, 'audit.ndjson'))).toThrow(
      NpmSecurityError
    );

    // Parent directory swapped to symlink after sink creation (TOCTOU) routed to onError
    const swapDir = path.join(dir, 'swap-dir');
    const swapErrors: unknown[] = [];
    const swapSink = createNdjsonAuditSink(path.join(swapDir, 'audit.ndjson'), (err) =>
      swapErrors.push(err)
    );
    fs.rmSync(swapDir, { recursive: true, force: true });
    fs.symlinkSync(realParent, swapDir);
    swapSink({
      ts: '2026-12-22T00:00:00.000Z',
      method: 'GET',
      path: '/healthz',
      status: 200,
      clientIp: '127.0.0.1',
      principalId: 'anonymous',
      durationMs: 1,
    });
    await swapSink.flush?.();
    expect(swapErrors).toHaveLength(1);
    expect(swapErrors[0]).toBeInstanceOf(NpmSecurityError);

    // Character device (/dev/null) rejected as non-regular file and routed to onError
    const devNullErrors: unknown[] = [];
    const devNullSink = createNdjsonAuditSink('/dev/null', (err) => devNullErrors.push(err));
    devNullSink({
      ts: '2026-12-22T00:00:00.000Z',
      method: 'GET',
      path: '/healthz',
      status: 200,
      clientIp: '127.0.0.1',
      principalId: 'anonymous',
      durationMs: 1,
    });
    await devNullSink.flush?.();
    expect(devNullErrors).toHaveLength(1);
    expect(devNullErrors[0]).toBeInstanceOf(NpmSecurityError);

    expect(formatRedactedErrorLog(new Error('Bearer secret123456789'))).toContain('[REDACTED]');
    expect(formatRedactedErrorLog('raw error')).toBe('raw error');
    expect(formatRedactedErrorLog('z'.repeat(450))).toHaveLength(300);
  });

  it('PA-R2-08 & PA-R2-15 validates MCP_HTTP_ALLOWED_CIDRS and closes owned clients on startup/close failures', async () => {
    const validCfg = loadHttpServerConfigFromEnv({
      MCP_HTTP_ALLOWED_CIDRS: '127.0.0.1, 10.0.0.0/8, ::1/128',
    });
    expect(validCfg.allowedClientCidrs).toEqual(['127.0.0.1', '10.0.0.0/8', '::1/128']);
    for (const badCidrs of [
      '10.0.0.1/',
      '10.0.0.0/33',
      '::ffff:10.0.0.0/16',
      '10.0.0.1%foo/8',
      '127.0.0.1%eth0',
      'not-an-ip',
    ]) {
      expect(
        () => loadHttpServerConfigFromEnv({ MCP_HTTP_ALLOWED_CIDRS: badCidrs }),
        badCidrs
      ).toThrow(NpmConfigError);
    }

    const runtime = loadRuntimeConfig({
      NPM_URL: 'http://127.0.0.1:81',
      NPM_EMAIL: 'agent@example.com',
      NPM_PASSWORD: 'pw',
    });
    const strongToken = 't'.repeat(40);
    const dir = makeTempDir();
    const realParent = path.join(dir, 'real');
    fs.mkdirSync(realParent);
    const symParent = path.join(dir, 'sym');
    fs.symlinkSync(realParent, symParent);

    const closeSpy = vi.spyOn(NpmClient.prototype, 'close');
    try {
      // 1. startStdio closes owned clients when transport.start() fails
      await expect(
        startMcpRuntime({
          mode: 'stdio',
          runtime,
          stdioTransport: {
            start: async () => {
              throw new Error('stdio connect failed');
            },
            send: async () => undefined,
            close: async () => undefined,
          },
        })
      ).rejects.toThrow(/stdio connect failed/);
      expect(closeSpy).toHaveBeenCalledTimes(1);

      // 2. startHttp closes owned clients when post-client startup step fails (symlink audit path)
      await expect(
        startMcpRuntime({
          mode: 'http',
          runtime,
          env: {
            MCP_HTTP_TOKEN: strongToken,
            MCP_HTTP_AUDIT_LOG_PATH: path.join(symParent, 'audit.ndjson'),
          },
        })
      ).rejects.toThrow(NpmSecurityError);
      expect(closeSpy).toHaveBeenCalledTimes(2);

      // 3. startHttp does NOT close caller-provided clients on startup failure
      const externalClient = new NpmClient(runtime.instances.get('default')!);
      await expect(
        startMcpRuntime({
          mode: 'http',
          runtime,
          env: {
            MCP_HTTP_TOKEN: strongToken,
            MCP_HTTP_AUDIT_LOG_PATH: path.join(symParent, 'audit.ndjson'),
          },
          serverDeps: { clients: new Map([['default', externalClient]]) },
        })
      ).rejects.toThrow(NpmSecurityError);
      expect(closeSpy).toHaveBeenCalledTimes(2);

      // 4. createHttpCloseHandler always runs auditSink.flush() and client.close() even when httpServer.close rejects
      const running = await startMcpRuntime({
        mode: 'http',
        runtime,
        hostOverride: '127.0.0.1',
        portOverride: 0,
        env: {
          MCP_HTTP_TOKEN: strongToken,
          MCP_HTTP_AUDIT_LOG_PATH: path.join(realParent, 'audit.ndjson'),
        },
      });
      await running.close();
      expect(closeSpy).toHaveBeenCalledTimes(3);
      await expect(running.close()).rejects.toThrow();
      expect(closeSpy).toHaveBeenCalledTimes(4);
    } finally {
      closeSpy.mockRestore();
    }
  });
});
