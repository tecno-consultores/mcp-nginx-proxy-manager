// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { EXIT_SECURITY, NpmConfigError, NpmSecurityError } from '../../src/security/errors.js';
import {
  HttpSlidingWindowRateLimiter,
  createNdjsonAuditSink,
  formatRedactedErrorLog,
} from '../../src/security/httpSecurity.js';
import { isIpInCidr, isLocalOrPrivateIp } from '../../src/security/ipCidr.js';
import {
  createJwtPublicKeyObject,
  isStrongJwtPublicKey,
  verifyPemJwt,
  type JwtSupportedAlg,
} from '../../src/security/jwtVerifier.js';
import {
  assertHttpAuthConfigured,
  authenticateHttpRequest,
  type HttpAuthConfig,
} from '../../src/security/rbac.js';

const tempDirs: string[] = [];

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

describe('REQ-021, REQ-022 & REQ-023: IP CIDR, Asymmetric JWT, RBAC 0600, Rate Limiter & NDJSON Audit', () => {
  it('REQ-022 evaluates IPv4/IPv6 CIDR matching and private/local IP checks accurately', () => {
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
    expect(isIpInCidr('::1', '::1/128')).toBe(true);
    expect(isIpInCidr('::1', '::1')).toBe(true);
    expect(isIpInCidr('fd12:3456::1', 'fc00::/7')).toBe(true);
    expect(isIpInCidr('2001:db8::1', 'fc00::/7')).toBe(false);
    expect(isIpInCidr('2001:db8::1', '::/0')).toBe(true);
    expect(isIpInCidr('2001:0db8:0000:0000:0000:0000:0000:0001', '2001:db8::/32')).toBe(true);

    // Invalid / mismatched inputs fail closed
    expect(isIpInCidr('127.0.0.1', '')).toBe(false);
    expect(isIpInCidr('127.0.0.1', '10.0.0.0/8/16')).toBe(false);
    expect(isIpInCidr('127.0.0.1', '::1/128')).toBe(false);
    expect(isIpInCidr('127.0.0.1', '10.0.0.0/33')).toBe(false);
    expect(isIpInCidr('127.0.0.1', '10.0.0.0/-1')).toBe(false);
    expect(isIpInCidr('127.0.0.1', '10.0.0.0/8.5')).toBe(false);
    expect(isIpInCidr('::1', '::1/129')).toBe(false);
    expect(isIpInCidr('::1', '::1/-1')).toBe(false);
    expect(isIpInCidr('invalid', '10.0.0.0/8')).toBe(false);
    expect(isIpInCidr('invalid', 'invalid')).toBe(false);
  });

  it('REQ-021 verifies ES256 and RS256 PEM JWTs and rejects alg:none, HS256, weak keys, and bad claims', () => {
    const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const ecPubPem = ec.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const rsaPubPem = rsa.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const weakEc = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
    const weakEcPubPem = weakEc.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    // eslint-disable-next-line sonarjs/no-weak-keys
    const weakRsa = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });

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
    ]) {
      expect(verifyPemJwt(bad, cfg)).toBeNull();
    }
  });

  it('REQ-021 enforces fail-closed HTTP auth config, static Bearer >=32, 0600 RBAC YAML, and JWT RBAC', () => {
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

    // Static bearer authentication
    expect(authenticateHttpRequest(undefined, { bearerToken: strongToken })).toBeNull();
    expect(authenticateHttpRequest('Basic abc', { bearerToken: strongToken })).toBeNull();
    expect(authenticateHttpRequest('Bearer   ', { bearerToken: strongToken })).toBeNull();
    expect(
      authenticateHttpRequest(`Bearer ${'b'.repeat(40)}`, { bearerToken: strongToken })
    ).toBeNull();
    expect(() => authenticateHttpRequest('Bearer short', { bearerToken: 'short' })).toThrow(
      NpmSecurityError
    );

    const staticP = authenticateHttpRequest(`Bearer ${strongToken}`, {
      bearerToken: strongToken,
      defaultRole: 'secops',
    });
    expect(staticP?.role).toBe('secops');
    expect(staticP?.scopes.has('npm:audit')).toBe(true);
    const defaultRoleP = authenticateHttpRequest(`Bearer ${strongToken}`, {
      bearerToken: strongToken,
    });
    expect(defaultRoleP?.role).toBe('viewer');

    // 0600 RBAC YAML file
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
    expect(assertHttpAuthConfigured({ scopedTokensFile: rbacPath }).scopedTokensFile).toBe(
      rbacPath
    );
    const opToken = 'z'.repeat(40);
    const rbacP = authenticateHttpRequest(`Bearer ${opToken}`, {
      scopedTokensFile: rbacPath,
      env: { CI_OP_TOKEN: opToken },
    });
    expect(rbacP?.principalId).toBe('ci-operator');
    expect(rbacP?.scopes.has('npm:mutate')).toBe(true);
    expect(rbacP?.toolsetProfile).toBe('full');
    expect(
      authenticateHttpRequest(`Bearer ${'m'.repeat(40)}`, { scopedTokensFile: rbacPath })
    ).toBeNull();

    // Invalid RBAC YAML throws NpmConfigError
    expect(() =>
      authenticateHttpRequest(`Bearer ${opToken}`, { preloadedScopedTokensRaw: 'tokens: []' })
    ).toThrow(NpmConfigError);

    // JWT RBAC via 0600 PEM file (valid + valid profile + preloaded PEM + invalid role + unknown scopes)
    const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const ecPubPemStr = ec.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const pemPath = path.join(dir, 'jwt.pub.pem');
    fs.writeFileSync(pemPath, ecPubPemStr, { mode: 0o600 });
    const now = 1_700_000_000;
    const jwtCfg: HttpAuthConfig = {
      jwtPubkeyFile: pemPath,
      jwtIssuer: 'https://idp.example.com',
      jwtAudience: 'mcp-npm',
      nowSeconds: () => now,
    };
    expect(assertHttpAuthConfigured(jwtCfg).jwtPubkeyFile).toBe(pemPath);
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
  });

  it('REQ-022 & REQ-023 enforces sliding-window read/mutation rate limits and symlink-safe 0600 NDJSON audit logs', () => {
    let now = 100_000;
    const limiter = new HttpSlidingWindowRateLimiter({
      maxReadsPerMinute: 2,
      maxMutationsPerMinute: 2,
      windowMs: 5_000,
      nowMs: () => now,
    });
    expect(limiter.allow('c1')).toBe(true);
    expect(limiter.allow('c1', false)).toBe(true);
    expect(limiter.allow('c1', false)).toBe(false);
    expect(limiter.allow('c1', true)).toBe(true);
    expect(limiter.allow('c1', true)).toBe(true);
    expect(limiter.allow('c1', true)).toBe(false);
    now += 4_000; // still inside 5s window (kills Math.min(1000, windowMs))
    expect(limiter.allow('c1', true)).toBe(false);
    now += 1_000; // exact cutoff now === ts + windowMs expires old entries (kills ts >= cutoff)
    expect(limiter.allow('c1', true)).toBe(true);

    const dir = makeTempDir();
    const auditFile = path.join(dir, 'logs', 'audit.ndjson');
    const sink = createNdjsonAuditSink(auditFile);
    sink({
      ts: '2026-12-22T00:00:00.000Z',
      method: 'POST',
      path: '/mcp',
      status: 200,
      clientIp: '127.0.0.1',
      principalId: 'ops',
      tool: 'npm_list_instances',
      durationMs: 4.2,
      error: 'Bearer supersecrettoken12345',
    });
    expect(fs.statSync(auditFile).mode & 0o777).toBe(0o600);
    const written = fs.readFileSync(auditFile, 'utf8');
    expect(written.endsWith('\n')).toBe(true);
    expect(written).toContain('[REDACTED]');
    expect(written).not.toContain('supersecrettoken12345');

    // Symlink target blocked by O_NOFOLLOW
    const target = path.join(dir, 'real.ndjson');
    const link = path.join(dir, 'symlink.ndjson');
    fs.writeFileSync(target, '');
    fs.symlinkSync(target, link);
    const linkSink = createNdjsonAuditSink(link);
    expect(() =>
      linkSink({
        ts: '2026-12-22T00:00:00.000Z',
        method: 'GET',
        path: '/healthz',
        status: 200,
        clientIp: '127.0.0.1',
        principalId: 'anonymous',
        durationMs: 1,
      })
    ).toThrow();

    expect(formatRedactedErrorLog(new Error('Bearer secret123456789'))).toContain('[REDACTED]');
    expect(formatRedactedErrorLog('raw error')).toBe('raw error');
    expect(formatRedactedErrorLog('z'.repeat(450))).toHaveLength(300);
  });
});
