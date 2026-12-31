// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Security tests for REQ-042 & REQ-043 (SSRF-pinned remote OIDC/JWKS dynamic key rotation & HTTP auth).

import * as crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { loadHttpServerConfigFromEnv } from '../../src/runtime/bootstrap.js';
import { NpmConfigError, NpmSecurityError, NpmTransportError } from '../../src/security/errors.js';
import { verifyJwtWithKey } from '../../src/security/jwtVerifier.js';
import {
  OidcJwksVerifier,
  assertAllowedJwksUrl,
  type JwksFetchFn,
} from '../../src/security/oidcJwks.js';
import { authenticateHttpRequestAsync, prepareHttpAuthConfig } from '../../src/security/rbac.js';

function b64url(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj), 'utf8').toString('base64url');
}

function signEs256(
  privateKey: crypto.KeyObject,
  kid: string,
  payload: Record<string, unknown>
): string {
  const input = `${b64url({ alg: 'ES256', typ: 'JWT', kid })}.${b64url(payload)}`;
  const sig = crypto.sign('sha256', Buffer.from(input, 'utf8'), {
    key: privateKey,
    dsaEncoding: 'ieee-p1363',
  });
  return `${input}.${sig.toString('base64url')}`;
}

function exportEcJwk(
  publicKey: crypto.KeyObject,
  kid: string,
  extra: Record<string, unknown> = {}
) {
  return {
    ...(publicKey.export({ format: 'jwk' }) as Record<string, unknown>),
    kid,
    use: 'sig',
    alg: 'ES256',
    ...extra,
  };
}

describe('REQ-042 & REQ-043: Remote OIDC/JWKS dynamic key rotation & SSRF hardening', () => {
  it('REQ-042 enforces HTTPS-only, allowlist, traversal, userinfo, and port guards on JWKS URLs', () => {
    expect(
      assertAllowedJwksUrl('  https://idp.example.com:443/.well-known/jwks.json?v=1..2  ', [
        '  IDP.EXAMPLE.COM  ',
        '',
        'bad\n.example.com',
      ]).hostname
    ).toBe('idp.example.com');

    const expectSsrf = (fn: () => unknown, pattern: RegExp): void => {
      try {
        fn();
        expect.unreachable('expected NpmSecurityError');
      } catch (err) {
        expect(err).toBeInstanceOf(NpmSecurityError);
        expect((err as NpmSecurityError).code).toBe('SSRF_BLOCKED');
        expect((err as Error).message).toMatch(pattern);
      }
    };

    expectSsrf(
      () => assertAllowedJwksUrl('http://idp.example.com/jwks.json', ['idp.example.com']),
      /HTTPS/
    );
    expectSsrf(
      () =>
        assertAllowedJwksUrl('https://user:pass@idp.example.com/jwks.json', ['idp.example.com']),
      /Userinfo/
    );
    expectSsrf(
      () => assertAllowedJwksUrl('https://user@idp.example.com/jwks.json', ['idp.example.com']),
      /Userinfo/
    );
    expectSsrf(
      () => assertAllowedJwksUrl('https://:pass@idp.example.com/jwks.json', ['idp.example.com']),
      /Userinfo/
    );
    expectSsrf(
      () => assertAllowedJwksUrl('https://idp.example.com:8443/jwks.json', ['idp.example.com']),
      /port 443/
    );
    expectSsrf(
      () => assertAllowedJwksUrl('https://idp.example.com/a/../jwks.json', ['idp.example.com']),
      /Path traversal/
    );
    expectSsrf(
      () => assertAllowedJwksUrl('https://idp.example.com/./jwks.json', ['idp.example.com']),
      /Path traversal/
    );
    expectSsrf(
      () => assertAllowedJwksUrl('https://idp.example.com/jwks\\evil', ['idp.example.com']),
      /forbidden control characters or backslashes/
    );
    expectSsrf(
      () => assertAllowedJwksUrl('https://idp.example.com/jwks\x00', ['idp.example.com']),
      /forbidden control characters or backslashes/
    );
    expectSsrf(
      () => assertAllowedJwksUrl('https://evil.example.com/jwks.json', ['idp.example.com']),
      /not on the configured allowlist/
    );
    expectSsrf(
      () => assertAllowedJwksUrl('https://idp.example.com/jwks.json', []),
      /not on the configured allowlist/
    );
    expectSsrf(
      () => assertAllowedJwksUrl('https://idp.example.com/%ZZ', ['idp.example.com']),
      /Malformed percent-encoding/
    );
    expectSsrf(
      () => assertAllowedJwksUrl('https://idp.example.com/a%5cb', ['idp.example.com']),
      /path contains forbidden characters/
    );
    expectSsrf(
      () => assertAllowedJwksUrl('https://idp.example.com/a%00b', ['idp.example.com']),
      /path contains forbidden characters/
    );
    expectSsrf(
      () => assertAllowedJwksUrl('not-a-url', ['idp.example.com']),
      /Invalid OIDC JWKS URL/
    );
  });

  it('REQ-042 supports dynamic kid rotation, in-flight dedup, unknown-kid cooldown, and stale-if-error', async () => {
    const k1 = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const k2 = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    let activeKeys = [exportEcJwk(k1.publicKey, 'kid-1')];
    let fetchCount = 0;
    let failHttp = false;
    let now = 1_770_000_000_000;
    const nowSec = Math.floor(now / 1000);

    const tok1 = signEs256(k1.privateKey, 'kid-1', {
      iss: 'https://idp.example.com',
      aud: 'mcp-npm',
      sub: 'alice',
      mcp_role: 'secops',
      scope: 'npm:read npm:audit',
      exp: nowSec + 600,
    });
    const tok2 = signEs256(k2.privateKey, 'kid-2', {
      iss: 'https://idp.example.com',
      aud: 'mcp-npm',
      sub: 'bob',
      mcp_role: 'admin',
      scope: 'npm:read npm:audit npm:mutate',
      exp: nowSec + 600,
    });
    const tokUnknown = signEs256(k2.privateKey, 'kid-unknown', {
      iss: 'https://idp.example.com',
      aud: 'mcp-npm',
      sub: 'eve',
      mcp_role: 'viewer',
      scope: 'npm:read',
      exp: nowSec + 600,
    });

    const fetchFn: JwksFetchFn = async () => {
      fetchCount += 1;
      if (failHttp) {
        return { ok: false, status: 503, text: async () => 'down' };
      }
      return { ok: true, status: 200, text: async () => JSON.stringify({ keys: activeKeys }) };
    };

    const verifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example.com/.well-known/jwks.json',
      allowedHosts: ['idp.example.com'],
      issuer: 'https://idp.example.com',
      audience: 'mcp-npm',
      expectedAlg: 'ES256',
      cacheTtlSeconds: 60,
      refreshCooldownMs: 30_000,
      nowMs: () => now,
      fetchFn,
      dnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
    });

    // Deduplicated concurrent fetches
    const [c1, c2] = await Promise.all([verifier.verifyToken(tok1), verifier.verifyToken(tok1)]);
    expect(c1?.principalId).toBe('alice');
    expect(c2?.principalId).toBe('alice');
    expect(fetchCount).toBe(1);

    // Unknown kid triggers refresh once then enters negative cooldown
    expect(await verifier.verifyToken(tokUnknown)).toBeNull();
    expect(fetchCount).toBe(2);
    expect(await verifier.verifyToken(tokUnknown)).toBeNull();
    expect(fetchCount).toBe(2);

    // Rotate to kid-2
    activeKeys = [exportEcJwk(k2.publicKey, 'kid-2')];
    const rotated = await verifier.verifyToken(tok2);
    expect(rotated?.principalId).toBe('bob');
    expect(fetchCount).toBe(3);

    // Stale-if-error preserves kid-2 when remote returns 503 after TTL expiry
    now += 120_000;
    failHttp = true;
    const staleVerified = await verifier.verifyToken(tok2);
    expect(staleVerified?.principalId).toBe('bob');
    expect(fetchCount).toBe(4);
  });

  it('REQ-042 fails closed on offlineMode, non-public DNS, oversized response, and incompatible JWK use/alg', async () => {
    const k1 = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const nowSec = Math.floor(Date.now() / 1000);
    const tok = signEs256(k1.privateKey, 'k1', {
      iss: 'https://idp.example.com',
      aud: 'mcp-npm',
      sub: 'alice',
      mcp_role: 'viewer',
      scope: 'npm:read',
      exp: nowSec + 300,
    });

    const offline = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example.com/jwks.json',
      allowedHosts: ['idp.example.com'],
      issuer: 'https://idp.example.com',
      audience: 'mcp-npm',
      offlineMode: true,
    });
    await expect(offline.verifyToken(tok)).rejects.toThrow(NpmSecurityError);

    const ssrf = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example.com/jwks.json',
      allowedHosts: ['idp.example.com'],
      issuer: 'https://idp.example.com',
      audience: 'mcp-npm',
      dnsLookupFn: async () => [{ address: '169.254.169.254', family: 4 }],
      fetchFn: async () => ({ ok: true, status: 200, text: async () => '{"keys":[]}' }),
    });
    await expect(ssrf.verifyToken(tok)).rejects.toThrow(NpmSecurityError);

    const huge = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example.com/jwks.json',
      allowedHosts: ['idp.example.com'],
      issuer: 'https://idp.example.com',
      audience: 'mcp-npm',
      maxResponseBytes: 1024,
      dnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchFn: async () => ({ ok: true, status: 200, text: async () => 'x'.repeat(2048) }),
    });
    await expect(huge.verifyToken(tok)).rejects.toThrow(NpmTransportError);

    const encOnly = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example.com/jwks.json',
      allowedHosts: ['idp.example.com'],
      issuer: 'https://idp.example.com',
      audience: 'mcp-npm',
      dnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchFn: async () => ({
        ok: true,
        status: 200,
        text: async () =>
          JSON.stringify({ keys: [exportEcJwk(k1.publicKey, 'k1', { use: 'enc' })] }),
      }),
    });
    expect(await encOnly.verifyToken(tok)).toBeNull();
  });

  it('REQ-043 integrates JWKS into prepareHttpAuthConfig, authenticateHttpRequestAsync, and bootstrap env', async () => {
    const k1 = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const nowMs = 1_770_000_000_000;
    const nowSec = Math.floor(nowMs / 1000);
    const token = signEs256(k1.privateKey, 'jwks-kid', {
      iss: 'https://idp.example.com',
      aud: 'mcp-npm',
      sub: 'secops-jwks',
      mcp_role: 'secops',
      scope: 'npm:read npm:audit',
      exp: nowSec + 300,
    });

    const prepared = prepareHttpAuthConfig({
      jwtJwksUrl: 'https://idp.example.com/jwks.json',
      jwtJwksAllowedHosts: ['idp.example.com'],
      jwtIssuer: 'https://idp.example.com',
      jwtAudience: 'mcp-npm',
      jwtAlg: 'ES256',
      nowSeconds: () => nowSec,
      jwksDnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
      jwksFetchFn: async () => ({
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ keys: [exportEcJwk(k1.publicKey, 'jwks-kid')] }),
      }),
    });
    const principal = await authenticateHttpRequestAsync(`Bearer ${token}`, prepared);
    expect(principal?.principalId).toBe('secops-jwks');
    expect(principal?.authMethod).toBe('jwt_jwks');
    expect(principal?.scopes.has('npm:audit')).toBe(true);

    expect(() =>
      prepareHttpAuthConfig({
        jwtJwksUrl: 'https://idp.example.com/jwks.json',
        jwtIssuer: 'https://idp.example.com',
        jwtAudience: 'mcp-npm',
      })
    ).toThrow(NpmConfigError);

    const envCfg = loadHttpServerConfigFromEnv({
      MCP_JWT_JWKS_URL: 'https://idp.example.com/jwks.json',
      MCP_JWT_JWKS_ALLOWED_HOSTS: 'idp.example.com,auth.example.com',
      MCP_JWT_JWKS_TTL_SECONDS: '180',
      MCP_JWT_ISSUER: 'https://idp.example.com',
      MCP_JWT_AUDIENCE: 'mcp-npm',
      MCP_JWT_ALG: 'ES256',
    });
    expect(envCfg.auth?.jwtJwksUrl).toBe('https://idp.example.com/jwks.json');
    expect(envCfg.auth?.jwtJwksAllowedHosts).toEqual(['idp.example.com', 'auth.example.com']);
    expect(envCfg.auth?.jwtJwksTtlSeconds).toBe(180);

    expect(() => loadHttpServerConfigFromEnv({ MCP_JWT_JWKS_TTL_SECONDS: '99999' })).toThrow(
      NpmConfigError
    );
  });

  it('REQ-042 covers edge branches for verifyJwtWithKey, streams, malformed JWKS, no-kid, DNS empty, and cooldown eviction', async () => {
    const k1 = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const k2 = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const nowSec = Math.floor(Date.now() / 1000);
    const claimCfg = {
      expectedAlg: 'ES256' as const,
      issuer: 'https://idp.example.com',
      audience: 'mcp-npm',
      nowSeconds: () => nowSec,
    };
    const tokValid = signEs256(k1.privateKey, 'k1', {
      iss: 'https://idp.example.com',
      aud: 'mcp-npm',
      sub: 'alice',
      mcp_role: 'viewer',
      scope: 'npm:read',
      exp: nowSec + 300,
    });
    expect(verifyJwtWithKey('not-a-jwt', k1.publicKey, claimCfg)).toBeNull();
    expect(verifyJwtWithKey(tokValid, k2.publicKey, claimCfg)).toBeNull();

    // URL validation edge cases
    expect(assertAllowedJwksUrl('https://idp.example.com', ['idp.example.com']).pathname).toBe('/');
    expect(
      assertAllowedJwksUrl('https://idp.example.com:8443/jwks', ['idp.example.com'], true).port
    ).toBe('8443');
    expect(() => assertAllowedJwksUrl('', ['idp.example.com'])).toThrow(NpmSecurityError);
    expect(() => assertAllowedJwksUrl('not-a-url', ['idp.example.com'])).toThrow(NpmSecurityError);
    expect(() => assertAllowedJwksUrl('https://idp.example.com/%ZZ', ['idp.example.com'])).toThrow(
      NpmSecurityError
    );
    expect(() =>
      assertAllowedJwksUrl('https://idp.example.com/a%5cb', ['idp.example.com'])
    ).toThrow(NpmSecurityError);

    // Stream response (within limit and exceeding limit)
    const makeStream = (chunks: string[]): ReadableStream<Uint8Array> =>
      new ReadableStream<Uint8Array>({
        start(ctrl) {
          for (const c of chunks) {
            ctrl.enqueue(Buffer.from(c, 'utf8'));
          }
          ctrl.close();
        },
      });
    const jwksBody = JSON.stringify({ keys: [exportEcJwk(k1.publicKey, 'k1')] });
    const streamVerifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example.com/jwks.json',
      allowedHosts: ['idp.example.com'],
      issuer: 'https://idp.example.com',
      audience: 'mcp-npm',
      dnsLookupFn: async () => [{ address: '2606:2800:220:1:248:1893:25c8:1946' }],
      fetchFn: async () => ({
        ok: true,
        status: 200,
        body: makeStream([jwksBody.slice(0, 20), jwksBody.slice(20)]),
        text: async () => jwksBody,
      }),
    });
    expect(await streamVerifier.verifyToken('bad.token')).toBeNull();
    expect((await streamVerifier.verifyToken(tokValid))?.principalId).toBe('alice');

    const streamTooBig = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example.com/jwks.json',
      allowedHosts: ['idp.example.com'],
      issuer: 'https://idp.example.com',
      audience: 'mcp-npm',
      maxResponseBytes: 1024,
      dnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchFn: async () => ({
        ok: true,
        status: 200,
        body: makeStream(['a'.repeat(700), 'b'.repeat(700)]),
        text: async () => '',
      }),
    });
    await expect(streamTooBig.verifyToken(tokValid)).rejects.toThrow(NpmTransportError);

    // Empty DNS records & non-200 HTTP & malformed JSON/JWK & wrong alg
    const emptyDns = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example.com/jwks.json',
      allowedHosts: ['idp.example.com'],
      issuer: 'https://idp.example.com',
      audience: 'mcp-npm',
      dnsLookupFn: async () => [],
      fetchFn: async () => ({ ok: true, status: 200, text: async () => '{}' }),
    });
    await expect(emptyDns.verifyToken(tokValid)).rejects.toThrow(NpmSecurityError);

    const errHttp = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example.com/jwks.json',
      allowedHosts: ['idp.example.com'],
      issuer: 'https://idp.example.com',
      audience: 'mcp-npm',
      dnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchFn: async () => ({ ok: false, status: 503, text: async () => 'err' }),
    });
    expect(await errHttp.verifyToken(tokValid)).toBeNull();

    const transportThrow = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example.com/jwks.json',
      allowedHosts: ['idp.example.com'],
      issuer: 'https://idp.example.com',
      audience: 'mcp-npm',
      dnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchFn: async () => {
        throw new Error('network down');
      },
    });
    await expect(transportThrow.verifyToken(tokValid)).rejects.toThrow('network down');

    for (const badPayload of [
      'null',
      JSON.stringify({ keys: 'not-array' }),
      JSON.stringify({ keys: [exportEcJwk(k1.publicKey, 'k1', { alg: 'RS256' })] }),
      JSON.stringify({ keys: [{ kty: 'EC', kid: 'k1', use: 'sig', alg: 'ES256', crv: 'bad' }] }),
    ]) {
      const v = new OidcJwksVerifier({
        jwksUrl: 'https://idp.example.com/jwks.json',
        allowedHosts: ['idp.example.com'],
        issuer: 'https://idp.example.com',
        audience: 'mcp-npm',
        dnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
        fetchFn: async () => ({ ok: true, status: 200, text: async () => badPayload }),
      });
      expect(await v.verifyToken(tokValid)).toBeNull();
    }

    // Token without kid (single key matches; multi-key returns null) + unknown-kid eviction (>64) & cooldown expiry
    const noKidInput = `${b64url({ alg: 'ES256', typ: 'JWT' })}.${b64url({
      iss: 'https://idp.example.com',
      aud: 'mcp-npm',
      sub: 'nokid',
      mcp_role: 'viewer',
      scope: 'npm:read',
      exp: nowSec + 300,
    })}`;
    const noKidTok = `${noKidInput}.${crypto
      .sign('sha256', Buffer.from(noKidInput), { key: k1.privateKey, dsaEncoding: 'ieee-p1363' })
      .toString('base64url')}`;
    expect((await streamVerifier.verifyToken(noKidTok))?.principalId).toBe('nokid');

    let fakeNow = 1_770_000_000_000;
    const multiKeyVerifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example.com/jwks.json',
      allowedHosts: ['idp.example.com'],
      issuer: 'https://idp.example.com',
      audience: 'mcp-npm',
      nowMs: () => fakeNow,
      refreshCooldownMs: 1_000,
      dnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchFn: async () => ({
        ok: true,
        status: 200,
        text: async () =>
          JSON.stringify({
            keys: [exportEcJwk(k1.publicKey, 'k1'), exportEcJwk(k2.publicKey, 'k2')],
          }),
      }),
    });
    expect(await multiKeyVerifier.verifyToken(noKidTok)).toBeNull();
    for (let i = 0; i < 66; i += 1) {
      const unkTok = signEs256(k1.privateKey, `unknown-${i}`, {
        iss: 'https://idp.example.com',
        aud: 'mcp-npm',
        sub: 'x',
        mcp_role: 'viewer',
        scope: 'npm:read',
        exp: nowSec + 300,
      });
      fakeNow += 2_000;
      expect(await multiKeyVerifier.verifyToken(unkTok)).toBeNull();
    }
    // Re-check expired cooldown entry
    const retryTok = signEs256(k1.privateKey, 'unknown-65', {
      iss: 'https://idp.example.com',
      aud: 'mcp-npm',
      sub: 'x',
      mcp_role: 'viewer',
      scope: 'npm:read',
      exp: nowSec + 300,
    });
    fakeNow += 2_000;
    expect(await multiKeyVerifier.verifyToken(retryTok)).toBeNull();

    // Weak/mismatched curve (P-384 for ES256) rejected by isStrongJwtPublicKey + stale-if-error on transport throw
    const weakCurve = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
    const weakJwkVerifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example.com/jwks.json',
      allowedHosts: ['idp.example.com'],
      issuer: 'https://idp.example.com',
      audience: 'mcp-npm',
      dnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchFn: async () => ({
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ keys: [exportEcJwk(weakCurve.publicKey, 'k1')] }),
      }),
    });
    expect(await weakJwkVerifier.verifyToken(tokValid)).toBeNull();

    let staleNow = 1_770_000_000_000;
    let shouldThrow = false;
    const staleThrowVerifier = new OidcJwksVerifier({
      jwksUrl: 'https://idp.example.com/jwks.json',
      allowedHosts: ['idp.example.com'],
      issuer: 'https://idp.example.com',
      audience: 'mcp-npm',
      cacheTtlSeconds: 60,
      staleIfErrorMs: 600_000,
      nowMs: () => staleNow,
      dnsLookupFn: async () => [{ address: '93.184.216.34', family: 4 }],
      fetchFn: async () => {
        if (shouldThrow) {
          throw new Error('upstream 502 reset');
        }
        return {
          ok: true,
          status: 200,
          text: async () => JSON.stringify({ keys: [exportEcJwk(k1.publicKey, 'k1')] }),
        };
      },
    });
    expect((await staleThrowVerifier.verifyToken(tokValid))?.principalId).toBe('alice');
    staleNow += 120_000;
    shouldThrow = true;
    expect((await staleThrowVerifier.verifyToken(tokValid))?.principalId).toBe('alice');

    // Exercise failure cooldown short-circuit in loadCachedOrFetchKeys & default pinned fetchFn path
    expect(await errHttp.verifyToken(tokValid)).toBeNull();

    const defaultFetchVerifier = new OidcJwksVerifier({
      jwksUrl: 'https://127.0.0.1:1/jwks.json',
      allowedHosts: ['127.0.0.1'],
      issuer: 'https://idp.example.com',
      audience: 'mcp-npm',
      allowNonStandardPort: true,
      allowLoopbackForTest: true,
      timeoutMs: 300,
      dnsLookupFn: async () => [{ address: '127.0.0.1', family: 4 }],
    });
    await expect(defaultFetchVerifier.verifyToken(tokValid)).rejects.toThrow();
  });
});
