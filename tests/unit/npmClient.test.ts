// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import type * as tls from 'node:tls';
import { describe, expect, it } from 'vitest';
import { InstanceCircuitBreaker } from '../../src/client/circuitBreaker.js';
import { NpmClient, buildTlsDispatcher, verifyCertPin } from '../../src/client/npmClient.js';
import { decodeBase32, generateTotpCode } from '../../src/client/totp.js';
import {
  ResourceUpdateMutex,
  buildLetsEncryptPayload,
  isVersionAtLeast,
  mergeUpdatePayload,
  parseNpmVersionResponse,
  supportsNativeRestLogs,
} from '../../src/client/versionCompat.js';
import { DEFAULT_PROXY_DEFAULTS, type NpmInstanceConfig } from '../../src/config/inventory.js';
import {
  NpmApiError,
  NpmAuthError,
  NpmSecurityError,
  NpmTransportError,
  NpmValidationError,
} from '../../src/security/errors.js';
import { FakeNpmServer } from '../fakeNpmServer.js';

function baseInstance(overrides: Partial<NpmInstanceConfig> = {}): NpmInstanceConfig {
  return {
    id: 'homelab',
    url: 'http://127.0.0.1:81',
    email: 'agent@example.com',
    password: 'correct-secret',
    timeoutMs: 5000,
    allowWrites: true,
    protectedDomains: ['127.0.0.1'],
    proxyDefaults: { ...DEFAULT_PROXY_DEFAULTS },
    ...overrides,
  };
}

describe('REQ-005, REQ-006 & REQ-007: Adaptive NpmClient, Circuit Breaker, TOTP & Compat', () => {
  it('REQ-005 coalesces concurrent logins, retries once on 401, and never leaks JWT in toString/inspect', async () => {
    const fake = new FakeNpmServer({ expireTokenOnce: true });
    const client = new NpmClient(baseInstance(), { fetchFn: fake.createFetch() });
    expect(client.toString()).toContain('[unauthenticated]');

    const [a, b] = await Promise.all([
      client.get<Record<string, unknown>>('/nginx/proxy-hosts/1'),
      client.get<Record<string, unknown>>('/nginx/proxy-hosts/1'),
    ]);
    expect(a.id).toBe(1);
    expect(b.id).toBe(1);
    expect(fake.loginCalls).toBe(2); // initial coalesced login + single 401 re-auth
    expect(client.toString()).toContain('[authenticated]');
    expect(client.toString()).not.toContain('fake-jwt');
    const customInspect = (client as unknown as Record<symbol, () => string>)[
      Symbol.for('nodejs.util.inspect.custom')
    ]!;
    expect(customInspect.call(client)).toBe(client.toString());
  });

  it('REQ-005 completes RFC 6238 TOTP 2FA and Cloudflare Access Service Token headers', async () => {
    const totpSecret = 'JBSWY3DPEHPK3PXP';
    expect(decodeBase32('JBSWY3DPEHPK3PXP').toString('hex')).toBe('48656c6c6f21deadbeef');
    expect(() => decodeBase32('')).toThrow(/empty/i);
    expect(() => decodeBase32('INVALID!')).toThrow(/Invalid base32/);
    // Official RFC 6238 SHA-1 test vectors (ASCII "12345678901234567890")
    const rfcSecret = 'GEZD GNBV-GY3T QOJQ GEZD GNBV GY3T QOJQ=';
    expect(generateTotpCode(rfcSecret, 59_000)).toBe('287082');
    expect(generateTotpCode(rfcSecret, 1_111_111_109_000)).toBe('081804');
    expect(generateTotpCode(totpSecret, 59_000)).toMatch(/^\d{6}$/);

    // Circuit breaker default threshold (3) & exact error detail
    const defaultCb = new InstanceCircuitBreaker();
    defaultCb.recordFailure();
    defaultCb.recordFailure();
    expect(defaultCb.getState()).toBe('CLOSED');
    defaultCb.recordFailure();
    expect(defaultCb.getState()).toBe('OPEN');
    expect(() => defaultCb.assertCanRequest('edge-1')).toThrow(/edge-1/);

    const fake = new FakeNpmServer({
      require2fa: true,
      totpSecret,
      requireCfAccess: { id: 'cf-id-1', secret: 'cf-sec-1' },
    });
    const client = new NpmClient(
      baseInstance({
        totpSecret,
        cfAccessClientId: 'cf-id-1',
        cfAccessClientSecret: 'cf-sec-1',
      }),
      { fetchFn: fake.createFetch() }
    );
    const v = await client.getVersion();
    expect(v).toEqual({ major: 2, minor: 17, revision: 1 });
    expect(fake.twoFactorCalls).toBe(1);
    // Cached version avoids extra GET /
    expect(await client.getVersion()).toEqual(v);

    // Missing TOTP secret fails fast
    const noTotpClient = new NpmClient(
      baseInstance({ cfAccessClientId: 'cf-id-1', cfAccessClientSecret: 'cf-sec-1' }),
      { fetchFn: fake.createFetch() }
    );
    await expect(noTotpClient.get('/nginx/proxy-hosts/1')).rejects.toThrow(NpmAuthError);
  });

  it('REQ-005 validates SHA-256 TOFU certificate pinning and auth/API/transport error handling', async () => {
    const pin = 'ab'.repeat(32);
    const matchingCert = { fingerprint256: 'AB:'.repeat(31) + 'AB' } as tls.PeerCertificate;
    const wrongCert = { fingerprint256: 'CD:'.repeat(31) + 'CD' } as tls.PeerCertificate;
    expect(verifyCertPin(matchingCert, pin)).toBeUndefined();
    expect(verifyCertPin(wrongCert, pin)).toBeInstanceOf(NpmSecurityError);

    // Bad credentials -> NpmAuthError
    const fake = new FakeNpmServer();
    const badCreds = new NpmClient(baseInstance({ password: 'wrong' }), {
      fetchFn: fake.createFetch(),
    });
    await expect(badCreds.get('/nginx/proxy-hosts/1')).rejects.toThrow(NpmAuthError);

    // Non-401 login 500 & missing token field
    const server500 = new NpmClient(baseInstance(), {
      fetchFn: async () => new Response('err', { status: 500 }),
    });
    await expect(server500.get('/x')).rejects.toThrow(NpmAuthError);

    const noToken = new NpmClient(baseInstance(), {
      fetchFn: async () => new Response(JSON.stringify({}), { status: 200 }),
    });
    await expect(noToken.get('/x')).rejects.toThrow(NpmAuthError);

    // API 404 & DELETE & POST & plain-text response
    const client = new NpmClient(baseInstance(), { fetchFn: fake.createFetch() });
    await expect(client.get('/nginx/proxy-hosts/999')).rejects.toThrow(NpmApiError);
    expect(await client.delete('/nginx/proxy-hosts/1')).toBe(true);

    // Timeout, NpmSecurityError rethrow, non-Error throw, empty/plain-text API responses, default token expiry, and TLS dispatcher
    const defaultBreaker = new InstanceCircuitBreaker();
    expect(defaultBreaker.getState()).toBe('CLOSED');
    expect(new NpmTransportError('gw', 'GW', 502).status).toBe(502);

    const tmpCaDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-npm-ca-'));
    try {
      const caPath = path.join(tmpCaDir, 'ca.pem');
      fs.writeFileSync(caPath, '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n');
      expect(buildTlsDispatcher(baseInstance({ url: 'http://127.0.0.1:81' }))).toBeUndefined();
      expect(buildTlsDispatcher(baseInstance({ url: 'https://npm.example.com' }))).toBeUndefined();
      const disp = buildTlsDispatcher(
        baseInstance({
          url: 'https://npm.example.com',
          tlsCaFile: caPath,
          tlsFingerprintSha256: pin,
        })
      );
      expect(disp).toBeDefined();
      await disp?.close();
    } finally {
      fs.rmSync(tmpCaDir, { recursive: true, force: true });
    }

    const noExpClient = new NpmClient(baseInstance(), {
      fetchFn: async (input) => {
        const u = input instanceof URL ? input.toString() : '';
        if (u.endsWith('/api/tokens')) {
          return new Response(JSON.stringify({ token: 'tok-no-exp' }), { status: 200 });
        }
        if (u.includes('empty=1')) {
          return new Response('', { status: 200 });
        }
        if (u.includes('text=1')) {
          return new Response('plain-ok', { status: 200 });
        }
        return new Response('plain-err', { status: 500 });
      },
    });
    expect(await noExpClient.get('/x', { empty: 1, skip: undefined })).toBeUndefined();
    expect(await noExpClient.get('/x', { text: 1 })).toBe('plain-ok');
    await expect(noExpClient.get('/x')).rejects.toThrow(NpmApiError);

    const secThrowClient = new NpmClient(baseInstance(), {
      fetchFn: async () => {
        throw new NpmSecurityError('pin fail', 'TLS_PIN_MISMATCH');
      },
    });
    await expect(secThrowClient.get('/x')).rejects.toThrow(NpmSecurityError);

    const nonErrClient = new NpmClient(baseInstance(), {
      fetchFn: async () => {
        // eslint-disable-next-line @typescript-eslint/only-throw-error
        throw 'string-failure';
      },
    });
    await expect(nonErrClient.get('/x')).rejects.toThrow(NpmTransportError);

    const timeoutClient = new NpmClient(baseInstance(), {
      fetchFn: async () => {
        const e = new Error('timed out');
        e.name = 'TimeoutError';
        throw e;
      },
    });
    await expect(timeoutClient.post('/x', { a: 1 })).rejects.toThrow(NpmTransportError);
  });

  it('REQ-006 transitions per-instance circuit breaker CLOSED -> OPEN -> HALF_OPEN -> CLOSED', async () => {
    let clock = 1000;
    const breaker = new InstanceCircuitBreaker({
      failureThreshold: 3,
      resetTimeoutMs: 10_000,
      now: () => clock,
    });
    const fake = new FakeNpmServer({ failNextRequests: 3 });
    const client = new NpmClient(baseInstance(), {
      fetchFn: fake.createFetch(),
      now: () => clock,
      circuitBreaker: breaker,
    });

    for (let i = 0; i < 3; i += 1) {
      await expect(client.get('/nginx/proxy-hosts/1')).rejects.toThrow(NpmTransportError);
    }
    expect(breaker.getState()).toBe('OPEN');
    expect(breaker.getConsecutiveFailures()).toBe(3);
    await expect(client.get('/nginx/proxy-hosts/1')).rejects.toThrow(/Circuit breaker OPEN/);

    // Advance clock to HALF_OPEN, fail once -> back to OPEN
    clock += 10_000;
    expect(breaker.getState()).toBe('HALF_OPEN');
    breaker.recordFailure();
    expect(breaker.getState()).toBe('OPEN');

    // Advance again -> HALF_OPEN -> live request succeeds -> CLOSED
    clock += 10_000;
    const host = await client.get<Record<string, unknown>>('/nginx/proxy-hosts/1');
    expect(host.id).toBe(1);
    expect(breaker.getState()).toBe('CLOSED');
  });

  it("REQ-007 adapts Let's Encrypt payloads (<2.13 vs >=2.13) and serializes PUT read-merge-write", async () => {
    expect(parseNpmVersionResponse(null)).toEqual({ major: 2, minor: 17, revision: 0 });
    expect(parseNpmVersionResponse({ version: { major: 2, minor: 12, revision: 6 } })).toEqual({
      major: 2,
      minor: 12,
      revision: 6,
    });
    expect(isVersionAtLeast({ major: 3, minor: 0, revision: 0 }, 2, 13)).toBe(true);
    expect(supportsNativeRestLogs({ major: 2, minor: 17, revision: 1 })).toBe(true);
    expect(supportsNativeRestLogs({ major: 2, minor: 16, revision: 0 })).toBe(false);

    // NPM >= 2.13 omits letsencrypt_email / letsencrypt_agree
    const leModern = buildLetsEncryptPayload(
      { major: 2, minor: 17, revision: 1 },
      { domainNames: ['app.example.com'], email: 'admin@example.com' }
    );
    expect((leModern.meta as Record<string, unknown>).letsencrypt_email).toBeUndefined();

    // NPM < 2.13 requires email and includes legacy fields
    const leLegacy = buildLetsEncryptPayload(
      { major: 2, minor: 12, revision: 6 },
      { domainNames: ['app.example.com'], email: 'admin@example.com' }
    );
    expect((leLegacy.meta as Record<string, unknown>).letsencrypt_email).toBe('admin@example.com');
    expect((leLegacy.meta as Record<string, unknown>).letsencrypt_agree).toBe(true);
    expect(() =>
      buildLetsEncryptPayload(
        { major: 2, minor: 12, revision: 6 },
        { domainNames: ['app.example.com'] }
      )
    ).toThrow(NpmValidationError);

    // DNS-01 & wildcard validation
    const leDns = buildLetsEncryptPayload(
      { major: 2, minor: 17, revision: 1 },
      {
        domainNames: ['*.example.com'],
        dnsChallenge: true,
        dnsProvider: 'cloudflare',
        dnsProviderCredentials: 'dns_cloudflare_api_token=abc',
        propagationSeconds: 30,
      }
    );
    expect((leDns.meta as Record<string, unknown>).dns_provider).toBe('cloudflare');
    expect(() =>
      buildLetsEncryptPayload(
        { major: 2, minor: 17, revision: 1 },
        { domainNames: ['*.example.com'] }
      )
    ).toThrow(NpmValidationError);
    expect(() =>
      buildLetsEncryptPayload(
        { major: 2, minor: 17, revision: 1 },
        { domainNames: ['app.example.com'], dnsProvider: 'cloudflare' }
      )
    ).toThrow(NpmValidationError);
    expect(() =>
      buildLetsEncryptPayload(
        { major: 2, minor: 17, revision: 1 },
        { domainNames: ['*.example.com'], dnsChallenge: true }
      )
    ).toThrow(NpmValidationError);
    expect(() =>
      buildLetsEncryptPayload(
        { major: 2, minor: 17, revision: 1 },
        {
          domainNames: ['*.example.com'],
          dnsChallenge: true,
          dnsProvider: 'cf',
          dnsProviderCredentials: 'tok',
          propagationSeconds: -1,
        }
      )
    ).toThrow(NpmValidationError);

    // Access-list merge strips read-only fields & sanitizes items/clients
    const alPayload = mergeUpdatePayload(
      'access-lists',
      {
        id: 9,
        name: 'old',
        items: [{ id: 1, username: 'u', password: '' }],
        clients: [{ id: 2, address: '10.0.0.1', directive: 'allow' }],
      },
      { name: 'new' }
    );
    expect(alPayload).toEqual({
      name: 'new',
      items: [{ username: 'u', password: '' }],
      clients: [{ address: '10.0.0.1', directive: 'allow' }],
    });

    // Serialized concurrent updateResourceMerged
    const fake = new FakeNpmServer();
    const mutex = new ResourceUpdateMutex();
    const client = new NpmClient(baseInstance(), {
      fetchFn: fake.createFetch(),
      updateMutex: mutex,
    });
    const [r1, r2] = await Promise.all([
      client.updateResourceMerged<Record<string, unknown>>('proxy-hosts', 1, {
        forward_port: 9001,
      }),
      client.updateResourceMerged<Record<string, unknown>>('proxy-hosts', 1, {
        caching_enabled: true,
      }),
    ]);
    expect(r1.forward_port).toBe(9001);
    expect(r2.forward_port).toBe(9001);
    expect(r2.caching_enabled).toBe(true);
  });
});
