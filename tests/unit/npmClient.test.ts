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
  sanitizeCreatePayload,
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

function makeCancelSpyResponse(
  status: number,
  opts: { readonly rejectCancel?: boolean } = {}
): { readonly response: Response; readonly getCancelCount: () => number } {
  let cancelCount = 0;
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      controller.enqueue(Buffer.from('error-body', 'utf8'));
      controller.close();
    },
    cancel() {
      cancelCount += 1;
      if (opts.rejectCancel) {
        return Promise.reject(new Error('cancel failed'));
      }
      return undefined;
    },
  });
  return { response: new Response(stream, { status }), getCancelCount: () => cancelCount };
}

function makeFailingBodyResponse(status = 200): Response {
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      controller.error(new Error('socket hang up mid-body'));
    },
  });
  return new Response(stream, { status });
}

describe('REQ-005..REQ-007, REQ-031, REQ-034 & REQ-036: Adaptive NpmClient, Binary ZIP, Circuit Breaker, TOTP & Compat', () => {
  it('REQ-005 & REQ-034 coalesces logins, retries 401 on JSON & binary ZIP download, and hides JWT in toString/inspect', async () => {
    const fake = new FakeNpmServer({ expireTokenOnce: true });
    const client = new NpmClient(baseInstance(), { fetchFn: fake.createFetch() });
    expect(client.toString()).toContain('[unauthenticated]');

    const [a, b] = await Promise.all([
      client.get<Record<string, unknown>>('/nginx/proxy-hosts/1'),
      client.get<Record<string, unknown>>('/nginx/proxy-hosts/1'),
    ]);
    expect(a.id).toBe(1);
    expect(b.id).toBe(1);
    expect(fake.loginCalls).toBe(2);
    expect(client.toString()).toContain('[authenticated]');
    expect(client.toString()).not.toContain('fake-jwt');
    const customInspect = (client as unknown as Record<symbol, () => string>)[
      Symbol.for('nodejs.util.inspect.custom')
    ]!;
    expect(customInspect.call(client)).toBe(client.toString());

    // Binary ZIP certificate download + 401 retry + 404 error
    const zipBytes = await client.getBinary('/nginx/certificates/1/download');
    expect(zipBytes.subarray(0, 4)).toEqual(Buffer.from([0x50, 0x4b, 0x03, 0x04]));
    await expect(client.getBinary('/nginx/certificates/999/download')).rejects.toThrow(NpmApiError);

    const fakeBinExpire = new FakeNpmServer({ expireTokenOnce: true });
    const binClient = new NpmClient(baseInstance(), { fetchFn: fakeBinExpire.createFetch() });
    const retryZip = await binClient.getBinary('/nginx/certificates/1/download');
    expect(retryZip.length).toBeGreaterThan(20);
    await client.close();
  });

  it('REQ-005 completes RFC 6238 TOTP 2FA and Cloudflare Access Service Token headers', async () => {
    const totpSecret = 'JBSWY3DPEHPK3PXP';
    expect(decodeBase32('JBSWY3DPEHPK3PXP').toString('hex')).toBe('48656c6c6f21deadbeef');
    expect(() => decodeBase32('')).toThrow(/empty/i);
    expect(() => decodeBase32('INVALID!')).toThrow(/Invalid base32/);
    const rfcSecret = 'GEZD GNBV-GY3T QOJQ GEZD GNBV GY3T QOJQ=';
    expect(generateTotpCode(rfcSecret, 59_000)).toBe('287082');
    expect(generateTotpCode(rfcSecret, 1_111_111_109_000)).toBe('081804');
    expect(generateTotpCode(totpSecret, 59_000)).toMatch(/^\d{6}$/);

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
    expect(await client.getVersion()).toEqual(v);

    const noTotpClient = new NpmClient(
      baseInstance({ cfAccessClientId: 'cf-id-1', cfAccessClientSecret: 'cf-sec-1' }),
      { fetchFn: fake.createFetch() }
    );
    await expect(noTotpClient.get('/nginx/proxy-hosts/1')).rejects.toThrow(NpmAuthError);
  });

  it('REQ-005 & REQ-031 validates SHA-256 TOFU pinning, non-JSON login errors, and transport handling', async () => {
    const pin = 'ab'.repeat(32);
    const matchingCert = { fingerprint256: 'AB:'.repeat(31) + 'AB' } as tls.PeerCertificate;
    const wrongCert = { fingerprint256: 'CD:'.repeat(31) + 'CD' } as tls.PeerCertificate;
    expect(verifyCertPin(matchingCert, pin)).toBeUndefined();
    expect(verifyCertPin(wrongCert, pin)).toBeInstanceOf(NpmSecurityError);
    expect(verifyCertPin({} as tls.PeerCertificate, pin)).toBeInstanceOf(NpmSecurityError);

    const fake = new FakeNpmServer();
    const badCreds = new NpmClient(baseInstance({ password: 'wrong' }), {
      fetchFn: fake.createFetch(),
    });
    await expect(badCreds.get('/nginx/proxy-hosts/1')).rejects.toThrow(NpmAuthError);

    const nonJsonAuth = new NpmClient(baseInstance(), {
      fetchFn: async () => new Response('<html>502 Bad Gateway</html>', { status: 200 }),
    });
    await expect(nonJsonAuth.get('/x')).rejects.toThrow(NpmAuthError);

    const server500 = new NpmClient(baseInstance(), {
      fetchFn: async () => new Response('err', { status: 500 }),
    });
    await expect(server500.get('/x')).rejects.toThrow(NpmAuthError);

    const noToken = new NpmClient(baseInstance(), {
      fetchFn: async () => new Response(JSON.stringify({}), { status: 200 }),
    });
    await expect(noToken.get('/x')).rejects.toThrow(NpmAuthError);

    const client = new NpmClient(baseInstance(), { fetchFn: fake.createFetch() });
    await expect(client.get('/nginx/proxy-hosts/999')).rejects.toThrow(NpmApiError);
    expect(await client.delete('/nginx/proxy-hosts/1')).toBe(true);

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

      // Reject missing, leaf symlink, parent symlink, directory, and oversized (>1MiB) tlsCaFile
      expect(() =>
        buildTlsDispatcher(
          baseInstance({
            url: 'https://npm.example.com',
            tlsCaFile: path.join(tmpCaDir, 'missing.pem'),
          })
        )
      ).toThrow(NpmSecurityError);

      const symCa = path.join(tmpCaDir, 'ca-link.pem');
      fs.symlinkSync(caPath, symCa);
      expect(() =>
        buildTlsDispatcher(baseInstance({ url: 'https://npm.example.com', tlsCaFile: symCa }))
      ).toThrow(NpmSecurityError);

      const symCaDir = path.join(os.tmpdir(), `mcp-npm-casym-${Date.now()}`);
      fs.symlinkSync(tmpCaDir, symCaDir);
      try {
        expect(() =>
          buildTlsDispatcher(
            baseInstance({
              url: 'https://npm.example.com',
              tlsCaFile: path.join(symCaDir, 'ca.pem'),
            })
          )
        ).toThrow(NpmSecurityError);
      } finally {
        fs.rmSync(symCaDir, { force: true });
      }

      expect(() =>
        buildTlsDispatcher(baseInstance({ url: 'https://npm.example.com', tlsCaFile: tmpCaDir }))
      ).toThrow(NpmSecurityError);

      const hugeCa = path.join(tmpCaDir, 'huge-ca.pem');
      fs.writeFileSync(hugeCa, Buffer.alloc(1024 * 1024 + 1, 0x41));
      expect(() =>
        buildTlsDispatcher(baseInstance({ url: 'https://npm.example.com', tlsCaFile: hugeCa }))
      ).toThrow(NpmSecurityError);
    } finally {
      fs.rmSync(tmpCaDir, { recursive: true, force: true });
    }

    // Proactive 60s JWT refresh with deterministic clock + redirect: 'manual' enforcement
    let authClock = 1_700_000_000_000;
    let proactiveLogins = 0;
    const seenRedirects: (string | undefined)[] = [];
    const proactiveClient = new NpmClient(baseInstance(), {
      now: () => authClock,
      fetchFn: async (input, init) => {
        seenRedirects.push(init?.redirect);
        const u = input instanceof URL ? input.toString() : '';
        if (u.endsWith('/api/tokens')) {
          proactiveLogins += 1;
          return new Response(
            JSON.stringify({
              token: `tok-${proactiveLogins}`,
              expires: new Date(authClock + 120_000).toISOString(),
            }),
            { status: 200 }
          );
        }
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      },
    });
    await proactiveClient.get('/nginx/proxy-hosts');
    expect(proactiveLogins).toBe(1);
    authClock += 59_999; // 60_001ms remaining -> still outside 60s refresh margin
    await proactiveClient.get('/nginx/proxy-hosts');
    expect(proactiveLogins).toBe(1);
    authClock += 1; // exactly 60_000ms remaining -> proactive refresh triggers!
    await proactiveClient.get('/nginx/proxy-hosts');
    expect(proactiveLogins).toBe(2);
    expect(seenRedirects.every((r) => r === 'manual')).toBe(true);

    // Persistent-401 single-retry cap (exactly 2 logins total on both JSON get() and getBinary())
    let persistentLogins = 0;
    const persistent401Client = new NpmClient(baseInstance(), {
      fetchFn: async (input) => {
        const u = input instanceof URL ? input.toString() : '';
        if (u.endsWith('/api/tokens')) {
          persistentLogins += 1;
          return new Response(JSON.stringify({ token: `p401-${persistentLogins}` }), {
            status: 200,
          });
        }
        return new Response(JSON.stringify({ error: { message: 'expired' } }), { status: 401 });
      },
    });
    await expect(persistent401Client.get('/nginx/proxy-hosts')).rejects.toThrow(NpmApiError);
    expect(persistentLogins).toBe(2);

    let bin401Logins = 0;
    const persistentBin401Client = new NpmClient(baseInstance(), {
      fetchFn: async (input) => {
        const u = input instanceof URL ? input.toString() : '';
        if (u.endsWith('/api/tokens')) {
          bin401Logins += 1;
          return new Response(JSON.stringify({ token: `b401-${bin401Logins}` }), { status: 200 });
        }
        return new Response('', { status: 401 });
      },
    });
    await expect(
      persistentBin401Client.getBinary('/nginx/certificates/1/download')
    ).rejects.toThrow(NpmApiError);
    expect(bin401Logins).toBe(2);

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

    const wrappedSecClient = new NpmClient(baseInstance(), {
      fetchFn: async () => {
        const outer = new Error('fetch failed');
        (outer as { cause?: unknown }).cause = new NpmSecurityError('pin fail', 'TLS_PIN_MISMATCH');
        throw outer;
      },
    });
    await expect(wrappedSecClient.get('/x')).rejects.toThrow(NpmSecurityError);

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

  it('PA-R2-03 & PA-R2-12 cancels 401/error bodies, trips circuit breaker on mid-body failure, and preserves refreshed JWT across concurrent 401s', async () => {
    // 1. Concurrent 401s must NOT wipe a freshly refreshed JWT, and 401 bodies are cancelled cleanly
    let concurrentLogins = 0;
    let releaseReq2: (() => void) | undefined;
    const req2Gate = new Promise<void>((resolve) => {
      releaseReq2 = resolve;
    });
    const spy401A = makeCancelSpyResponse(401, { rejectCancel: true });
    const spy401B = makeCancelSpyResponse(401);
    const raceClient = new NpmClient(baseInstance(), {
      fetchFn: async (input, init) => {
        const u = input instanceof URL ? input.toString() : '';
        const auth = (init?.headers as Record<string, string> | undefined)?.Authorization;
        if (u.endsWith('/api/tokens')) {
          concurrentLogins += 1;
          return new Response(JSON.stringify({ token: `tok-${concurrentLogins}` }), {
            status: 200,
          });
        }
        if (u.endsWith('/api/r1')) {
          if (auth === 'Bearer tok-1') {
            return spy401A.response;
          }
          releaseReq2?.();
          return new Response(JSON.stringify({ ok: 'r1' }), { status: 200 });
        }
        if (u.endsWith('/api/r2')) {
          if (auth === 'Bearer tok-1') {
            await req2Gate;
            return spy401B.response;
          }
          return new Response(JSON.stringify({ ok: 'r2' }), { status: 200 });
        }
        return new Response(JSON.stringify({ ok: 'r3' }), { status: 200 });
      },
    });

    const [r1, r2] = await Promise.all([
      raceClient.get<Record<string, unknown>>('/r1'),
      raceClient.get<Record<string, unknown>>('/r2'),
    ]);
    expect(r1).toEqual({ ok: 'r1' });
    expect(r2).toEqual({ ok: 'r2' });
    expect(concurrentLogins).toBe(2);
    expect(spy401A.getCancelCount()).toBe(1);
    expect(spy401B.getCancelCount()).toBe(1);

    // Explicit no-arg invalidateToken() still forces re-login
    raceClient.invalidateToken();
    expect(await raceClient.get<Record<string, unknown>>('/r3')).toEqual({ ok: 'r3' });
    expect(concurrentLogins).toBe(3);

    // 2. getBinary cancels 401 retry & error bodies; postTokenStep cancels auth & 5xx bodies
    const bin401Spy = makeCancelSpyResponse(401);
    const bin404Spy = makeCancelSpyResponse(404);
    let binStep = 0;
    const binCancelClient = new NpmClient(baseInstance(), {
      fetchFn: async (input) => {
        const u = input instanceof URL ? input.toString() : '';
        if (u.endsWith('/api/tokens')) {
          return new Response(JSON.stringify({ token: `bin-tok-${binStep}` }), { status: 200 });
        }
        binStep += 1;
        return binStep === 1 ? bin401Spy.response : bin404Spy.response;
      },
    });
    await expect(binCancelClient.getBinary('/nginx/certificates/1/download')).rejects.toThrow(
      NpmApiError
    );
    expect(bin401Spy.getCancelCount()).toBe(1);
    expect(bin404Spy.getCancelCount()).toBe(1);

    const tok401Spy = makeCancelSpyResponse(401);
    const tok401Client = new NpmClient(baseInstance(), {
      fetchFn: async () => tok401Spy.response,
    });
    await expect(tok401Client.get('/x')).rejects.toThrow(NpmAuthError);
    expect(tok401Spy.getCancelCount()).toBe(1);

    const tok502Spy = makeCancelSpyResponse(502);
    const tok502Breaker = new InstanceCircuitBreaker({ failureThreshold: 2 });
    const tok502Client = new NpmClient(baseInstance(), {
      circuitBreaker: tok502Breaker,
      fetchFn: async () => tok502Spy.response,
    });
    await expect(tok502Client.get('/x')).rejects.toThrow(NpmAuthError);
    expect(tok502Spy.getCancelCount()).toBe(1);
    expect(tok502Breaker.getConsecutiveFailures()).toBe(1);

    // 3. Mid-body stream rejection in request, getBinary, and postTokenStep throws NpmTransportError & trips circuit breaker
    const midBodyBreaker = new InstanceCircuitBreaker({ failureThreshold: 3 });
    let midMode: 'json' | 'binary' | 'token' = 'json';
    const midBodyClient = new NpmClient(baseInstance(), {
      circuitBreaker: midBodyBreaker,
      fetchFn: async (input) => {
        const u = input instanceof URL ? input.toString() : '';
        if (u.endsWith('/api/tokens')) {
          return midMode === 'token'
            ? makeFailingBodyResponse(200)
            : new Response(JSON.stringify({ token: 'tok-mid' }), { status: 200 });
        }
        return makeFailingBodyResponse(200);
      },
    });

    await expect(midBodyClient.get('/nginx/proxy-hosts')).rejects.toThrow(NpmTransportError);
    expect(midBodyBreaker.getConsecutiveFailures()).toBe(1);
    expect(midBodyBreaker.getState()).toBe('CLOSED');

    midMode = 'binary';
    await expect(midBodyClient.getBinary('/nginx/certificates/1/download')).rejects.toThrow(
      NpmTransportError
    );
    expect(midBodyBreaker.getConsecutiveFailures()).toBe(2);

    midMode = 'token';
    midBodyClient.invalidateToken();
    await expect(midBodyClient.get('/nginx/proxy-hosts')).rejects.toThrow(NpmTransportError);
    expect(midBodyBreaker.getConsecutiveFailures()).toBe(3);
    expect(midBodyBreaker.getState()).toBe('OPEN');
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

    clock += 10_000;
    expect(breaker.getState()).toBe('HALF_OPEN');
    breaker.recordFailure();
    expect(breaker.getState()).toBe('OPEN');

    clock += 10_000;
    const host = await client.get<Record<string, unknown>>('/nginx/proxy-hosts/1');
    expect(host.id).toBe(1);
    expect(breaker.getState()).toBe('CLOSED');
  });

  it("REQ-007, REQ-035 & REQ-036 adapts Let's Encrypt payloads, sanitizes rollback POST, and serializes PUT merge", async () => {
    expect(parseNpmVersionResponse(null)).toEqual({ major: 2, minor: 13, revision: 0 });
    expect(parseNpmVersionResponse({ version: { major: 2, minor: 12, revision: 6 } })).toEqual({
      major: 2,
      minor: 12,
      revision: 6,
    });
    expect(isVersionAtLeast({ major: 3, minor: 0, revision: 0 }, 2, 13)).toBe(true);
    expect(supportsNativeRestLogs({ major: 2, minor: 17, revision: 1 })).toBe(true);
    expect(supportsNativeRestLogs({ major: 2, minor: 16, revision: 0 })).toBe(false);

    const leModern = buildLetsEncryptPayload(
      { major: 2, minor: 17, revision: 1 },
      { domainNames: ['app.example.com'], email: 'admin@example.com' }
    );
    expect((leModern.meta as Record<string, unknown>).letsencrypt_email).toBeUndefined();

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
        meta: { nginx_online: true },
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

    // REQ-036: sanitizeCreatePayload strips id/created_on/owner_user_id/enabled/nginx_online for rollback POST
    const cleanCreate = sanitizeCreatePayload('proxy-hosts', {
      id: 1,
      created_on: '2026-01-01',
      owner_user_id: 1,
      enabled: true,
      domain_names: ['a.example.com'],
      forward_scheme: 'http',
      forward_host: '10.0.0.5',
      forward_port: 8080,
      meta: { nginx_online: true, nginx_err: '', keep: 'yes' },
    });
    expect(cleanCreate).toEqual({
      domain_names: ['a.example.com'],
      forward_scheme: 'http',
      forward_host: '10.0.0.5',
      forward_port: 8080,
      meta: { keep: 'yes' },
    });
    expect(mergeUpdatePayload('proxy-hosts', { meta: 'invalid' }, {}).meta).toEqual({});

    // Serialized concurrent updateResourceMerged (including access-lists ?expand=items,clients)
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

    const alUpdated = await client.updateResourceMerged<Record<string, unknown>>(
      'access-lists',
      1,
      {
        name: 'Renamed Ops',
      }
    );
    expect(alUpdated.name).toBe('Renamed Ops');
    expect((alUpdated.clients as unknown[]).length).toBe(1);
  });
});
