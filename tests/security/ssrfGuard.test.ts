// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as http from 'node:http';
import type * as net from 'node:net';
import { MockAgent, fetch as undiciFetch, type Dispatcher } from 'undici';
import { describe, expect, it } from 'vitest';
import { NpmSecurityError, NpmTransportError } from '../../src/security/errors.js';
import {
  canonicalizeIpLiteral,
  isBlockedNonPublicIp,
  isLinkLocalOrMetadataIp,
  isLocalOrPrivateIp,
} from '../../src/security/ipCidr.js';
import {
  NPM_PACKAGE_LATEST_URL,
  NPM_SITEMAP_URL,
  NVD_CVE_API_URL,
  assertAllowedDocsUrl,
  assertAllowedNpmRegistryUrl,
  assertAllowedNvdUrl,
  assertAllowedSitemapUrl,
  createPinnedDnsAgent,
  createPinnedLookup,
  safeExternalFetch,
} from '../../src/security/ssrfGuard.js';

const PUBLIC_DNS = async () => [{ address: '104.21.10.5' }];

function makeSpyStream(chunks: readonly string[]): {
  readonly stream: ReadableStream<Uint8Array>;
  readonly getCancelCount: () => number;
} {
  let idx = 0;
  let cancelCount = 0;
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (idx < chunks.length) {
        controller.enqueue(Buffer.from(chunks[idx]!, 'utf8'));
        idx += 1;
        return;
      }
      controller.close();
    },
    cancel() {
      cancelCount += 1;
    },
  });
  return { stream, getCancelCount: () => cancelCount };
}

function invokeLookupAll(
  lookup: ReturnType<typeof createPinnedLookup>,
  host: string
): Promise<unknown> {
  return new Promise((resolve, reject) => {
    lookup(host, { all: true }, (err, addresses) => (err ? reject(err) : resolve(addresses)));
  });
}

function invokeLookupSingle(
  lookup: ReturnType<typeof createPinnedLookup>,
  host: string
): Promise<{ readonly address: unknown; readonly family: unknown }> {
  return new Promise((resolve, reject) => {
    lookup(host, { all: false }, (err, address, family) =>
      err ? reject(err) : resolve({ address, family })
    );
  });
}

function writeChunksSequentially(
  res: http.ServerResponse,
  chunkText: string,
  remaining: number
): void {
  if (remaining <= 0) {
    res.end();
    return;
  }
  res.write(chunkText);
  setImmediate(() => writeChunksSequentially(res, chunkText, remaining - 1));
}

async function startChunkedHttpServer(
  chunkText: string,
  totalChunks: number
): Promise<{ readonly port: number; readonly close: () => Promise<void> }> {
  const srv = http.createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/plain' });
    writeChunksSequentially(res, chunkText, totalChunks);
  });
  await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const port = (srv.address() as net.AddressInfo).port;
  return {
    port,
    close: () => new Promise<void>((resolve) => srv.close(() => resolve())),
  };
}

function spyDispatcherLifecycle(agent: MockAgent, events: string[]): Dispatcher {
  const origClose = agent.close.bind(agent);
  const origDestroy = agent.destroy.bind(agent);
  (agent as unknown as { close: () => Promise<void> }).close = async () => {
    events.push('close');
    await origClose();
  };
  (agent as unknown as { destroy: (err?: Error | null) => Promise<void> }).destroy = async (
    err?: Error | null
  ) => {
    events.push('destroy');
    await origDestroy(err ?? null);
  };
  return agent;
}

describe('REQ-008 & REQ-037: External SSRF Guard, Full IPv6 Blocking, Pinned DNS & Offline Mode', () => {
  it('REQ-008 & REQ-037 blocks private, loopback, link-local, CGNAT, ULA, hex/expanded IPv6, NAT64, compat, and invalid IPs', () => {
    for (const blocked of [
      '127.0.0.1',
      '10.1.2.3',
      '172.16.0.1',
      '192.168.1.1',
      '169.254.169.254',
      '100.64.0.5',
      '0.0.0.0',
      '0.1.0.2',
      '192.0.2.1',
      '198.18.0.1',
      '198.51.100.1',
      '203.0.113.1',
      '224.0.0.1',
      '240.0.0.1',
      '::1',
      '::',
      '0000:0000:0000:0000:0000:0000:0000:0001',
      '0:0:0:0:0:0:0:0',
      'fc00::1',
      'fd12::1',
      'fe80::1',
      'fe80::1%eth0',
      'ff02::1',
      '2001:db8::1',
      '::ffff:127.0.0.1',
      '::ffff:7f00:1',
      '::ffff:0a00:0001',
      '::ffff:a9fe:a9fe',
      '::ffff:1:2',
      '0:0:0:0:0:ffff:127.0.0.1',
      '64:ff9b::10.0.0.1',
      '64:ff9b::a9fe:a9fe',
      '64:ff9b:1::1',
      '64:ff9b:1::8.8.8.8',
      '::ffff:0:0:0',
      '::ffff:0:10.0.0.1',
      '::ffff:0:8.8.8.8',
      '2002:a9fe:a9fe::1',
      '2002:0808:0808::1',
      'fec0::1',
      'feff::1',
      '100::1',
      '2001::1',
      '2001:0:4136:e378:8000:63bf:3fff:fdd2',
      '2001:2::1',
      '::10.0.0.1',
      'not-an-ip',
    ]) {
      expect(isBlockedNonPublicIp(blocked), `expected blocked: ${blocked}`).toBe(true);
    }
    expect(isBlockedNonPublicIp('104.21.10.5')).toBe(false);
    expect(isBlockedNonPublicIp('2606:4700::1111')).toBe(false);
    expect(isBlockedNonPublicIp('::ffff:8.8.8.8')).toBe(false);
    expect(isBlockedNonPublicIp('::ffff:0808:0808')).toBe(false);

    // Local/private check for HTTP /healthz
    expect(isLocalOrPrivateIp('::ffff:10.0.0.1')).toBe(true);
    expect(isLocalOrPrivateIp('::ffff:7f00:1')).toBe(true);
    expect(isLocalOrPrivateIp('0000:0000:0000:0000:0000:0000:0000:0001')).toBe(true);
    expect(isLocalOrPrivateIp('fc00::1')).toBe(true);
    expect(isLocalOrPrivateIp('fe80::1')).toBe(true);
    expect(isLocalOrPrivateIp('2606:4700::1111')).toBe(false);
    expect(isLocalOrPrivateIp('::ffff:8.8.8.8')).toBe(false);

    // Metadata/link-local guard for verify_tls_deployment (allows LAN RFC 1918 + public IPs)
    for (const metaIp of [
      '169.254.169.254',
      '100.100.100.200',
      '::ffff:169.254.169.254',
      '::ffff:a9fe:a9fe',
      '::ffff:100.100.100.200',
      '::ffff:0:169.254.169.254',
      '::ffff:0:100.100.100.200',
      '64:ff9b::169.254.169.254',
      '64:ff9b:1::169.254.169.254',
      '64:ff9b:1::100.100.100.200',
      '2002:a9fe:a9fe::1',
      '2002:6464:64c8::1',
      'fe80::1',
      'fe80::1%eth0',
      'fd00:ec2::254',
      'not-an-ip',
    ]) {
      expect(isLinkLocalOrMetadataIp(metaIp), `expected metadata: ${metaIp}`).toBe(true);
    }
    for (const nonMetaIp of [
      '10.0.0.1',
      '192.168.1.50',
      '127.0.0.1',
      '100.100.100.201',
      '8.8.8.8',
      '2606:4700::1111',
      'fd00:ec2::253',
      '2002:0808:0808::1',
      '::ffff:0:10.0.0.1',
      '64:ff9b:1::10.0.0.1',
    ]) {
      expect(isLinkLocalOrMetadataIp(nonMetaIp), `expected non-metadata: ${nonMetaIp}`).toBe(false);
    }

    // Canonical IP literal formatting & IPv4-mapped normalization
    expect(canonicalizeIpLiteral('127.0.0.1')).toBe('127.0.0.1');
    expect(canonicalizeIpLiteral('::ffff:127.0.0.1')).toBe('127.0.0.1');
    expect(canonicalizeIpLiteral('[::ffff:7f00:1]')).toBe('127.0.0.1');
    expect(canonicalizeIpLiteral('::1')).toBe('0000:0000:0000:0000:0000:0000:0000:0001');
    expect(canonicalizeIpLiteral('[::1]')).toBe('0000:0000:0000:0000:0000:0000:0000:0001');
    expect(canonicalizeIpLiteral('0:0:0:0:0:0:0:1')).toBe(
      '0000:0000:0000:0000:0000:0000:0000:0001'
    );
    expect(canonicalizeIpLiteral('example.com')).toBeNull();
    expect(canonicalizeIpLiteral('[::1')).toBeNull();
    expect(canonicalizeIpLiteral('10.0.0.1%eth0')).toBeNull();
    expect(canonicalizeIpLiteral('fe80::1%eth0')).toBe('fe80:0000:0000:0000:0000:0000:0000:0001');
  });

  it('REQ-008 & REQ-037 validates allowlisted docs, sitemap, NVD and npm registry URLs and rejects traversal/SSRF', () => {
    expect(assertAllowedDocsUrl('  ///guide/  ').toString()).toBe(
      'https://nginxproxymanager.com/guide/'
    );
    expect(assertAllowedDocsUrl('https://nginxproxymanager.com').pathname).toBe('/');
    expect(assertAllowedDocsUrl('https://nginxproxymanager.com:443/setup/').pathname).toBe(
      '/setup/'
    );
    expect(() => assertAllowedDocsUrl('https://nginxproxymanager.com/guide/%00')).toThrow(
      /forbidden characters/
    );
    expect(assertAllowedSitemapUrl().pathname).toBe('/sitemap.xml');
    expect(assertAllowedSitemapUrl(NPM_SITEMAP_URL).pathname).toBe('/sitemap.xml');
    expect(assertAllowedNvdUrl(`${NVD_CVE_API_URL}?keywordSearch=nginx`).pathname).toBe(
      '/rest/json/cves/2.0'
    );
    expect(assertAllowedNpmRegistryUrl().toString()).toBe(NPM_PACKAGE_LATEST_URL);
    expect(assertAllowedNpmRegistryUrl(` ${NPM_PACKAGE_LATEST_URL} `).pathname).toBe(
      '/@sinfallas/mcp-nginx-proxy-manager/latest'
    );

    expect(() => assertAllowedDocsUrl('')).toThrow(/control characters or backslashes/);
    expect(() => assertAllowedDocsUrl('http://nginxproxymanager.com/guide/')).toThrow(/Only HTTPS/);
    expect(() => assertAllowedDocsUrl('https://evil.com/guide/')).toThrow(/not on the external/);
    expect(() => assertAllowedDocsUrl('https://1.1.1.1/guide/')).toThrow(/not on the external/);
    expect(() => assertAllowedDocsUrl('https://user@nginxproxymanager.com/guide/')).toThrow(
      /Userinfo/
    );
    expect(() => assertAllowedDocsUrl('https://:pass@nginxproxymanager.com/guide/')).toThrow(
      /Userinfo/
    );
    expect(() => assertAllowedDocsUrl('https://user:pass@nginxproxymanager.com/guide/')).toThrow(
      /Userinfo/
    );
    expect(() => assertAllowedDocsUrl('https://nginxproxymanager.com:8443/guide/')).toThrow(
      /port 443/
    );
    expect(() => assertAllowedDocsUrl('https://nginxproxymanager.com/guide/./secret')).toThrow(
      /Path traversal/
    );
    expect(() => assertAllowedDocsUrl('https://nginxproxymanager.com/guide/../secret')).toThrow(
      /Path traversal/
    );
    expect(() =>
      assertAllowedDocsUrl('https://nginxproxymanager.com/%25252e%25252e/secret')
    ).toThrow(/Path traversal/);
    expect(() =>
      assertAllowedDocsUrl('https://nginxproxymanager.com/%2525252e%2525252e/secret')
    ).toThrow(/Excessively nested percent-encoding/);
    expect(() => assertAllowedDocsUrl('https://nginxproxymanager.com/%zz')).toThrow(
      /percent-encoding/
    );
    expect(() => assertAllowedDocsUrl('https://nginxproxymanager.com\\evil')).toThrow(
      /control characters or backslashes/
    );
    expect(() => assertAllowedDocsUrl('https://nginxproxymanager.com/%5cfoo')).toThrow(
      /forbidden characters/
    );
    expect(() =>
      assertAllowedSitemapUrl('https://nginxproxymanager.com/foo/../sitemap.xml')
    ).toThrow(/Path traversal/);
    expect(() => assertAllowedSitemapUrl('https://nginxproxymanager.com/other.xml')).toThrow(
      /sitemap\.xml/
    );
    expect(() => assertAllowedSitemapUrl(`${NPM_SITEMAP_URL}?a=1`)).toThrow(/sitemap\.xml/);
    expect(() => assertAllowedSitemapUrl(`${NPM_SITEMAP_URL}#frag`)).toThrow(/sitemap\.xml/);
    expect(() =>
      assertAllowedNvdUrl('https://services.nvd.nist.gov/rest/json/other/../cves/2.0')
    ).toThrow(/Path traversal/);
    expect(() => assertAllowedNvdUrl('https://services.nvd.nist.gov/other')).toThrow(/cves\/2\.0/);
    expect(() => assertAllowedNpmRegistryUrl('https://registry.npmjs.org/other/latest')).toThrow(
      /outside the npm registry allowlist/
    );
    expect(() => assertAllowedNpmRegistryUrl(`${NPM_PACKAGE_LATEST_URL}?a=1`)).toThrow(
      /outside the npm registry allowlist/
    );
    expect(() => assertAllowedNpmRegistryUrl(`${NPM_PACKAGE_LATEST_URL}#x`)).toThrow(
      /outside the npm registry allowlist/
    );
    expect(() => assertAllowedNpmRegistryUrl('http://registry.npmjs.org/x')).toThrow(/Only HTTPS/);
    expect(() => assertAllowedNpmRegistryUrl('https://evil.com/x')).toThrow(/not on the external/);
    expect(() => assertAllowedDocsUrl('https://[bad')).toThrow(/Invalid Nginx Proxy Manager/);
  });

  it('REQ-008 & REQ-037 enforces DNS non-private check, pinned DNS agent, redirect body cancel, bounded body & offline', async () => {
    const url = assertAllowedDocsUrl('/guide/');
    await expect(safeExternalFetch(url, { offline: true })).rejects.toThrow(/OFFLINE_MODE_ACTIVE/);

    await expect(
      safeExternalFetch(url, { dnsLookupFn: async () => [{ address: '127.0.0.1' }] })
    ).rejects.toThrow(NpmSecurityError);

    await expect(
      safeExternalFetch(url, { dnsLookupFn: async () => [{ address: '::ffff:7f00:1' }] })
    ).rejects.toThrow(NpmSecurityError);

    await expect(safeExternalFetch(url, { dnsLookupFn: async () => [] })).rejects.toThrow(
      NpmSecurityError
    );

    // Pinned DNS dispatcher creation & real offline pinned fetch path (hits dispatcher close in finally)
    const agent = createPinnedDnsAgent([
      { address: '104.21.10.5' },
      { address: '2606:4700::1111' },
    ]);
    await agent.close();
    await expect(
      safeExternalFetch(url, { timeoutMs: 50, dnsLookupFn: PUBLIC_DNS })
    ).rejects.toThrow();

    const ok = await safeExternalFetch(url, {
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () => new Response('<main>Hello NPM</main>', { status: 200 }),
    });
    expect(ok.status).toBe(200);
    expect(ok.body).toContain('Hello NPM');

    // Empty body response
    const emptyRes = await safeExternalFetch(url, {
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () => new Response(null, { status: 204 }),
    });
    expect(emptyRes.body).toBe('');

    // Validated single redirect with body cancellation + 307/308 support + default 1 redirect cap
    const seenUrls: string[] = [];
    const redir = await safeExternalFetch(url, {
      dnsLookupFn: PUBLIC_DNS,
      allowedRedirectValidator: assertAllowedDocsUrl,
      fetchFn: async (input) => {
        if (typeof input === 'string') {
          seenUrls.push(input);
        } else if (input instanceof URL) {
          seenUrls.push(input.toString());
        } else {
          seenUrls.push(input.url);
        }
        return seenUrls.length === 1
          ? new Response('redirecting...', { status: 307, headers: { Location: '/setup/' } })
          : new Response('Setup page', { status: 200 });
      },
    });
    expect(redir.status).toBe(200);
    expect(seenUrls).toEqual([
      'https://nginxproxymanager.com/guide/',
      'https://nginxproxymanager.com/setup/',
    ]);
    expect(redir.body).toBe('Setup page');

    // Redirect without custom validator fails closed, and exceeding default 1 redirect fails closed
    await expect(
      safeExternalFetch(url, {
        dnsLookupFn: PUBLIC_DNS,
        fetchFn: async () => new Response(null, { status: 308, headers: { Location: '/setup/' } }),
      })
    ).rejects.toThrow(/Unexpected or disallowed external redirect/);

    let hopCount = 0;
    await expect(
      safeExternalFetch(url, {
        dnsLookupFn: PUBLIC_DNS,
        allowedRedirectValidator: assertAllowedDocsUrl,
        fetchFn: async () => {
          hopCount += 1;
          return new Response(null, { status: 308, headers: { Location: `/hop-${hopCount}` } });
        },
      })
    ).rejects.toThrow(/Redirect limit exceeded/i);

    // Oversized header and streaming body (exact boundary allowed, +1 rejected)
    const exactOk = await safeExternalFetch(url, {
      dnsLookupFn: PUBLIC_DNS,
      maxBytes: 5,
      fetchFn: async () =>
        new Response('12345', { status: 200, headers: { 'Content-Length': '5' } }),
    });
    expect(exactOk.body).toBe('12345');

    // Disallowed redirect target & exceeded redirect limit
    await expect(
      safeExternalFetch(url, {
        dnsLookupFn: PUBLIC_DNS,
        allowedRedirectValidator: assertAllowedDocsUrl,
        fetchFn: async () =>
          new Response(null, { status: 302, headers: { Location: 'https://evil.com/' } }),
      })
    ).rejects.toThrow(NpmSecurityError);

    await expect(
      safeExternalFetch(url, {
        dnsLookupFn: PUBLIC_DNS,
        maxRedirects: 0,
        fetchFn: async () => new Response(null, { status: 302, headers: { Location: '/setup/' } }),
      })
    ).rejects.toThrow(NpmSecurityError);

    await expect(
      safeExternalFetch(url, {
        dnsLookupFn: PUBLIC_DNS,
        allowedRedirectValidator: assertAllowedDocsUrl,
        fetchFn: async () =>
          new Response(null, { status: 302, headers: { Location: 'http://[invalid' } }),
      })
    ).rejects.toThrow(/Invalid external redirect Location header/);

    await expect(
      safeExternalFetch(url, {
        dnsLookupFn: PUBLIC_DNS,
        fetchFn: async () => new Response(null, { status: 302 }),
      })
    ).rejects.toThrow(NpmSecurityError);

    // Oversized header and streaming body
    await expect(
      safeExternalFetch(url, {
        dnsLookupFn: PUBLIC_DNS,
        maxBytes: 10,
        fetchFn: async () =>
          new Response('x', { status: 200, headers: { 'Content-Length': '500' } }),
      })
    ).rejects.toThrow(NpmTransportError);

    await expect(
      safeExternalFetch(url, {
        dnsLookupFn: PUBLIC_DNS,
        maxBytes: 5,
        fetchFn: async () => new Response('0123456789', { status: 200 }),
      })
    ).rejects.toThrow(NpmTransportError);
  });

  it('REQ-008 & REQ-037 streams >128 KiB chunked responses without dispatcher.close() deadlock and cancels bodies on redirect/oversize', async () => {
    // 1. Direct lookup callback check for both opts.all=true and opts.all=false
    const lookup = createPinnedLookup([{ address: '104.21.10.5' }, { address: '2606:4700::1111' }]);
    expect(await invokeLookupAll(lookup, 'nginxproxymanager.com')).toEqual([
      { address: '104.21.10.5', family: 4 },
      { address: '2606:4700::1111', family: 6 },
    ]);
    expect(await invokeLookupSingle(lookup, 'nginxproxymanager.com')).toEqual({
      address: '104.21.10.5',
      family: 4,
    });

    // 2. Real local HTTP server streaming >128 KiB in async chunks via createPinnedDnsAgent
    const chunkText = 'A'.repeat(10 * 1024);
    const totalChunks = 16; // 160 KiB > 128 KiB
    const chunkedSrv = await startChunkedHttpServer(chunkText, totalChunks);
    const pinnedAgent = createPinnedDnsAgent([{ address: '127.0.0.1', family: 4 }]);
    try {
      const res = await undiciFetch(`http://chunked-pinned.invalid:${chunkedSrv.port}/large`, {
        dispatcher: pinnedAgent,
      });
      expect(res.status).toBe(200);
      const body = await res.text();
      expect(body.length).toBe(totalChunks * chunkText.length);
    } finally {
      await pinnedAgent.close();
      await chunkedSrv.close();
    }

    // 3. safeExternalFetch dispatcher lifecycle via undici MockAgent (close AFTER body read, close per redirect hop, destroy on error)
    const url = assertAllowedDocsUrl('/guide/');
    const largePayload = 'Z'.repeat(150 * 1024);
    const events200: string[] = [];
    const okRes = await safeExternalFetch(url, {
      dnsLookupFn: PUBLIC_DNS,
      dispatcherFactory: () => {
        const mock = new MockAgent();
        mock.disableNetConnect();
        mock
          .get('https://nginxproxymanager.com')
          .intercept({ path: '/guide/' })
          .reply(200, largePayload);
        return spyDispatcherLifecycle(mock, events200);
      },
    });
    expect(okRes.status).toBe(200);
    expect(okRes.body.length).toBe(largePayload.length);
    expect(events200).toEqual(['close']);

    const eventsRedir: string[] = [];
    let hop = 0;
    const redirRes = await safeExternalFetch(url, {
      dnsLookupFn: PUBLIC_DNS,
      allowedRedirectValidator: assertAllowedDocsUrl,
      dispatcherFactory: () => {
        hop += 1;
        eventsRedir.push(`create-${hop}`);
        const mock = new MockAgent();
        mock.disableNetConnect();
        const pool = mock.get('https://nginxproxymanager.com');
        if (hop === 1) {
          pool
            .intercept({ path: '/guide/' })
            .reply(307, 'redirecting', { headers: { location: '/setup/' } });
        } else {
          pool.intercept({ path: '/setup/' }).reply(200, 'final-setup');
        }
        return spyDispatcherLifecycle(mock, eventsRedir);
      },
    });
    expect(redirRes.body).toBe('final-setup');
    expect(eventsRedir).toEqual(['create-1', 'close', 'create-2', 'close']);

    const eventsErr: string[] = [];
    await expect(
      safeExternalFetch(url, {
        dnsLookupFn: PUBLIC_DNS,
        maxBytes: 100,
        dispatcherFactory: () => {
          const mock = new MockAgent();
          mock.disableNetConnect();
          mock
            .get('https://nginxproxymanager.com')
            .intercept({ path: '/guide/' })
            .reply(200, 'X'.repeat(500), { headers: { 'content-length': '500' } });
          return spyDispatcherLifecycle(mock, eventsErr);
        },
      })
    ).rejects.toThrow(NpmTransportError);
    expect(eventsErr).toEqual(['destroy']);

    // 4. ReadableStream cancel() spy on 307 redirect, Content-Length oversize, and streaming oversize
    const redirStream = makeSpyStream(['redir-chunk-1', 'redir-chunk-2']);
    let fetchStep = 0;
    const redirSpyRes = await safeExternalFetch(url, {
      dnsLookupFn: PUBLIC_DNS,
      allowedRedirectValidator: assertAllowedDocsUrl,
      fetchFn: async () => {
        fetchStep += 1;
        return fetchStep === 1
          ? new Response(redirStream.stream, { status: 307, headers: { Location: '/setup/' } })
          : new Response('ok-after-cancel', { status: 200 });
      },
    });
    expect(redirSpyRes.body).toBe('ok-after-cancel');
    expect(redirStream.getCancelCount()).toBe(1);

    const clStream = makeSpyStream(['body-never-read']);
    await expect(
      safeExternalFetch(url, {
        dnsLookupFn: PUBLIC_DNS,
        maxBytes: 10,
        fetchFn: async () =>
          new Response(clStream.stream, { status: 200, headers: { 'Content-Length': '9999' } }),
      })
    ).rejects.toThrow(NpmTransportError);
    expect(clStream.getCancelCount()).toBe(1);

    const overStream = makeSpyStream(['1234', '5678', '9012']);
    await expect(
      safeExternalFetch(url, {
        dnsLookupFn: PUBLIC_DNS,
        maxBytes: 6,
        fetchFn: async () => new Response(overStream.stream, { status: 200 }),
      })
    ).rejects.toThrow(NpmTransportError);
    expect(overStream.getCancelCount()).toBe(1);
  });
});
