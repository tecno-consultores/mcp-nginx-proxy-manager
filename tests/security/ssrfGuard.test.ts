// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { describe, expect, it } from 'vitest';
import { NpmSecurityError, NpmTransportError } from '../../src/security/errors.js';
import {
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
  safeExternalFetch,
} from '../../src/security/ssrfGuard.js';

const PUBLIC_DNS = async () => [{ address: '104.21.10.5' }];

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
    expect(isLinkLocalOrMetadataIp('169.254.169.254')).toBe(true);
    expect(isLinkLocalOrMetadataIp('::ffff:169.254.169.254')).toBe(true);
    expect(isLinkLocalOrMetadataIp('::ffff:a9fe:a9fe')).toBe(true);
    expect(isLinkLocalOrMetadataIp('fe80::1')).toBe(true);
    expect(isLinkLocalOrMetadataIp('fe80::1%eth0')).toBe(true);
    expect(isLinkLocalOrMetadataIp('not-an-ip')).toBe(true);
    expect(isLinkLocalOrMetadataIp('10.0.0.1')).toBe(false);
    expect(isLinkLocalOrMetadataIp('192.168.1.50')).toBe(false);
    expect(isLinkLocalOrMetadataIp('127.0.0.1')).toBe(false);
    expect(isLinkLocalOrMetadataIp('8.8.8.8')).toBe(false);
    expect(isLinkLocalOrMetadataIp('2606:4700::1111')).toBe(false);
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
    expect(() => assertAllowedDocsUrl('https://nginxproxymanager.com/%zz')).toThrow(
      /percent-encoding/
    );
    expect(() => assertAllowedDocsUrl('https://nginxproxymanager.com\\evil')).toThrow(
      /control characters or backslashes/
    );
    expect(() => assertAllowedDocsUrl('https://nginxproxymanager.com/%5cfoo')).toThrow(
      /forbidden characters/
    );
    expect(() => assertAllowedSitemapUrl('https://nginxproxymanager.com/other.xml')).toThrow(
      /sitemap\.xml/
    );
    expect(() => assertAllowedSitemapUrl(`${NPM_SITEMAP_URL}?a=1`)).toThrow(/sitemap\.xml/);
    expect(() => assertAllowedSitemapUrl(`${NPM_SITEMAP_URL}#frag`)).toThrow(/sitemap\.xml/);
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
});
