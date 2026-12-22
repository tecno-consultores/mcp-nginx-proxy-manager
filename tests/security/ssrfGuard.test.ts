// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { describe, expect, it } from 'vitest';
import { NpmSecurityError, NpmTransportError } from '../../src/security/errors.js';
import { isBlockedNonPublicIp } from '../../src/security/ipCidr.js';
import {
  NPM_SITEMAP_URL,
  NVD_CVE_API_URL,
  assertAllowedDocsUrl,
  assertAllowedNvdUrl,
  assertAllowedSitemapUrl,
  safeExternalFetch,
} from '../../src/security/ssrfGuard.js';

const PUBLIC_DNS = async () => [{ address: '104.21.10.5' }];

describe('REQ-008: External SSRF Guard, IP/CIDR Blocking & Offline Mode', () => {
  it('REQ-008 blocks private, loopback, link-local, CGNAT, ULA, mapped-v4 and invalid IPs', () => {
    for (const blocked of [
      '127.0.0.1',
      '10.1.2.3',
      '172.16.0.1',
      '192.168.1.1',
      '169.254.169.254',
      '100.64.0.5',
      '0.0.0.0',
      '::1',
      '::',
      'fc00::1',
      'fd12::1',
      'fe80::1',
      'ff02::1',
      '::ffff:127.0.0.1',
      'not-an-ip',
    ]) {
      expect(isBlockedNonPublicIp(blocked)).toBe(true);
    }
    expect(isBlockedNonPublicIp('104.21.10.5')).toBe(false);
    expect(isBlockedNonPublicIp('2606:4700::1111')).toBe(false);
    expect(isBlockedNonPublicIp('::ffff:8.8.8.8')).toBe(false);
    expect(isBlockedNonPublicIp('::ffff:1:2')).toBe(false);
  });

  it('REQ-008 validates allowlisted docs, sitemap and NVD URLs and rejects traversal/SSRF', () => {
    expect(assertAllowedDocsUrl('/guide/').toString()).toBe('https://nginxproxymanager.com/guide/');
    expect(assertAllowedDocsUrl('https://nginxproxymanager.com/setup/').pathname).toBe('/setup/');
    expect(assertAllowedSitemapUrl(NPM_SITEMAP_URL).pathname).toBe('/sitemap.xml');
    expect(assertAllowedNvdUrl(`${NVD_CVE_API_URL}?keywordSearch=nginx`).pathname).toBe(
      '/rest/json/cves/2.0'
    );

    expect(() => assertAllowedDocsUrl('')).toThrow(NpmSecurityError);
    expect(() => assertAllowedDocsUrl('http://nginxproxymanager.com/guide/')).toThrow(
      NpmSecurityError
    );
    expect(() => assertAllowedDocsUrl('https://evil.com/guide/')).toThrow(NpmSecurityError);
    expect(() => assertAllowedDocsUrl('https://user:pass@nginxproxymanager.com/guide/')).toThrow(
      NpmSecurityError
    );
    expect(() => assertAllowedDocsUrl('https://nginxproxymanager.com:8443/guide/')).toThrow(
      NpmSecurityError
    );
    expect(() => assertAllowedDocsUrl('https://nginxproxymanager.com/guide/../secret')).toThrow(
      NpmSecurityError
    );
    expect(() => assertAllowedDocsUrl('https://nginxproxymanager.com/%252e%252e/secret')).toThrow(
      NpmSecurityError
    );
    expect(() => assertAllowedDocsUrl('https://nginxproxymanager.com/%zz')).toThrow(
      NpmSecurityError
    );
    expect(() => assertAllowedDocsUrl('https://nginxproxymanager.com\\evil')).toThrow(
      NpmSecurityError
    );
    expect(() => assertAllowedDocsUrl('https://nginxproxymanager.com/%5cfoo')).toThrow(
      NpmSecurityError
    );
    expect(() => assertAllowedSitemapUrl('https://nginxproxymanager.com/other.xml')).toThrow(
      NpmSecurityError
    );
    expect(() => assertAllowedNvdUrl('https://services.nvd.nist.gov/other')).toThrow(
      NpmSecurityError
    );
    expect(() => assertAllowedDocsUrl('https://[bad')).toThrow(NpmSecurityError);
  });

  it('REQ-008 enforces DNS non-private check, bounded body, validated redirects and NPM_OFFLINE=true', async () => {
    const url = assertAllowedDocsUrl('/guide/');
    await expect(safeExternalFetch(url, { offline: true })).rejects.toThrow(/OFFLINE_MODE_ACTIVE/);

    await expect(
      safeExternalFetch(url, { dnsLookupFn: async () => [{ address: '127.0.0.1' }] })
    ).rejects.toThrow(NpmSecurityError);

    await expect(safeExternalFetch(url, { dnsLookupFn: async () => [] })).rejects.toThrow(
      NpmSecurityError
    );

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

    // Validated single redirect
    let step = 0;
    const redir = await safeExternalFetch(url, {
      dnsLookupFn: PUBLIC_DNS,
      allowedRedirectValidator: assertAllowedDocsUrl,
      fetchFn: async () => {
        step += 1;
        return step === 1
          ? new Response(null, { status: 301, headers: { Location: '/setup/' } })
          : new Response('Setup page', { status: 200 });
      },
    });
    expect(redir.body).toBe('Setup page');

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
