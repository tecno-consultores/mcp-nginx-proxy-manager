// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { describe, expect, it } from 'vitest';
import { NpmTransportError } from '../../src/security/errors.js';
import {
  DOCS_INDEX_TTL_MS,
  DOCS_NEGATIVE_TTL_MS,
  DocsIndexCache,
  OFFLINE_NPM_DOCS_INDEX,
  extractReadableDocText,
  getNpmDocTopic,
  loadPinnedApiEntries,
  parseSitemapUrls,
  searchNpmDocs,
} from '../../src/services/docsGrounding.js';

const PUBLIC_DNS = async () => [{ address: '104.21.10.5' }];

describe('REQ-013 & REQ-038: Official nginxproxymanager.com & OpenAPI Docs Grounding', () => {
  it('REQ-013 parses sitemap, caches 24h positive / 5m negative cooldown, and supports in-flight coalescing', async () => {
    const sitemap = `<urlset><url><loc>https://nginxproxymanager.com/</loc></url><url><loc>https://nginxproxymanager.com/guide/</loc></url><url><loc>https://nginxproxymanager.com/new-page/</loc></url><url><loc>https://evil.com/x</loc></url><loc>unclosed`;
    expect(parseSitemapUrls(sitemap)).toEqual([
      'https://nginxproxymanager.com/',
      'https://nginxproxymanager.com/guide/',
      'https://nginxproxymanager.com/new-page/',
    ]);
    expect(OFFLINE_NPM_DOCS_INDEX.length).toBeGreaterThanOrEqual(9);
    expect(loadPinnedApiEntries().length).toBe(70);

    let now = 10_000;
    let fetches = 0;
    const cache = new DocsIndexCache();
    const deps = {
      nowMs: () => now,
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () => {
        fetches += 1;
        return new Response(sitemap, { status: 200 });
      },
    };

    const [first, coalesced] = await Promise.all([
      searchNpmDocs(cache, { query: 'certbot dns', kind: 'guide' }, deps),
      searchNpmDocs(cache, { query: 'new-page', kind: 'guide' }, deps),
    ]);
    expect(fetches).toBe(1);
    expect(first.source).toBe('live');
    expect((coalesced.results as unknown[]).length).toBeGreaterThan(0);

    const exactMatch = await searchNpmDocs(
      cache,
      { query: 'NPM Auth Gateway', kind: 'guide' },
      deps
    );
    expect((exactMatch.results as { title: string }[])[0]?.title).toBe('NPM Auth Gateway');
    const prefixMatch = await searchNpmDocs(
      cache,
      { query: 'Guide & Quick', category: 'guide' },
      deps
    );
    expect(prefixMatch.source).toBe('cache');
    expect(fetches).toBe(1);

    now += DOCS_INDEX_TTL_MS + 1;
    expect(cache.get(now)).toBeNull();
    const failingDeps = {
      nowMs: () => now,
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () => new Response('err', { status: 503 }),
    };
    const fallback = await searchNpmDocs(cache, { query: 'guide', kind: 'guide' }, failingDeps);
    expect(fallback.source).toBe('offline_fallback');
    expect(cache.isInNegativeCooldown(now)).toBe(true);
    expect(cache.isInNegativeCooldown(now + DOCS_NEGATIVE_TTL_MS + 1)).toBe(false);

    now += DOCS_NEGATIVE_TTL_MS + 1;
    const throwFallback = await searchNpmDocs(
      cache,
      { query: 'guide', kind: 'guide' },
      {
        nowMs: () => now,
        dnsLookupFn: PUBLIC_DNS,
        fetchFn: async () => {
          throw new Error('network down');
        },
      }
    );
    expect(throwFallback.source).toBe('offline_fallback');
  });

  it('REQ-013 & REQ-036 ignores non-HTTP OpenAPI keys (parameters/servers) and supports air-gap fallback', async () => {
    const cache = new DocsIndexCache();
    const localRes = await searchNpmDocs(
      cache,
      { query: 'proxy-hosts', kind: 'api', offline: true },
      {
        localSchemaFetcher: async () => ({
          paths: {
            '/nginx/proxy-hosts': {
              parameters: [{ name: 'expand', in: 'query' }],
              servers: [{ url: 'http://localhost' }],
              summary: 'Path-level summary',
              get: { summary: 'List proxy hosts', tags: ['proxy-hosts'] },
              post: {},
              bad: null,
            },
            '/ignored': 'not-an-object',
          },
        }),
      }
    );
    expect(localRes.source).toBe('local_node');
    const titles = (localRes.results as { title: string }[]).map((r) => r.title);
    expect(titles.some((t) => t.startsWith('GET '))).toBe(true);
    expect(titles.some((t) => t.startsWith('PARAMETERS '))).toBe(false);
    expect(titles.some((t) => t.startsWith('SERVERS '))).toBe(false);

    for (const badSchema of [null, {}, { paths: 'invalid' }]) {
      const fb = await searchNpmDocs(
        cache,
        { query: 'logs', kind: 'api', offline: true },
        { localSchemaFetcher: async () => badSchema }
      );
      expect(fb.source).toBe('offline_fallback');
    }

    const pinnedRes = await searchNpmDocs(
      cache,
      { query: 'logs tail', kind: 'api', offline: true },
      {
        localSchemaFetcher: async () => {
          throw new Error('offline node');
        },
      }
    );
    expect(pinnedRes.source).toBe('offline_fallback');
    expect((pinnedRes.results as unknown[]).length).toBeGreaterThan(0);

    const apiTopic = await getNpmDocTopic({ doc_path_or_url: 'api:/logs/tail', offline: true });
    expect(String(apiTopic.content)).toContain('/logs/tail');
    expect(apiTopic.truncated).toBe(false);

    // R2-PB-11: api: topic respects max_characters clamped to 256..32000 and marks truncated accurately
    const apiTrunc = await getNpmDocTopic({
      doc_path_or_url: 'api:/nginx/',
      max_characters: 256,
      offline: true,
    });
    expect(apiTrunc.truncated).toBe(true);
    expect(apiTrunc.character_count).toBe(256);
    expect(String(apiTrunc.content)).toHaveLength(256);

    const apiClamped = await getNpmDocTopic({
      doc_path_or_url: 'api:/nginx/',
      max_characters: 32,
      offline: true,
    });
    expect(apiClamped.truncated).toBe(true);
    expect(apiClamped.character_count).toBe(256);

    // Whitespace-only query returns 0 results (no startsWith('') false matches)
    const blankSearch = await searchNpmDocs(cache, {
      query: '   \t  ',
      kind: 'guide',
      offline: true,
    });
    expect(blankSearch.total_returned).toBe(0);
    expect(blankSearch.results).toEqual([]);
  });

  it('REQ-013 & REQ-036 strips leading HTML comments, extracts clean VitePress text, and throws NpmTransportError on HTTP 404', async () => {
    const html = `<!-- leading build comment --><!doctype html><html><head><title>X</title><style>a{}</style></head><body><nav>Nav</nav><main><h1>Advanced Configuration\u200b</h1><p>Use Docker &amp; Secrets</p><script>alert(1)</script></main><aside>Side</aside></body></html>`;
    const text = extractReadableDocText(html);
    expect(text).toContain('Advanced Configuration');
    expect(text).toContain('Use Docker & Secrets');
    expect(text).not.toContain('leading build comment');
    expect(text).not.toContain('alert(1)');
    expect(text).not.toContain('Nav');
    expect(extractReadableDocText('plain text')).toBe('plain text');
    expect(extractReadableDocText('<html><body><p>No Main</p><script>unclosed')).toBe('No Main');
    expect(extractReadableDocText('<main><p>Unclosed Main</p>')).toBe('Unclosed Main');

    // Tag-name boundary check: <header> must NOT match <head> and <nav-link> must NOT match <nav>
    const headerHtml =
      '<main><header><h1>Title</h1></header><nav-link>Keep Link</nav-link><head><title>Skip</title></head><p>Body text</p></main>';
    const headerText = extractReadableDocText(headerHtml);
    expect(headerText).toContain('Title');
    expect(headerText).toContain('Keep Link');
    expect(headerText).toContain('Body text');
    expect(headerText).not.toContain('Skip');

    // Entity decoding order: &amp;lt; must decode once to &lt;, never double-unescape to <
    const doubleEntityHtml = '<main><p>&amp;lt;script&amp;gt; &amp; &lt;code&gt;</p></main>';
    expect(extractReadableDocText(doubleEntityHtml)).toBe('&lt;script&gt; & <code>');

    const fetched = await getNpmDocTopic(
      { doc_path_or_url: '/advanced-config/', max_characters: 256 },
      { dnsLookupFn: PUBLIC_DNS, fetchFn: async () => new Response(html, { status: 200 }) }
    );
    expect(fetched.url).toBe('https://nginxproxymanager.com/advanced-config/');
    expect(String(fetched.content)).toContain('Advanced Configuration');

    const longBody = `<main><p>${'A'.repeat(600)}</p></main>`;
    const trunc = await getNpmDocTopic(
      { doc_path_or_url: '/guide/', max_characters: 300 },
      { dnsLookupFn: PUBLIC_DNS, fetchFn: async () => new Response(longBody, { status: 200 }) }
    );
    expect(trunc.truncated).toBe(true);
    expect(trunc.character_count).toBe(300);

    // REQ-036: HTTP 404 raises NpmTransportError (status 404), NOT NpmSecurityError
    await expect(
      getNpmDocTopic(
        { doc_path_or_url: '/missing/' },
        { dnsLookupFn: PUBLIC_DNS, fetchFn: async () => new Response('no', { status: 404 }) }
      )
    ).rejects.toThrow(NpmTransportError);

    await expect(getNpmDocTopic({ doc_path_or_url: '/guide/', offline: true })).rejects.toThrow(
      /OFFLINE_MODE_ACTIVE/
    );
  });
});
