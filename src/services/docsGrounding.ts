// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { NpmTransportError } from '../security/errors.js';
import {
  NPM_DOCS_ORIGIN,
  NPM_SITEMAP_URL,
  assertAllowedDocsUrl,
  assertAllowedSitemapUrl,
  safeExternalFetch,
  type DnsLookupAllFn,
} from '../security/ssrfGuard.js';

export type DocKind = 'guide' | 'api';
export type DocSource = 'live' | 'cache' | 'local_node' | 'offline_fallback';

export interface NpmDocEntry {
  readonly kind: DocKind;
  readonly title: string;
  readonly url: string;
  readonly category: string;
  readonly summary: string;
  readonly method?: string;
  readonly apiPath?: string;
}

export interface DocsGroundingDeps {
  readonly fetchFn?: typeof fetch;
  readonly dnsLookupFn?: DnsLookupAllFn;
  readonly localSchemaFetcher?: (instanceId?: string) => Promise<unknown>;
  readonly nowMs?: () => number;
}

export const DOCS_INDEX_TTL_MS = 24 * 60 * 60 * 1000;
export const DOCS_NEGATIVE_TTL_MS = 5 * 60 * 1000;

const VALID_HTTP_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options']);

export const OFFLINE_NPM_DOCS_INDEX: readonly NpmDocEntry[] = Object.freeze([
  {
    kind: 'guide',
    title: 'Guide & Quick Setup',
    url: `${NPM_DOCS_ORIGIN}/guide/`,
    category: 'guide',
    summary: 'Project goals, core features, hosting your home network, and Docker quick setup.',
  },
  {
    kind: 'guide',
    title: 'Full Setup Instructions (Docker, MySQL, MariaDB, PostgreSQL, ARM)',
    url: `${NPM_DOCS_ORIGIN}/setup/`,
    category: 'setup',
    summary:
      'Running Nginx Proxy Manager with SQLite, MySQL/MariaDB + SSL, PostgreSQL, Raspberry Pi/ARM, and initial login.',
  },
  {
    kind: 'guide',
    title: 'Advanced Configuration & Custom Nginx Directives',
    url: `${NPM_DOCS_ORIGIN}/advanced-config/`,
    category: 'advanced-config',
    summary:
      'PUID/PGID, Docker network best practices, healthcheck, Docker file secrets, IPv6, custom Nginx configs, X-FRAME-OPTIONS, logrotate, GeoIP2, auto initial user, resolver, and custom admin port 81.',
  },
  {
    kind: 'guide',
    title: 'Certbot DNS Plugins & Wildcard SSL',
    url: `${NPM_DOCS_ORIGIN}/certbot/`,
    category: 'certbot',
    summary:
      'Certbot DNS-01 plugins in Nginx Proxy Manager, limitations, troubleshooting DNS challenges, and file references.',
  },
  {
    kind: 'guide',
    title: 'Upgrading Nginx Proxy Manager',
    url: `${NPM_DOCS_ORIGIN}/upgrading/`,
    category: 'upgrading',
    summary: 'How to safely upgrade Docker images and database migrations for Nginx Proxy Manager.',
  },
  {
    kind: 'guide',
    title: 'FAQ & Troubleshooting (Proxy & Basic Auth)',
    url: `${NPM_DOCS_ORIGIN}/faq/`,
    category: 'faq',
    summary:
      'Docker requirements, Raspberry Pi support, proxy forwarding issues, and Basic Auth / Access List conflicts.',
  },
  {
    kind: 'guide',
    title: 'Screenshots & Admin UI Reference',
    url: `${NPM_DOCS_ORIGIN}/screenshots/`,
    category: 'guide',
    summary: 'Visual reference of Nginx Proxy Manager web interface screens.',
  },
  {
    kind: 'guide',
    title: 'Third Party Integrations',
    url: `${NPM_DOCS_ORIGIN}/third-party/`,
    category: 'third-party',
    summary: 'Community integrations and extensions compatible with Nginx Proxy Manager.',
  },
  {
    kind: 'guide',
    title: 'NPM Auth Gateway',
    url: `${NPM_DOCS_ORIGIN}/third-party/npm-auth-gateway.html`,
    category: 'third-party',
    summary: 'External authentication gateway architecture, setup, and NPM API endpoints used.',
  },
]);

interface LoadedGuideIndex {
  readonly source: 'live' | 'cache' | 'offline_fallback';
  readonly items: readonly NpmDocEntry[];
}

export class DocsIndexCache {
  private entry: { readonly fetchedAtMs: number; readonly items: readonly NpmDocEntry[] } | null =
    null;
  private lastFailureMs: number | null = null;
  private inFlight: Promise<LoadedGuideIndex> | null = null;

  get(nowMs: number = Date.now()): readonly NpmDocEntry[] | null {
    if (!this.entry) {
      return null;
    }
    return nowMs - this.entry.fetchedAtMs < DOCS_INDEX_TTL_MS ? this.entry.items : null;
  }

  set(items: readonly NpmDocEntry[], nowMs: number = Date.now()): void {
    this.entry = { fetchedAtMs: nowMs, items };
    this.lastFailureMs = null;
  }

  isInNegativeCooldown(nowMs: number = Date.now()): boolean {
    return this.lastFailureMs !== null && nowMs - this.lastFailureMs < DOCS_NEGATIVE_TTL_MS;
  }

  recordFailure(nowMs: number = Date.now()): void {
    this.lastFailureMs = nowMs;
  }

  runInFlight(loader: () => Promise<LoadedGuideIndex>): Promise<LoadedGuideIndex> {
    if (this.inFlight !== null) {
      return this.inFlight;
    }
    const task = loader().finally(() => {
      this.inFlight = null;
    });
    this.inFlight = task;
    return task;
  }
}

interface PinnedOperation {
  readonly operationId: string;
  readonly method: string;
  readonly path: string;
  readonly summary: string;
  readonly tags: readonly string[];
}

interface PinnedOpenApiManifest {
  readonly npmVersion: string;
  readonly operations: readonly PinnedOperation[];
}

let cachedPinnedApiEntries: readonly NpmDocEntry[] | null = null;

function resolvePinnedSchemaPath(): string {
  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(currentDir, '../../schemas/npm-openapi-2.17.1.json');
}

export function loadPinnedApiEntries(): readonly NpmDocEntry[] {
  if (cachedPinnedApiEntries) {
    return cachedPinnedApiEntries;
  }
  const raw = fs.readFileSync(resolvePinnedSchemaPath(), 'utf8');
  const parsed = JSON.parse(raw) as PinnedOpenApiManifest;
  cachedPinnedApiEntries = parsed.operations.map((op) => ({
    kind: 'api',
    title: `${op.method} ${op.path}`,
    url: `api:${op.method}:${op.path}`,
    category: op.tags[0]?.toLowerCase() ?? 'api',
    summary: `${op.summary} (operationId: ${op.operationId})`,
    method: op.method,
    apiPath: op.path,
  }));
  return cachedPinnedApiEntries;
}

function readNextLocTag(
  xml: string,
  cursor: number
): { readonly url: string; readonly next: number } | null {
  const start = xml.indexOf('<loc>', cursor);
  if (start === -1) {
    return null;
  }
  const end = xml.indexOf('</loc>', start + 5);
  if (end === -1) {
    return null;
  }
  return { url: xml.slice(start + 5, end).trim(), next: end + 6 };
}

export function parseSitemapUrls(xml: string): string[] {
  const urls: string[] = [];
  let cursor = 0;
  for (;;) {
    const found = readNextLocTag(xml, cursor);
    if (!found) {
      return urls;
    }
    if (found.url.startsWith(`${NPM_DOCS_ORIGIN}/`)) {
      urls.push(found.url);
    }
    cursor = found.next;
  }
}

function entryFromUnknownSitemapUrl(url: string): NpmDocEntry {
  const slug = url.slice(NPM_DOCS_ORIGIN.length).replaceAll('/', ' ').trim();
  return {
    kind: 'guide',
    title: slug || 'Nginx Proxy Manager Documentation',
    url,
    category: slug.split(' ')[0] ?? 'guide',
    summary: `Official Nginx Proxy Manager documentation page at ${url}.`,
  };
}

function mergeSitemapWithCurated(sitemapUrls: readonly string[]): NpmDocEntry[] {
  const byUrl = new Map<string, NpmDocEntry>(
    OFFLINE_NPM_DOCS_INDEX.map((item) => [item.url, item])
  );
  for (const url of sitemapUrls) {
    if (!byUrl.has(url) && url !== `${NPM_DOCS_ORIGIN}/`) {
      byUrl.set(url, entryFromUnknownSitemapUrl(url));
    }
  }
  return [...byUrl.values()];
}

function buildFetchDeps(deps: DocsGroundingDeps) {
  return {
    ...(deps.fetchFn ? { fetchFn: deps.fetchFn } : {}),
    ...(deps.dnsLookupFn ? { dnsLookupFn: deps.dnsLookupFn } : {}),
  };
}

async function fetchLiveGuideIndex(deps: DocsGroundingDeps): Promise<NpmDocEntry[]> {
  try {
    const res = await safeExternalFetch(assertAllowedSitemapUrl(NPM_SITEMAP_URL), {
      timeoutMs: 10_000,
      maxBytes: 1024 * 1024,
      ...buildFetchDeps(deps),
    });
    const urls = res.status === 200 ? parseSitemapUrls(res.body) : [];
    return urls.length > 0 ? mergeSitemapWithCurated(urls) : [];
  } catch {
    return [];
  }
}

async function loadGuideIndex(
  cache: DocsIndexCache,
  offline: boolean,
  deps: DocsGroundingDeps
): Promise<LoadedGuideIndex> {
  const nowMs = deps.nowMs ? deps.nowMs() : Date.now();
  if (offline || cache.isInNegativeCooldown(nowMs)) {
    return { source: 'offline_fallback', items: OFFLINE_NPM_DOCS_INDEX };
  }
  const cached = cache.get(nowMs);
  if (cached) {
    return { source: 'cache', items: cached };
  }
  return cache.runInFlight(async () => {
    const live = await fetchLiveGuideIndex(deps);
    if (live.length > 0) {
      cache.set(live, nowMs);
      return { source: 'live', items: live };
    }
    cache.recordFailure(nowMs);
    return { source: 'offline_fallback', items: OFFLINE_NPM_DOCS_INDEX };
  });
}

function scoreTitleMatch(titleLower: string, queryLower: string): number {
  if (queryLower.length === 0) {
    return 0;
  }
  if (titleLower === queryLower) {
    return 100;
  }
  return titleLower.startsWith(queryLower) ? 60 : 0;
}

function scoreSingleToken(titleLower: string, hay: string, token: string): number {
  if (!hay.includes(token)) {
    return 0;
  }
  return titleLower.includes(token) ? 20 : 10;
}

function scoreTokenHits(titleLower: string, hay: string, tokens: readonly string[]): number {
  let score = 0;
  for (const token of tokens) {
    score += scoreSingleToken(titleLower, hay, token);
  }
  return score;
}

function scoreEntry(entry: NpmDocEntry, queryLower: string, tokens: readonly string[]): number {
  const titleLower = entry.title.toLowerCase();
  const hay = `${titleLower} ${entry.category.toLowerCase()} ${entry.summary.toLowerCase()}`;
  return scoreTitleMatch(titleLower, queryLower) + scoreTokenHits(titleLower, hay, tokens);
}

function rankDocEntries(
  entries: readonly NpmDocEntry[],
  query: string,
  category: string | undefined,
  maxResults: number
): NpmDocEntry[] {
  const queryLower = query.trim().toLowerCase();
  const tokens = queryLower.split(/\s+/).filter((tok) => tok.length > 0);
  const catLower = category?.trim().toLowerCase();
  return entries
    .filter((entry) => !catLower || entry.category.toLowerCase().includes(catLower))
    .map((entry) => ({ entry, score: scoreEntry(entry, queryLower, tokens) }))
    .filter((scored) => scored.score > 0)
    .toSorted((a, b) => b.score - a.score)
    .slice(0, maxResults)
    .map((scored) => scored.entry);
}

function extractFirstTag(tags: unknown): string {
  if (Array.isArray(tags) && typeof tags[0] === 'string') {
    return tags[0].toLowerCase();
  }
  return 'api';
}

function toApiMethodEntry(apiPath: string, verb: string, spec: unknown): NpmDocEntry | null {
  if (!VALID_HTTP_METHODS.has(verb.toLowerCase()) || !spec || typeof spec !== 'object') {
    return null;
  }
  const obj = spec as { summary?: unknown; tags?: unknown };
  const method = verb.toUpperCase();
  const summary = typeof obj.summary === 'string' ? obj.summary : `${method} ${apiPath}`;
  return {
    kind: 'api',
    title: `${method} ${apiPath}`,
    url: `api:${method}:${apiPath}`,
    category: extractFirstTag(obj.tags),
    summary,
    method,
    apiPath,
  };
}

function entriesForPathItem(apiPath: string, methods: unknown): NpmDocEntry[] {
  if (!methods || typeof methods !== 'object') {
    return [];
  }
  return Object.entries(methods as Record<string, unknown>)
    .map(([verb, spec]) => toApiMethodEntry(apiPath, verb, spec))
    .filter((e): e is NpmDocEntry => e !== null);
}

function parseLocalOpenApiEntries(rawSchema: unknown): NpmDocEntry[] {
  if (!rawSchema || typeof rawSchema !== 'object') {
    return [];
  }
  const paths = (rawSchema as { paths?: unknown }).paths;
  if (!paths || typeof paths !== 'object') {
    return [];
  }
  return Object.entries(paths as Record<string, unknown>).flatMap(([apiPath, methods]) =>
    entriesForPathItem(apiPath, methods)
  );
}

async function loadApiIndex(
  deps: DocsGroundingDeps,
  instanceId?: string
): Promise<{ readonly source: DocSource; readonly items: readonly NpmDocEntry[] }> {
  if (deps.localSchemaFetcher) {
    try {
      const localEntries = parseLocalOpenApiEntries(await deps.localSchemaFetcher(instanceId));
      if (localEntries.length > 0) {
        return { source: 'local_node', items: localEntries };
      }
    } catch {
      // Fall back cleanly to pinned schema snapshot
    }
  }
  return { source: 'offline_fallback', items: loadPinnedApiEntries() };
}

type DocsSearchKind = 'all' | 'guide' | 'api';

async function gatherSearchPool(
  cache: DocsIndexCache,
  opts: {
    readonly kind: DocsSearchKind;
    readonly offline: boolean;
    readonly instanceId?: string;
  },
  deps: DocsGroundingDeps
): Promise<{
  readonly source: DocSource;
  readonly apiSource?: DocSource;
  readonly items: NpmDocEntry[];
}> {
  if (opts.kind === 'guide') {
    const guides = await loadGuideIndex(cache, opts.offline, deps);
    return { source: guides.source, items: [...guides.items] };
  }
  if (opts.kind === 'api') {
    const api = await loadApiIndex(deps, opts.instanceId);
    return { source: api.source, items: [...api.items] };
  }
  const [guides, api] = await Promise.all([
    loadGuideIndex(cache, opts.offline, deps),
    loadApiIndex(deps, opts.instanceId),
  ]);
  return { source: guides.source, apiSource: api.source, items: [...guides.items, ...api.items] };
}

function clampSearchLimit(raw: number | undefined): number {
  return Math.min(Math.max(1, raw ?? 5), 10);
}

function buildSearchPoolOptions(
  params: { readonly offline?: boolean; readonly instance?: string },
  kind: DocsSearchKind
): {
  readonly kind: DocsSearchKind;
  readonly offline: boolean;
  readonly instanceId?: string;
} {
  return {
    kind,
    offline: params.offline === true,
    ...(params.instance ? { instanceId: params.instance } : {}),
  };
}

export async function searchNpmDocs(
  cache: DocsIndexCache,
  params: {
    readonly query: string;
    readonly category?: string;
    readonly kind?: DocsSearchKind;
    readonly max_results?: number;
    readonly offline?: boolean;
    readonly instance?: string;
  },
  deps: DocsGroundingDeps = {}
): Promise<Record<string, unknown>> {
  const kind = params.kind ?? 'all';
  const gathered = await gatherSearchPool(cache, buildSearchPoolOptions(params, kind), deps);
  const results = rankDocEntries(
    gathered.items,
    params.query,
    params.category,
    clampSearchLimit(params.max_results)
  );
  return {
    query: params.query.trim(),
    kind,
    source: gathered.source,
    ...(gathered.apiSource ? { api_source: gathered.apiSource } : {}),
    total_returned: results.length,
    results,
  };
}

const TAG_BOUNDARY_CHARS = new Set(['>', '/', ' ', '\t', '\n', '\r']);

function isTagNameBoundary(ch: string | undefined): boolean {
  return ch === undefined || TAG_BOUNDARY_CHARS.has(ch);
}

function findOpeningTagIndex(lower: string, openToken: string, from: number): number {
  let idx = lower.indexOf(openToken, from);
  while (idx !== -1 && !isTagNameBoundary(lower[idx + openToken.length])) {
    idx = lower.indexOf(openToken, idx + openToken.length);
  }
  return idx;
}

function stripPairedBlock(text: string, tagName: string): string {
  const openToken = `<${tagName}`;
  const closeToken = `</${tagName}>`;
  let out = text;
  let start = findOpeningTagIndex(out.toLowerCase(), openToken, 0);
  while (start !== -1) {
    const end = out.toLowerCase().indexOf(closeToken, start);
    if (end === -1) {
      return out.slice(0, start);
    }
    out = `${out.slice(0, start)} ${out.slice(end + closeToken.length)}`;
    start = findOpeningTagIndex(out.toLowerCase(), openToken, start + 1);
  }
  return out;
}

function stripLeadingComments(raw: string): string {
  let out = raw.trimStart();
  while (out.startsWith('<!--')) {
    const end = out.indexOf('-->');
    if (end === -1) {
      return out;
    }
    out = out.slice(end + 3).trimStart();
  }
  return out;
}

function isolateMainSection(html: string): string {
  const lower = html.toLowerCase();
  const start = lower.indexOf('<main');
  if (start === -1) {
    return html;
  }
  const end = lower.indexOf('</main>', start);
  return end === -1 ? html.slice(start) : html.slice(start, end + 7);
}

function stripHtmlTags(html: string): string {
  const parts: string[] = [];
  let inTag = false;
  for (const ch of html) {
    if (ch === '<') {
      inTag = true;
      parts.push(' ');
    } else if (ch === '>') {
      inTag = false;
    } else if (!inTag) {
      parts.push(ch);
    }
  }
  return parts.join('');
}

function decodeHtmlEntities(text: string): string {
  return text
    .replaceAll('&nbsp;', ' ')
    .replaceAll('&lt;', '<')
    .replaceAll('&gt;', '>')
    .replaceAll('&quot;', '"')
    .replaceAll('&#39;', "'")
    .replaceAll('&#x27;', "'")
    .replaceAll('&#34;', '"')
    .replaceAll('&#x2f;', '/')
    .replaceAll('&#x2F;', '/')
    .replaceAll('&amp;', '&')
    .replaceAll('\u200b', '');
}

function looksLikeHtml(rawBody: string): boolean {
  const head = stripLeadingComments(rawBody).slice(0, 128).toLowerCase();
  return head.startsWith('<!doctype html') || head.startsWith('<html') || head.includes('<main');
}

export function extractReadableDocText(rawBody: string): string {
  if (!looksLikeHtml(rawBody)) {
    return rawBody;
  }
  let cleaned = isolateMainSection(rawBody);
  for (const tag of ['head', 'script', 'style', 'nav', 'aside']) {
    cleaned = stripPairedBlock(cleaned, tag);
  }
  cleaned = cleaned
    .replaceAll('</p>', '\n')
    .replaceAll('</div>', '\n')
    .replaceAll('</li>', '\n')
    .replaceAll('</h1>', '\n')
    .replaceAll('</h2>', '\n')
    .replaceAll('</h3>', '\n');
  return decodeHtmlEntities(stripHtmlTags(cleaned))
    .split(/\r?\n/)
    .map((line) => line.replace(/[ \t]+/g, ' ').trim())
    .filter((line) => line.length > 0)
    .join('\n');
}

function clampDocMaxChars(raw: number | undefined): number {
  return Math.min(Math.max(256, raw ?? 8000), 32_000);
}

async function resolveApiTopic(
  ref: string,
  maxChars: number,
  deps: DocsGroundingDeps
): Promise<Record<string, unknown>> {
  const apiIndex = await loadApiIndex(deps);
  const needle = ref.slice(4).toLowerCase();
  const matches = apiIndex.items.filter(
    (entry) =>
      entry.url.toLowerCase().includes(needle) ||
      (entry.apiPath?.toLowerCase().includes(needle) ?? false)
  );
  const rawContent = JSON.stringify(matches, null, 2);
  const clampedMax = clampDocMaxChars(maxChars);
  const truncated = rawContent.length > clampedMax;
  const content = truncated ? rawContent.slice(0, clampedMax) : rawContent;
  return {
    url: ref,
    source: apiIndex.source,
    truncated,
    character_count: content.length,
    content,
  };
}

function formatDocExcerpt(url: string, rawBody: string, maxChars: number): Record<string, unknown> {
  const readable = extractReadableDocText(rawBody);
  const truncated = readable.length > maxChars;
  const content = truncated ? readable.slice(0, maxChars) : readable;
  return { url, source: 'live', truncated, character_count: content.length, content };
}

export async function getNpmDocTopic(
  params: {
    readonly doc_path_or_url: string;
    readonly max_characters?: number;
    readonly offline?: boolean;
  },
  deps: DocsGroundingDeps = {}
): Promise<Record<string, unknown>> {
  const trimmed = params.doc_path_or_url.trim();
  const maxChars = clampDocMaxChars(params.max_characters);
  if (trimmed.startsWith('api:')) {
    return resolveApiTopic(trimmed, maxChars, deps);
  }
  const url = assertAllowedDocsUrl(trimmed);
  const res = await safeExternalFetch(url, {
    timeoutMs: 10_000,
    maxBytes: 1024 * 1024,
    maxRedirects: 1,
    allowedRedirectValidator: assertAllowedDocsUrl,
    offline: params.offline === true,
    ...buildFetchDeps(deps),
  });
  if (res.status !== 200) {
    throw new NpmTransportError(
      `Official Nginx Proxy Manager docs returned HTTP ${res.status} for ${url.toString()}.`,
      'DOCS_FETCH_FAILED',
      res.status
    );
  }
  return formatDocExcerpt(url.toString(), res.body, maxChars);
}
