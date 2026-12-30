// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { generateTotpCode } from '../src/client/totp.js';

export interface FakeNpmOptions {
  readonly version?: { readonly major: number; readonly minor: number; readonly revision: number };
  readonly require2fa?: boolean;
  readonly totpSecret?: string;
  readonly requireCfAccess?: { readonly id: string; readonly secret: string };
  readonly expireTokenOnce?: boolean;
  readonly failNextRequests?: number;
}

const FAKE_CERT_ZIP_BYTES = new Uint8Array([
  0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x21, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x63, 0x65,
  0x72, 0x74, 0x2e, 0x70, 0x65, 0x6d, 0x50, 0x4b, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
  0x01, 0x00, 0x36, 0x00, 0x00, 0x00, 0x26, 0x00, 0x00, 0x00, 0x00, 0x00,
]);

const DISABLE_SUPPORTED_RESOURCES = new Set([
  'proxy-hosts',
  'redirection-hosts',
  'dead-hosts',
  'streams',
]);

const READ_ONLY_MUTATION_FIELDS = [
  'created_on',
  'modified_on',
  'id',
  'owner_user_id',
  'is_deleted',
  'item_count',
  'client_count',
] as const;

const READ_ONLY_CREATE_FIELDS = [...READ_ONLY_MUTATION_FIELDS, 'enabled'] as const;

export class FakeNpmServer {
  loginCalls = 0;
  twoFactorCalls = 0;
  requestCount = 0;
  private validToken = 'fake-jwt-initial-token';
  private expiredOnce = false;
  private remainingFailures: number;
  private nextId = 10;
  readonly proxyHosts = new Map<number, Record<string, unknown>>();
  readonly redirectionHosts = new Map<number, Record<string, unknown>>();
  readonly deadHosts = new Map<number, Record<string, unknown>>();
  readonly streams = new Map<number, Record<string, unknown>>();
  readonly certificates = new Map<number, Record<string, unknown>>();
  readonly accessLists = new Map<number, Record<string, unknown>>();
  readonly users = new Map<number, Record<string, unknown>>();
  readonly settings = new Map<string, Record<string, unknown>>();
  readonly options: FakeNpmOptions;

  constructor(options: FakeNpmOptions = {}) {
    this.options = options;
    this.remainingFailures = options.failNextRequests ?? 0;
    this.seedDefaults();
  }

  private seedDefaults(): void {
    this.certificates.set(1, {
      id: 1,
      provider: 'letsencrypt',
      nice_name: 'app.example.com',
      domain_names: ['app.example.com', '*.sub.example.com'],
      expires_on: '2026-12-30T00:00:00.000Z',
      meta: { dns_provider_credentials: 'dns_cf_token=supersecret' },
    });
    this.certificates.set(2, {
      id: 2,
      provider: 'letsencrypt',
      nice_name: 'npm.protected.local',
      domain_names: ['npm.protected.local'],
      expires_on: '2027-06-01T00:00:00.000Z',
      meta: {},
    });
    this.accessLists.set(1, {
      id: 1,
      name: 'Internal Ops',
      satisfy_any: false,
      pass_auth: false,
      items: [{ username: 'ops', password: 'secret-al-password' }],
      clients: [{ address: '10.0.0.0/8', directive: 'allow' }],
    });
    this.proxyHosts.set(1, {
      id: 1,
      created_on: '2026-01-01T00:00:00.000Z',
      owner_user_id: 1,
      domain_names: ['app.example.com'],
      forward_scheme: 'http',
      forward_host: '10.0.0.5',
      forward_port: 8080,
      certificate_id: 1,
      ssl_forced: true,
      hsts_enabled: true,
      hsts_subdomains: false,
      http2_support: true,
      block_exploits: true,
      caching_enabled: false,
      allow_websocket_upgrade: true,
      access_list_id: 1,
      advanced_config: '',
      enabled: true,
      meta: {},
      locations: [],
    });
    this.proxyHosts.set(2, {
      id: 2,
      domain_names: ['npm.protected.local'],
      forward_scheme: 'http',
      forward_host: '127.0.0.1',
      forward_port: 81,
      certificate_id: 2,
      ssl_forced: true,
      hsts_enabled: true,
      http2_support: true,
      block_exploits: true,
      access_list_id: 1,
      advanced_config: '',
      enabled: true,
      meta: {},
      locations: [],
    });
    this.redirectionHosts.set(1, {
      id: 1,
      domain_names: ['old.example.com'],
      forward_http_code: 301,
      forward_scheme: 'https',
      forward_domain_name: 'app.example.com',
      preserve_path: true,
      certificate_id: 1,
      ssl_forced: true,
      block_exploits: true,
      enabled: true,
    });
    this.deadHosts.set(1, {
      id: 1,
      domain_names: ['dead.example.com'],
      certificate_id: 1,
      ssl_forced: true,
      enabled: true,
    });
    this.streams.set(1, {
      id: 1,
      incoming_port: 5432,
      forwarding_host: '10.0.0.20',
      forwarding_port: 5432,
      tcp_forwarding: true,
      udp_forwarding: false,
      certificate_id: 1,
      enabled: true,
    });
    this.users.set(1, { id: 1, email: 'agent@example.com', name: 'MCP Agent', roles: ['admin'] });
    this.users.set(2, { id: 2, email: 'other@example.com', name: 'Other User', roles: [] });
    this.settings.set('default-site', { id: 'default-site', name: 'Default Site', value: '404' });
  }

  private buildPutDefaults(
    resName: string,
    existing: Record<string, unknown>
  ): Record<string, unknown> {
    const defaultsMap: Record<string, Record<string, unknown>> = {
      'proxy-hosts': {
        domain_names: [],
        forward_scheme: 'http',
        forward_host: '',
        forward_port: 80,
        certificate_id: 0,
        ssl_forced: false,
        hsts_enabled: false,
        hsts_subdomains: false,
        http2_support: false,
        block_exploits: false,
        caching_enabled: false,
        allow_websocket_upgrade: false,
        access_list_id: 0,
        advanced_config: '',
        enabled: true,
        meta: {},
        locations: [],
      },
      'redirection-hosts': {
        domain_names: [],
        forward_http_code: 301,
        forward_scheme: 'auto',
        forward_domain_name: '',
        preserve_path: false,
        certificate_id: 0,
        ssl_forced: false,
        hsts_enabled: false,
        hsts_subdomains: false,
        http2_support: false,
        block_exploits: false,
        advanced_config: '',
        enabled: true,
        meta: {},
      },
      'dead-hosts': {
        domain_names: [],
        certificate_id: 0,
        ssl_forced: false,
        hsts_enabled: false,
        hsts_subdomains: false,
        http2_support: false,
        advanced_config: '',
        enabled: true,
        meta: {},
      },
      streams: {
        incoming_port: 0,
        forwarding_host: '',
        forwarding_port: 0,
        tcp_forwarding: false,
        udp_forwarding: false,
        certificate_id: 0,
        enabled: true,
        meta: {},
      },
      'access-lists': {
        name: '',
        satisfy_any: false,
        pass_auth: false,
        items: [],
        clients: [],
      },
      certificates: {
        provider: existing.provider ?? 'other',
        nice_name: '',
        domain_names: [],
        expires_on: existing.expires_on,
        meta: {},
      },
    };
    return defaultsMap[resName] ?? {};
  }

  private formatAccessList(
    raw: Record<string, unknown>,
    expandParam: string | null
  ): Record<string, unknown> {
    const expands = new Set(
      (expandParam ?? '')
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean)
    );
    const items = Array.isArray(raw.items) ? raw.items : [];
    const clients = Array.isArray(raw.clients) ? raw.clients : [];
    const out: Record<string, unknown> = {
      ...raw,
      item_count: items.length,
      client_count: clients.length,
    };
    if (!expands.has('items')) {
      delete out.items;
    }
    if (!expands.has('clients')) {
      delete out.clients;
    }
    return out;
  }

  createFetch(): typeof fetch {
    return async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
      this.requestCount += 1;
      if (this.remainingFailures > 0) {
        this.remainingFailures -= 1;
        throw new Error('ECONNREFUSED');
      }
      let rawUrl: string;
      if (typeof input === 'string') {
        rawUrl = input;
      } else if (input instanceof URL) {
        rawUrl = input.toString();
      } else {
        rawUrl = input.url;
      }
      const url = new URL(rawUrl);
      const method = (init?.method ?? 'GET').toUpperCase();
      const headers = new Headers(init?.headers);

      if (this.options.requireCfAccess) {
        if (
          headers.get('CF-Access-Client-Id') !== this.options.requireCfAccess.id ||
          headers.get('CF-Access-Client-Secret') !== this.options.requireCfAccess.secret
        ) {
          return this.jsonResponse({ error: { message: 'CF Access denied' } }, 403);
        }
      }

      if (url.pathname === '/api/tokens' && method === 'POST') {
        return this.handleLogin(init?.body);
      }
      if (url.pathname === '/api/tokens/2fa' && method === 'POST') {
        return this.handleTwoFactor(init?.body);
      }

      const auth = headers.get('Authorization');
      if (
        this.options.expireTokenOnce &&
        !this.expiredOnce &&
        auth === `Bearer ${this.validToken}`
      ) {
        this.expiredOnce = true;
        return this.jsonResponse({ error: { message: 'Token expired' } }, 401);
      }
      if (auth !== `Bearer ${this.validToken}`) {
        return this.jsonResponse({ error: { message: 'Unauthorized' } }, 401);
      }

      return this.routeAuthenticated(method, url, init?.body);
    };
  }

  private handleLogin(rawBody: unknown): Response {
    this.loginCalls += 1;
    const body = JSON.parse(typeof rawBody === 'string' ? rawBody : '{}') as {
      identity?: string;
      secret?: string;
    };
    if (body.identity !== 'agent@example.com' || body.secret !== 'correct-secret') {
      return this.jsonResponse({ error: { message: 'Invalid credentials' } }, 401);
    }
    if (this.options.require2fa) {
      return this.jsonResponse({ requires_2fa: true, challenge_token: 'challenge-abc' }, 200);
    }
    this.validToken = `fake-jwt-${this.loginCalls}`;
    return this.jsonResponse(
      { token: this.validToken, expires: new Date(Date.now() + 3600_000).toISOString() },
      200
    );
  }

  private handleTwoFactor(rawBody: unknown): Response {
    this.twoFactorCalls += 1;
    const body = JSON.parse(typeof rawBody === 'string' ? rawBody : '{}') as {
      challenge_token?: string;
      code?: string;
    };
    const expected = this.options.totpSecret ? generateTotpCode(this.options.totpSecret) : '000000';
    if (body.challenge_token !== 'challenge-abc' || body.code !== expected) {
      return this.jsonResponse({ error: { message: 'Invalid 2FA code' } }, 401);
    }
    this.validToken = `fake-jwt-2fa-${this.twoFactorCalls}`;
    return this.jsonResponse(
      { token: this.validToken, expires: new Date(Date.now() + 3600_000).toISOString() },
      200
    );
  }

  private routeAuthenticated(method: string, url: URL, rawBody: unknown): Response {
    const p = url.pathname;
    if (p === '/api/' && method === 'GET') {
      return this.jsonResponse(
        {
          status: 'OK',
          setup: true,
          version: this.options.version ?? { major: 2, minor: 17, revision: 1 },
        },
        200
      );
    }
    if (p === '/api/schema' && method === 'GET') {
      return this.jsonResponse(
        {
          openapi: '3.0.0',
          paths: {
            '/nginx/proxy-hosts': {
              parameters: [{ name: 'expand', in: 'query' }],
              get: { summary: 'List all proxy hosts', tags: ['proxy-hosts'] },
            },
          },
        },
        200
      );
    }
    if (p === '/api/reports/hosts' && method === 'GET') {
      return this.jsonResponse(
        {
          proxy: this.proxyHosts.size,
          redirection: this.redirectionHosts.size,
          stream: this.streams.size,
          dead: this.deadHosts.size,
        },
        200
      );
    }
    if (p === '/api/audit-log' && method === 'GET') {
      return this.jsonResponse(
        [{ id: 1, action: 'created', object_type: 'proxy-host', object_id: 1 }],
        200
      );
    }
    if (p === '/api/logs/sources' && method === 'GET') {
      return this.jsonResponse(
        {
          system: { label: 'System' },
          letsencrypt: { label: "Let's Encrypt" },
          hosts: { proxy: [{ id: 1, label: 'app.example.com' }] },
        },
        200
      );
    }
    if (p === '/api/logs/tail' && method === 'GET') {
      return this.jsonResponse(
        {
          lines: [`line for ${url.searchParams.get('type')}`],
          size: 64,
          truncated: false,
          exists: true,
        },
        200
      );
    }
    if (p === '/api/nginx/certificates/dns-providers' && method === 'GET') {
      return this.jsonResponse(
        [
          {
            id: 'cloudflare',
            name: 'Cloudflare',
            credentials: 'dns_cloudflare_api_token = <token>',
          },
        ],
        200
      );
    }
    if (p === '/api/nginx/certificates/test-http' && method === 'POST') {
      return this.jsonResponse({ 'app.example.com': 'ok' }, 200);
    }
    const certAction = /^\/api\/nginx\/certificates\/(\d+)\/(renew|download)$/.exec(p);
    if (certAction) {
      const id = Number(certAction[1]);
      const action = certAction[2];
      if (
        (action === 'download' && method !== 'GET') ||
        (action === 'renew' && method !== 'POST')
      ) {
        return this.jsonResponse({ error: { message: 'Method not allowed' } }, 405);
      }
      const cert = this.certificates.get(id);
      if (!cert) return this.jsonResponse({ error: { message: 'Not found' } }, 404);
      if (action === 'download') {
        return new Response(FAKE_CERT_ZIP_BYTES, {
          status: 200,
          headers: {
            'Content-Type': 'application/zip',
            'Content-Disposition': `attachment; filename="npm-cert-${id}.zip"`,
          },
        });
      }
      return this.jsonResponse({ ...cert, expires_on: '2027-03-30T00:00:00.000Z' }, 200);
    }
    if (p === '/api/settings' && method === 'GET') {
      return this.jsonResponse([...this.settings.values()], 200);
    }
    const setMatch = /^\/api\/settings\/([a-z0-9-]+)$/.exec(p);
    if (setMatch) {
      if (method !== 'GET' && method !== 'PUT') {
        return this.jsonResponse({ error: { message: 'Method not allowed' } }, 405);
      }
      const key = setMatch[1]!;
      if (method === 'PUT') {
        const body = JSON.parse(typeof rawBody === 'string' ? rawBody : '{}') as Record<
          string,
          unknown
        >;
        const updated = { ...(this.settings.get(key) ?? { id: key }), ...body };
        this.settings.set(key, updated);
        return this.jsonResponse(updated, 200);
      }
      const val = this.settings.get(key);
      return val
        ? this.jsonResponse(val, 200)
        : this.jsonResponse({ error: { message: 'Not found' } }, 404);
    }
    const userMatch = /^\/api\/users\/(\d+)$/.exec(p);
    if (userMatch) {
      if (method !== 'GET' && method !== 'PUT') {
        return this.jsonResponse({ error: { message: 'Method not allowed' } }, 405);
      }
      const id = Number(userMatch[1]);
      const u = this.users.get(id);
      if (!u) return this.jsonResponse({ error: { message: 'Not found' } }, 404);
      if (method === 'PUT') {
        const body = JSON.parse(typeof rawBody === 'string' ? rawBody : '{}') as Record<
          string,
          unknown
        >;
        const updated = { ...u, ...body };
        this.users.set(id, updated);
        return this.jsonResponse(updated, 200);
      }
      return this.jsonResponse(u, 200);
    }

    const stores: Record<string, Map<number, Record<string, unknown>>> = {
      'proxy-hosts': this.proxyHosts,
      'redirection-hosts': this.redirectionHosts,
      'dead-hosts': this.deadHosts,
      streams: this.streams,
      certificates: this.certificates,
      'access-lists': this.accessLists,
    };

    const expandParam = url.searchParams.get('expand');
    for (const [resName, store] of Object.entries(stores)) {
      if (p === `/api/nginx/${resName}`) {
        if (method === 'GET') {
          const vals = [...store.values()].map((item) =>
            resName === 'access-lists' ? this.formatAccessList(item, expandParam) : item
          );
          return this.jsonResponse(vals, 200);
        }
        if (method === 'POST') {
          const body = JSON.parse(typeof rawBody === 'string' ? rawBody : '{}') as Record<
            string,
            unknown
          >;
          if (READ_ONLY_CREATE_FIELDS.some((field) => field in body)) {
            return this.jsonResponse(
              { error: { message: 'additionalProperties not allowed on POST' } },
              400
            );
          }
          const id = (this.nextId += 1);
          const created = { id, enabled: true, ...body };
          store.set(id, created);
          return this.jsonResponse(created, 201);
        }
      }
      if (!p.startsWith(`/api/nginx/${resName}/`)) continue;
      const tailParts = p.slice(`/api/nginx/${resName}/`.length).split('/');
      const id = Number(tailParts[0]);
      if (!Number.isInteger(id) || id < 1) continue;
      if (
        tailParts.length === 2 &&
        method === 'POST' &&
        (tailParts[1] === 'enable' || tailParts[1] === 'disable')
      ) {
        if (!DISABLE_SUPPORTED_RESOURCES.has(resName)) {
          return this.jsonResponse({ error: { message: 'Not found' } }, 404);
        }
        const existing = store.get(id);
        if (!existing) return this.jsonResponse({ error: { message: 'Not found' } }, 404);
        existing.enabled = tailParts[1] === 'enable';
        return this.jsonResponse(true, 200);
      }
      if (tailParts.length === 1) {
        if (method === 'GET') {
          const item = store.get(id);
          if (!item) {
            return this.jsonResponse({ error: { message: 'Not found' } }, 404);
          }
          return this.jsonResponse(
            resName === 'access-lists' ? this.formatAccessList(item, expandParam) : item,
            200
          );
        }
        if (method === 'PUT') {
          const existing = store.get(id);
          if (!existing) {
            return this.jsonResponse({ error: { message: 'Not found' } }, 404);
          }
          const body = JSON.parse(typeof rawBody === 'string' ? rawBody : '{}') as Record<
            string,
            unknown
          >;
          if (READ_ONLY_MUTATION_FIELDS.some((field) => field in body)) {
            return this.jsonResponse(
              { error: { message: 'additionalProperties not allowed' } },
              400
            );
          }
          const preserved: Record<string, unknown> = { id };
          for (const field of ['created_on', 'modified_on', 'owner_user_id', 'is_deleted']) {
            if (field in existing) {
              preserved[field] = existing[field];
            }
          }
          const updated: Record<string, unknown> = {
            ...this.buildPutDefaults(resName, existing),
            ...body,
            ...preserved,
          };
          if (resName === 'access-lists') {
            const items = Array.isArray(updated.items) ? updated.items : [];
            const clients = Array.isArray(updated.clients) ? updated.clients : [];
            updated.item_count = items.length;
            updated.client_count = clients.length;
          }
          store.set(id, updated);
          return this.jsonResponse(updated, 200);
        }
        if (method === 'DELETE') {
          if (!store.has(id)) {
            return this.jsonResponse({ error: { message: 'Not found' } }, 404);
          }
          store.delete(id);
          return this.jsonResponse(true, 200);
        }
      }
    }

    return this.jsonResponse({ error: { message: 'Not found' } }, 404);
  }

  private jsonResponse(payload: unknown, status: number): Response {
    return new Response(JSON.stringify(payload), {
      status,
      headers: { 'Content-Type': 'application/json' },
    });
  }
}
