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

export class FakeNpmServer {
  loginCalls = 0;
  twoFactorCalls = 0;
  requestCount = 0;
  private validToken = 'fake-jwt-initial-token';
  private expiredOnce = false;
  private remainingFailures: number;
  readonly proxyHosts = new Map<number, Record<string, unknown>>();
  readonly accessLists = new Map<number, Record<string, unknown>>();
  readonly options: FakeNpmOptions;

  constructor(options: FakeNpmOptions = {}) {
    this.options = options;
    this.remainingFailures = options.failNextRequests ?? 0;
    this.proxyHosts.set(1, {
      id: 1,
      created_on: '2026-01-01T00:00:00.000Z',
      owner_user_id: 1,
      domain_names: ['app.example.com'],
      forward_scheme: 'http',
      forward_host: '10.0.0.5',
      forward_port: 8080,
      certificate_id: 0,
      ssl_forced: true,
      hsts_enabled: true,
      hsts_subdomains: false,
      http2_support: true,
      block_exploits: true,
      caching_enabled: false,
      allow_websocket_upgrade: true,
      access_list_id: 0,
      advanced_config: '',
      enabled: true,
      meta: {},
      locations: [],
    });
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
    if (url.pathname === '/api/' && method === 'GET') {
      return this.jsonResponse(
        {
          status: 'OK',
          version: this.options.version ?? { major: 2, minor: 17, revision: 1 },
        },
        200
      );
    }
    if (url.pathname === '/api/logs/sources' && method === 'GET') {
      return this.jsonResponse(
        {
          system: { label: 'System' },
          letsencrypt: { label: "Let's Encrypt" },
          hosts: { proxy: [{ id: 1, label: 'app.example.com' }] },
        },
        200
      );
    }
    if (url.pathname === '/api/logs/tail' && method === 'GET') {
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
    const hostMatch = /^\/api\/nginx\/proxy-hosts\/(\d+)$/.exec(url.pathname);
    if (hostMatch) {
      const id = Number(hostMatch[1]);
      if (method === 'GET') {
        const item = this.proxyHosts.get(id);
        return item
          ? this.jsonResponse(item, 200)
          : this.jsonResponse({ error: { message: 'Not found' } }, 404);
      }
      if (method === 'PUT') {
        const body = JSON.parse(typeof rawBody === 'string' ? rawBody : '{}') as Record<
          string,
          unknown
        >;
        if ('created_on' in body || 'id' in body) {
          return this.jsonResponse({ error: { message: 'additionalProperties not allowed' } }, 400);
        }
        const updated = { ...(this.proxyHosts.get(id) ?? {}), ...body, id };
        this.proxyHosts.set(id, updated);
        return this.jsonResponse(updated, 200);
      }
      if (method === 'DELETE') {
        this.proxyHosts.delete(id);
        return this.jsonResponse(true, 200);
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
