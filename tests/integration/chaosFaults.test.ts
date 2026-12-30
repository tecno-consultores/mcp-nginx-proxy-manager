// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as http from 'node:http';
import type * as net from 'node:net';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { describe, expect, it } from 'vitest';
import { InstanceCircuitBreaker } from '../../src/client/circuitBreaker.js';
import { NpmClient } from '../../src/client/npmClient.js';
import {
  DEFAULT_PROXY_DEFAULTS,
  loadRuntimeConfig,
  type NpmInstanceConfig,
} from '../../src/config/inventory.js';
import { startMcpRuntime } from '../../src/runtime/bootstrap.js';
import { NpmTransportError } from '../../src/security/errors.js';
import { createNpmMcpServer } from '../../src/server/mcpServer.js';
import { FakeNpmServer } from '../fakeNpmServer.js';

type FaultMode =
  | { readonly kind: 'pass' }
  | { readonly kind: 'http503' }
  | { readonly kind: 'tcp_reset' }
  | { readonly kind: 'stall'; readonly delayMs: number }
  | {
      readonly kind: 'match_once';
      readonly method: string;
      readonly pathPrefix: string;
      readonly fault: 'http503' | 'tcp_reset';
      remaining: number;
    };

async function readIncomingBody(req: http.IncomingMessage): Promise<string | undefined> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array));
  }
  return chunks.length > 0 ? Buffer.concat(chunks).toString('utf8') : undefined;
}

async function forwardChaosRequest(
  fakeFetch: typeof fetch,
  method: string,
  urlPath: string,
  req: http.IncomingMessage,
  res: http.ServerResponse
): Promise<void> {
  const body = await readIncomingBody(req);
  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(req.headers)) {
    if (typeof v === 'string') {
      headers[k] = v;
    }
  }
  const response = await fakeFetch(`http://127.0.0.1${urlPath}`, {
    method,
    headers,
    ...(body !== undefined ? { body } : {}),
  });
  res.statusCode = response.status;
  response.headers.forEach((val, key) => res.setHeader(key, val));
  res.end(Buffer.from(await response.arrayBuffer()));
}

function handleChaosAsyncError(res: http.ServerResponse): void {
  if (!res.writableEnded) {
    res.statusCode = 500;
    res.end();
  }
}

async function startChaosNpmProxy(fake: FakeNpmServer): Promise<{
  readonly port: number;
  readonly getHitCount: () => number;
  readonly setFault: (mode: FaultMode) => void;
  readonly close: () => Promise<void>;
}> {
  const fakeFetch = fake.createFetch();
  let fault: FaultMode = { kind: 'pass' };
  let hits = 0;

  const server = http.createServer((req, res) => {
    hits += 1;
    const method = (req.method ?? 'GET').toUpperCase();
    const urlPath = req.url ?? '/';

    if (fault.kind === 'http503') {
      res.statusCode = 503;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ error: { message: 'Chaos 503 storm' } }));
      return;
    }
    if (fault.kind === 'tcp_reset') {
      req.socket.destroy();
      return;
    }
    if (fault.kind === 'stall') {
      const timer = setTimeout(() => {
        if (!res.writableEnded) {
          res.statusCode = 504;
          res.end('stalled');
        }
      }, fault.delayMs);
      timer.unref();
      req.on('close', () => clearTimeout(timer));
      return;
    }
    if (
      fault.kind === 'match_once' &&
      fault.remaining > 0 &&
      method === fault.method &&
      urlPath.startsWith(fault.pathPrefix)
    ) {
      fault.remaining -= 1;
      if (fault.fault === 'tcp_reset') {
        req.socket.destroy();
        return;
      }
      res.statusCode = 503;
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ error: { message: 'Targeted chaos 503' } }));
      return;
    }

    void forwardChaosRequest(fakeFetch, method, urlPath, req, res).catch(() =>
      handleChaosAsyncError(res)
    );
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as net.AddressInfo).port;
  return {
    port,
    getHitCount: () => hits,
    setFault: (mode: FaultMode) => {
      fault = mode;
    },
    close: () =>
      new Promise<void>((resolve, reject) => server.close((e) => (e ? reject(e) : resolve()))),
  };
}

function makeInstanceConfig(port: number, timeoutMs = 400): NpmInstanceConfig {
  return {
    id: 'chaos-npm',
    url: `http://127.0.0.1:${port}`,
    email: 'agent@example.com',
    password: 'correct-secret',
    timeoutMs,
    allowWrites: true,
    protectedDomains: ['npm.protected.local'],
    proxyDefaults: { ...DEFAULT_PROXY_DEFAULTS },
  };
}

describe('L12 Offline Socketless Chaos Fault-Injection Suite (503 Storms, TCP Resets, Stalls)', () => {
  it('trips InstanceCircuitBreaker on HTTP 503 storms, abrupt TCP resets, and stalled responses, short-circuits OPEN, and recovers cleanly', async () => {
    const fake = new FakeNpmServer();
    const proxy = await startChaosNpmProxy(fake);
    let clock = 100_000;
    const breaker = new InstanceCircuitBreaker({
      failureThreshold: 3,
      resetTimeoutMs: 5_000,
      now: () => clock,
    });
    const client = new NpmClient(makeInstanceConfig(proxy.port, 200), {
      circuitBreaker: breaker,
      now: () => clock,
    });

    try {
      // Prime auth token under healthy conditions
      expect(await client.getVersion()).toEqual({ major: 2, minor: 17, revision: 1 });
      expect(breaker.getState()).toBe('CLOSED');

      // 1. HTTP 503 storm trips breaker OPEN
      proxy.setFault({ kind: 'http503' });
      for (let i = 0; i < 3; i += 1) {
        await expect(client.get('/nginx/proxy-hosts')).rejects.toThrow();
      }
      expect(breaker.getState()).toBe('OPEN');
      const hitsWhileOpen = proxy.getHitCount();
      await expect(client.get('/nginx/proxy-hosts')).rejects.toThrow(NpmTransportError);
      expect(proxy.getHitCount()).toBe(hitsWhileOpen);

      // Cooldown -> HALF_OPEN -> heals back to CLOSED
      proxy.setFault({ kind: 'pass' });
      clock += 5_500;
      expect(breaker.getState()).toBe('HALF_OPEN');
      const hosts = await client.get<unknown[]>('/nginx/proxy-hosts');
      expect(hosts.length).toBeGreaterThan(0);
      expect(breaker.getState()).toBe('CLOSED');

      // 2. Abrupt TCP socket reset storm trips breaker OPEN
      proxy.setFault({ kind: 'tcp_reset' });
      for (let i = 0; i < 3; i += 1) {
        await expect(client.get('/nginx/proxy-hosts')).rejects.toThrow(NpmTransportError);
      }
      expect(breaker.getState()).toBe('OPEN');

      // Recover from TCP reset storm
      proxy.setFault({ kind: 'pass' });
      clock += 5_500;
      await expect(client.get('/nginx/proxy-hosts')).resolves.toBeDefined();
      expect(breaker.getState()).toBe('CLOSED');

      // 3. Stalled response timeout storm trips breaker OPEN and recovers cleanly
      proxy.setFault({ kind: 'stall', delayMs: 2_000 });
      for (let i = 0; i < 3; i += 1) {
        await expect(client.get('/nginx/proxy-hosts')).rejects.toThrow(NpmTransportError);
      }
      expect(breaker.getState()).toBe('OPEN');
      proxy.setFault({ kind: 'pass' });
      clock += 5_500;
      await expect(client.get('/nginx/proxy-hosts')).resolves.toBeDefined();
      expect(breaker.getState()).toBe('CLOSED');
    } finally {
      await client.close();
      await proxy.close();
    }
  });

  it('keeps /metrics fail-soft (HTTP 200) when upstream NPM suffers 503 storms, abrupt TCP resets, stalls, or CIRCUIT_OPEN', async () => {
    const fake = new FakeNpmServer();
    const proxy = await startChaosNpmProxy(fake);
    const token = 'c'.repeat(40);
    let clock = 500_000;
    const breaker = new InstanceCircuitBreaker({
      failureThreshold: 3,
      resetTimeoutMs: 60_000,
      now: () => clock,
    });
    const fastClient = new NpmClient(makeInstanceConfig(proxy.port, 200), {
      circuitBreaker: breaker,
      now: () => clock,
    });

    const running = await startMcpRuntime({
      mode: 'http',
      portOverride: 0,
      env: {
        NPM_URL: `http://127.0.0.1:${proxy.port}`,
        NPM_EMAIL: 'agent@example.com',
        NPM_PASSWORD: 'correct-secret',
        NPM_OFFLINE: 'true',
        MCP_HTTP_TOKEN: token,
        MCP_HTTP_STATIC_ROLE: 'secops',
        MCP_HTTP_CERT_METRICS_TTL_MS: '1000',
      },
      serverDeps: {
        clients: new Map([['chaos-npm', fastClient]]),
        nowMs: () => clock,
      },
    });

    const baseUrl = `http://${running.host}:${running.port}`;
    try {
      for (const fault of [
        { kind: 'http503' } as const,
        { kind: 'tcp_reset' } as const,
        { kind: 'stall', delayMs: 1_500 } as const,
        { kind: 'pass' } as const, // 4th scrape executes while breaker is OPEN
      ]) {
        proxy.setFault(fault);
        clock += 2_000;
        const res = await fetch(`${baseUrl}/metrics`, {
          headers: { Authorization: `Bearer ${token}` },
        });
        expect(res.status).toBe(200);
        const body = await res.text();
        expect(body).toContain('mcp_npm_http_requests_total');
      }
      expect(breaker.getState()).toBe('OPEN');
    } finally {
      await running.close();
      await fastClient.close();
      await proxy.close();
    }
  });

  it('executes npm_update_proxy_host and finishResourceUpsert rollbacks cleanly under upstream 503 and TCP reset faults', async () => {
    const fake = new FakeNpmServer();
    fake.accessLists.set(2, {
      id: 2,
      name: 'Chaos AL',
      satisfy_any: false,
      pass_auth: false,
      items: [{ username: 'ops', password: 'pw' }],
      clients: [{ address: '10.20.0.0/16', directive: 'allow' }],
    });
    const proxy = await startChaosNpmProxy(fake);
    const runtime = loadRuntimeConfig({
      NPM_URL: `http://127.0.0.1:${proxy.port}`,
      NPM_EMAIL: 'agent@example.com',
      NPM_PASSWORD: 'correct-secret',
      NPM_OFFLINE: 'true',
      NPM_ALLOW_WRITES: 'true',
      NPM_TOOLSET_PROFILE: 'full',
      NPM_PROTECTED_DOMAINS: 'npm.protected.local',
      NPM_TIMEOUT_MS: '1000',
    });
    const created = createNpmMcpServer({ runtime });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await created.server.connect(serverTransport);
    const client = new Client({ name: 'chaos-it', version: '1.0.0' });
    await client.connect(clientTransport);

    try {
      // 1. npm_update_proxy_host: first PUT hits 503, rollback restores previous state cleanly
      proxy.setFault({
        kind: 'match_once',
        method: 'PUT',
        pathPrefix: '/api/nginx/proxy-hosts/1',
        fault: 'http503',
        remaining: 1,
      });
      const updProxyRes = await client.callTool({
        name: 'npm_update_proxy_host',
        arguments: { id: 1, updates: { forward_port: 9999 } },
      });
      expect(updProxyRes.isError).toBe(true);
      expect((updProxyRes.structuredContent as any).ok).toBe(false);
      expect((updProxyRes.structuredContent as any).status).toBe('ERROR');
      expect((updProxyRes.structuredContent as any).data.applied).toBe(false);
      expect((updProxyRes.structuredContent as any).data.rolledBack).toBe(true);
      expect(fake.proxyHosts.get(1)?.forward_port).toBe(8080);

      // 2. npm_upsert_redirection_host: first PUT hits abrupt TCP socket reset, rollback restores prior state
      proxy.setFault({
        kind: 'match_once',
        method: 'PUT',
        pathPrefix: '/api/nginx/redirection-hosts/1',
        fault: 'tcp_reset',
        remaining: 1,
      });
      const updRedirRes = await client.callTool({
        name: 'npm_upsert_redirection_host',
        arguments: {
          id: 1,
          domain_names: ['old.example.com'],
          forward_http_code: 302,
          forward_scheme: 'https',
          forward_domain_name: 'changed.example.com',
        },
      });
      expect(updRedirRes.isError).toBe(true);
      expect((updRedirRes.structuredContent as any).ok).toBe(false);
      expect((updRedirRes.structuredContent as any).status).toBe('ERROR');
      expect((updRedirRes.structuredContent as any).data.rolledBack).toBe(true);
      expect(fake.redirectionHosts.get(1)?.forward_domain_name).toBe('app.example.com');

      // 3. npm_upsert_access_list: PUT + rollback PUT both hit 503 -> surfaces rollbackError & ok:false cleanly
      proxy.setFault({
        kind: 'match_once',
        method: 'PUT',
        pathPrefix: '/api/nginx/access-lists/2',
        fault: 'http503',
        remaining: 2,
      });
      const updAlDoubleFault = await client.callTool({
        name: 'npm_upsert_access_list',
        arguments: { id: 2, name: 'Should Fail & Report Rollback Error' },
      });
      expect(updAlDoubleFault.isError).toBe(true);
      expect((updAlDoubleFault.structuredContent as any).ok).toBe(false);
      expect((updAlDoubleFault.structuredContent as any).status).toBe('ERROR');
      expect((updAlDoubleFault.structuredContent as any).data.rolledBack).toBe(false);
      expect((updAlDoubleFault.structuredContent as any).data.rollbackError).toContain('503');
    } finally {
      await client.close();
      await created.server.close();
      await created.closeClients();
      await proxy.close();
    }
  });
});
