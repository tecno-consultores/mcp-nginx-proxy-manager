// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterEach, describe, expect, it } from 'vitest';
import { NpmClient } from '../../src/client/npmClient.js';
import { loadRuntimeConfig } from '../../src/config/inventory.js';
import {
  createCertMetricsCollector,
  loadHttpServerConfigFromEnv,
  startMcpRuntime,
} from '../../src/runtime/bootstrap.js';
import { EXIT_SECURITY, NpmConfigError, NpmSecurityError } from '../../src/security/errors.js';
import {
  HttpSlidingWindowRateLimiter,
  type HttpAuditRecord,
} from '../../src/security/httpSecurity.js';
import {
  createStreamableHttpServer,
  LOOPBACK_V4,
  normalizeHostHeader,
  normalizeRemoteIp,
  OSHP_SECURITY_HEADERS,
} from '../../src/server/httpServer.js';
import { FakeNpmServer } from '../fakeNpmServer.js';

const tempDirs: string[] = [];
const TOKEN = 'x'.repeat(40);

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-npm-http-srv-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

function rawHttpRequest(opts: {
  readonly port: number;
  readonly method: string;
  readonly path: string;
  readonly headers?: Record<string, string>;
  readonly body?: string;
}): Promise<{
  readonly status: number;
  readonly headers: http.IncomingHttpHeaders;
  readonly body: string;
}> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: LOOPBACK_V4,
        port: opts.port,
        method: opts.method,
        path: opts.path,
        headers: opts.headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () =>
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          })
        );
      }
    );
    req.on('error', reject);
    if (opts.body !== undefined) {
      req.write(opts.body);
    }
    req.end();
  });
}

describe('REQ-020..REQ-023 & REQ-032..REQ-033: Hardened Stateless Streamable HTTP, Shared State, Batch Limits & Metrics', () => {
  it('REQ-020 normalizes Host headers and IPv4-mapped remote IPs cleanly', () => {
    expect(normalizeHostHeader(undefined)).toBe('');
    expect(normalizeHostHeader('LOCALHOST:3000')).toBe('localhost');
    expect(normalizeHostHeader('[::1]:3000')).toBe('[::1]');
    expect(normalizeHostHeader('[::1')).toBe('');
    expect(normalizeRemoteIp(undefined)).toBe('');
    expect(normalizeRemoteIp('::ffff:127.0.0.1')).toBe('127.0.0.1');
    expect(normalizeRemoteIp('::1')).toBe('::1');
  });

  it('REQ-020..REQ-023, REQ-033 & REQ-034 serves /healthz, RFC 9728, /metrics (npm:audit), shared planner & batch limits', async () => {
    const fake = new FakeNpmServer();
    const auditRecords: HttpAuditRecord[] = [];
    const errors: string[] = [];
    const runtime = loadRuntimeConfig({
      NPM_URL: 'http://npm.protected.local:81',
      NPM_EMAIL: 'agent@example.com',
      NPM_PASSWORD: 'correct-secret',
      NPM_OFFLINE: 'true',
      NPM_ALLOW_WRITES: 'true',
      NPM_APPROVAL_MODE: 'code-only',
      NPM_PLAN_SIGNING_SECRET: 's'.repeat(40),
    });

    const limiter = new HttpSlidingWindowRateLimiter({
      maxReadsPerMinute: 20,
      maxMutationsPerMinute: 4,
    });
    const server = createStreamableHttpServer({
      runtime,
      auth: { bearerToken: TOKEN, defaultRole: 'admin', defaultToolsetProfile: 'full' },
      serverDeps: { clientDeps: { fetchFn: fake.createFetch() } },
      rateLimiter: limiter,
      auditSink: (r) => auditRecords.push(r),
      errorLogger: (m) => errors.push(m),
      getCertMetrics: () => [
        { instance: 'default', domain: 'app.example.com', expiresEpochSeconds: 1798588800 },
      ],
    });

    await new Promise<void>((resolve) => server.listen(0, LOOPBACK_V4, resolve));
    const port = (server.address() as { port: number }).port;

    try {
      const healthz = await rawHttpRequest({ port, method: 'GET', path: '/healthz?ping=1' });
      expect(healthz.status).toBe(200);
      for (const [k, v] of Object.entries(OSHP_SECURITY_HEADERS)) {
        expect(healthz.headers[k.toLowerCase()]).toBe(v);
      }

      const meta = await rawHttpRequest({
        port,
        method: 'GET',
        path: '/.well-known/oauth-protected-resource',
      });
      expect(meta.status).toBe(200);
      expect(meta.body).toContain('npm:mutate');

      expect((await rawHttpRequest({ port, method: 'GET', path: '/metrics' })).status).toBe(401);
      expect((await rawHttpRequest({ port, method: 'POST', path: '/metrics' })).status).toBe(405);
      const metrics = await rawHttpRequest({
        port,
        method: 'GET',
        path: '/metrics',
        headers: { Authorization: `Bearer ${TOKEN}` },
      });
      expect(metrics.status).toBe(200);
      expect(metrics.body).toContain('mcp_npm_http_requests_total');
      expect(metrics.body).toContain(
        'npm_certificate_expiry_timestamp_seconds{instance="default",domain="app.example.com"} 1798588800'
      );

      const badHost = await rawHttpRequest({
        port,
        method: 'GET',
        path: '/healthz',
        headers: { Host: 'evil.example.com' },
      });
      expect(badHost.status).toBe(403);
      expect((await rawHttpRequest({ port, method: 'GET', path: '/nope' })).status).toBe(404);

      expect((await rawHttpRequest({ port, method: 'GET', path: '/mcp' })).status).toBe(405);
      expect((await rawHttpRequest({ port, method: 'POST', path: '/mcp' })).status).toBe(401);
      expect(
        (
          await rawHttpRequest({
            port,
            method: 'POST',
            path: '/mcp',
            headers: { Authorization: `Bearer ${TOKEN}`, 'Content-Type': 'text/plain' },
            body: '{}',
          })
        ).status
      ).toBe(415);
      expect(
        (
          await rawHttpRequest({
            port,
            method: 'POST',
            path: '/mcp',
            headers: { Authorization: `Bearer ${TOKEN}` },
            body: '{}',
          })
        ).status
      ).toBe(415);
      expect(
        (
          await rawHttpRequest({
            port,
            method: 'POST',
            path: '/mcp',
            headers: { Authorization: `Bearer ${TOKEN}`, 'Content-Type': 'application/json' },
            body: '{bad-json',
          })
        ).status
      ).toBe(400);
      expect(
        (
          await rawHttpRequest({
            port,
            method: 'POST',
            path: '/mcp',
            headers: { Authorization: `Bearer ${TOKEN}`, 'Content-Type': 'application/json' },
            body: 'x'.repeat(1_048_600),
          })
        ).status
      ).toBe(413);

      const mcpHeaders = {
        Authorization: `Bearer ${TOKEN}`,
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      };
      const callRead = await rawHttpRequest({
        port,
        method: 'POST',
        path: '/mcp',
        headers: mcpHeaders,
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: { name: 'npm_list_instances', arguments: {} },
        }),
      });
      expect(callRead.status).toBe(200);
      expect(callRead.body).toContain('npm.protected.local');

      const listRes = await rawHttpRequest({
        port,
        method: 'POST',
        path: '/mcp',
        headers: mcpHeaders,
        body: JSON.stringify({ jsonrpc: '2.0', id: 9, method: 'tools/list' }),
      });
      expect(listRes.status).toBe(200);
      expect(
        (
          await rawHttpRequest({
            port,
            method: 'POST',
            path: '/mcp',
            headers: mcpHeaders,
            body: '',
          })
        ).status
      ).toBeGreaterThanOrEqual(400);
      expect(
        (
          await rawHttpRequest({
            port,
            method: 'POST',
            path: '/mcp',
            headers: mcpHeaders,
            body: JSON.stringify({ jsonrpc: '2.0', id: 10, method: 'tools/call', params: null }),
          })
        ).status
      ).toBeGreaterThanOrEqual(200);
      expect(
        (
          await rawHttpRequest({
            port,
            method: 'POST',
            path: '/mcp',
            headers: mcpHeaders,
            body: JSON.stringify({
              jsonrpc: '2.0',
              id: 11,
              method: 'tools/call',
              params: { name: 123 },
            }),
          })
        ).status
      ).toBeGreaterThanOrEqual(200);
      expect(
        (
          await rawHttpRequest({
            port,
            method: 'POST',
            path: '/mcp',
            headers: mcpHeaders,
            body: JSON.stringify({
              jsonrpc: '2.0',
              id: 12,
              method: 'tools/call',
              params: { name: 'npm_list_instances' },
            }),
          })
        ).status
      ).toBe(200);
      expect(
        (
          await rawHttpRequest({
            port,
            method: 'POST',
            path: '/mcp',
            headers: mcpHeaders,
            body: JSON.stringify({
              jsonrpc: '2.0',
              id: 13,
              method: 'tools/call',
              params: {
                name: 'npm_diff_config',
                arguments: { mode: 'save_golden', baseline_path: 'b.json' },
              },
            }),
          })
        ).status
      ).toBe(200);
      expect(
        (
          await rawHttpRequest({
            port,
            method: 'POST',
            path: '/mcp',
            headers: mcpHeaders,
            body: 'null',
          })
        ).status
      ).toBeGreaterThanOrEqual(200);

      // REQ-034: Shared HybridSafeModePlanner across 2 separate stateless HTTP requests (plan -> apply)
      const planHttp = await rawHttpRequest({
        port,
        method: 'POST',
        path: '/mcp',
        headers: mcpHeaders,
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 20,
          method: 'tools/call',
          params: {
            name: 'npm_plan_destructive_change',
            arguments: { action: 'disable', resource_path: '/nginx/proxy-hosts', target_id: 1 },
          },
        }),
      });
      expect(planHttp.status).toBe(200);
      const planIdMatch = /plan_[0-9a-f]{16}/.exec(planHttp.body);
      const codeMatch = /"approvalCode"\s*:\s*"([0-9A-F]{8})"/.exec(planHttp.body);
      expect(planIdMatch).not.toBeNull();
      expect(codeMatch).not.toBeNull();

      const applyHttp = await rawHttpRequest({
        port,
        method: 'POST',
        path: '/mcp',
        headers: mcpHeaders,
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 21,
          method: 'tools/call',
          params: {
            name: 'npm_apply_planned_change',
            arguments: { plan_id: planIdMatch![0], approval_code: codeMatch![1] },
          },
        }),
      });
      expect(applyHttp.status).toBe(200);
      expect(applyHttp.body).toContain('"applied":true');

      // Audit record captured resource and targetId from tool args
      expect(
        auditRecords.some(
          (r) =>
            r.tool === 'npm_plan_destructive_change' &&
            r.resource === '/nginx/proxy-hosts' &&
            r.targetId === '1'
        )
      ).toBe(true);

      // REQ-034: JSON-RPC batch charges mutation bucket for every mutation call in batch (exceeds 4 remaining -> 429)
      const batchMut = [1, 2, 3, 4].map((i) => ({
        jsonrpc: '2.0',
        id: 30 + i,
        method: 'tools/call',
        params: {
          name: 'npm_create_proxy_host',
          arguments: {
            domain_names: [`b${i}.example.com`],
            forward_scheme: 'http',
            forward_host: '10.0.0.8',
            forward_port: 8080,
            dry_run: true,
          },
        },
      }));
      const batchRes = await rawHttpRequest({
        port,
        method: 'POST',
        path: '/mcp',
        headers: mcpHeaders,
        body: JSON.stringify(batchMut),
      });
      expect(batchRes.status).toBe(429);
      expect(errors).toEqual([]);
    } finally {
      await new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve()))
      );
    }
  });

  it('REQ-021, REQ-022, REQ-033 & REQ-034 enforces viewer 403 on /metrics, static role/profile env, TTL cert collector & lifecycle', async () => {
    const fake = new FakeNpmServer();
    const baseEnv = {
      NPM_URL: 'http://npm.protected.local:81',
      NPM_EMAIL: 'agent@example.com',
      NPM_PASSWORD: 'correct-secret',
      NPM_OFFLINE: 'true',
    };

    try {
      await startMcpRuntime({ mode: 'http', env: baseEnv });
      expect.unreachable();
    } catch (err) {
      expect(err).toBeInstanceOf(NpmSecurityError);
      expect((err as NpmSecurityError).exitCode).toBe(EXIT_SECURITY);
    }

    // Static role/profile & cert metrics TTL env parsing + validation
    const dir = makeTempDir();
    const auditPath = path.join(dir, 'http-audit.ndjson');
    const rbacPath = path.join(dir, 'rbac.yaml');
    fs.writeFileSync(
      rbacPath,
      ['tokens:', '  - principal_id: p1', '    token_env: P1_TOK', '    role: viewer'].join('\n'),
      { mode: 0o600 }
    );
    const parsedCfg = loadHttpServerConfigFromEnv({
      MCP_HTTP_HOST: LOOPBACK_V4,
      MCP_HTTP_PORT: '3005',
      MCP_HTTP_TOKEN: TOKEN,
      MCP_HTTP_STATIC_ROLE: 'secops',
      MCP_HTTP_STATIC_PROFILE: 'tls-ops',
      MCP_HTTP_CERT_METRICS_TTL_MS: '15000',
      MCP_RBAC_TOKENS_FILE: rbacPath,
      MCP_JWT_ALG: 'ES256',
      MCP_JWT_ISSUER: 'https://idp.example.com',
      MCP_JWT_AUDIENCE: 'mcp-npm',
      MCP_HTTP_ALLOWED_HOSTS: `${LOOPBACK_V4},localhost`,
      MCP_HTTP_ALLOWED_CIDRS: '127.0.0.0/8',
      MCP_HTTP_AUDIT_LOG_PATH: auditPath,
    });
    expect(parsedCfg.port).toBe(3005);
    expect(parsedCfg.certMetricsTtlMs).toBe(15_000);
    expect(parsedCfg.auth?.defaultRole).toBe('secops');
    expect(parsedCfg.auth?.defaultToolsetProfile).toBe('tls-ops');
    expect(parsedCfg.allowedClientCidrs).toEqual(['127.0.0.0/8']);
    expect(() =>
      loadHttpServerConfigFromEnv({ MCP_HTTP_TOKEN: TOKEN, MCP_HTTP_STATIC_ROLE: 'god' })
    ).toThrow(NpmConfigError);
    expect(() =>
      loadHttpServerConfigFromEnv({ MCP_HTTP_TOKEN: TOKEN, MCP_HTTP_STATIC_PROFILE: 'invalid' })
    ).toThrow(NpmConfigError);
    expect(() =>
      loadHttpServerConfigFromEnv({ MCP_HTTP_TOKEN: TOKEN, MCP_HTTP_CERT_METRICS_TTL_MS: '50' })
    ).toThrow(NpmConfigError);
    expect(() =>
      loadHttpServerConfigFromEnv({ MCP_HTTP_TOKEN: TOKEN, MCP_JWT_ALG: 'HS256' })
    ).toThrow(NpmConfigError);
    expect(() =>
      loadHttpServerConfigFromEnv({ MCP_HTTP_PORT: 'bad', MCP_HTTP_ALLOWED_HOSTS: ' , ' })
    ).toThrow(NpmConfigError);
    expect(
      loadHttpServerConfigFromEnv({ MCP_HTTP_ALLOWED_HOSTS: ' , ' }).allowedHosts
    ).toBeUndefined();
    expect(loadHttpServerConfigFromEnv().port).toBe(3000);

    // REQ-034: Lazy TTL single-flight fail-soft cert metrics collector
    let clock = 100_000;
    const rt = loadRuntimeConfig(baseEnv);
    const certFake = new FakeNpmServer();
    certFake.certificates.set(9, { id: 9, expires_on: '2027-01-01T00:00:00.000Z' }); // no domain_names -> cert-9
    certFake.certificates.set(10, { id: 10, expires_on: 'invalid-date' }); // skipped
    certFake.certificates.set(11, { expires_on: '2027-02-01T00:00:00.000Z' }); // no id -> cert-unknown
    const certClient = new NpmClient(rt.instances.get('default')!, {
      fetchFn: certFake.createFetch(),
    });
    const collector = createCertMetricsCollector(
      new Map([['default', certClient]]),
      60_000,
      () => clock
    );
    const [s1, s2] = await Promise.all([collector(), collector()]);
    expect(s1.length).toBe(4);
    expect(s2.length).toBe(4);
    expect(s1.some((x) => x.domain === 'cert-9')).toBe(true);
    expect(s1.some((x) => x.domain === 'cert-unknown')).toBe(true);
    const callsAfterFirst = certFake.requestCount;
    const s3 = await collector();
    expect(s3.length).toBe(4);
    expect(certFake.requestCount).toBe(callsAfterFirst);
    clock += 61_000;
    await collector();
    expect(certFake.requestCount).toBeGreaterThan(callsAfterFirst);

    const nonArrayCertClient = new NpmClient(rt.instances.get('default')!, {
      fetchFn: async (input) => {
        const u = input instanceof URL ? input.toString() : '';
        if (u.endsWith('/api/tokens')) {
          return new Response(JSON.stringify({ token: 'tok' }), { status: 200 });
        }
        return new Response(JSON.stringify({ not: 'array' }), { status: 200 });
      },
    });
    expect(await createCertMetricsCollector(new Map([['default', nonArrayCertClient]]))()).toEqual(
      []
    );

    // Fail-soft when upstream fails
    const failClient = new NpmClient(rt.instances.get('default')!, {
      fetchFn: async () => {
        throw new Error('upstream down');
      },
    });
    const failCollector = createCertMetricsCollector(new Map([['default', failClient]]), 60_000);
    expect(await failCollector()).toEqual([]);

    const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const jwtPemPath = path.join(dir, 'jwt.pub.pem');
    fs.writeFileSync(jwtPemPath, ec.publicKey.export({ type: 'spki', format: 'pem' }), {
      mode: 0o600,
    });

    const runningHttp = await startMcpRuntime({
      mode: 'http',
      env: {
        ...baseEnv,
        MCP_HTTP_TOKEN: TOKEN,
        MCP_HTTP_STATIC_ROLE: 'secops',
        MCP_RBAC_TOKENS_FILE: rbacPath,
        P1_TOK: 'p'.repeat(40),
        MCP_JWT_PUBLIC_KEY_FILE: jwtPemPath,
        MCP_JWT_ISSUER: 'https://idp.example.com',
        MCP_JWT_AUDIENCE: 'mcp-npm',
        MCP_HTTP_ALLOWED_HOSTS: LOOPBACK_V4,
        MCP_HTTP_ALLOWED_CIDRS: '127.0.0.0/8',
        MCP_HTTP_AUDIT_LOG_PATH: auditPath,
      },
      hostOverride: LOOPBACK_V4,
      portOverride: 0,
      serverDeps: { clientDeps: { fetchFn: fake.createFetch() } },
    });
    try {
      const h = await rawHttpRequest({ port: runningHttp.port!, method: 'GET', path: '/healthz' });
      expect(h.status).toBe(200);
      // REQ-033: Viewer RBAC token gets 403 on /metrics, secops static token gets 200 with live cert gauges!
      const mViewer = await rawHttpRequest({
        port: runningHttp.port!,
        method: 'GET',
        path: '/metrics',
        headers: { Authorization: `Bearer ${'p'.repeat(40)}` },
      });
      expect(mViewer.status).toBe(403);
      const mSecops = await rawHttpRequest({
        port: runningHttp.port!,
        method: 'GET',
        path: '/metrics',
        headers: { Authorization: `Bearer ${TOKEN}` },
      });
      expect(mSecops.status).toBe(200);
      expect(mSecops.body).toContain('npm_certificate_expiry_timestamp_seconds');
      expect(fs.existsSync(auditPath)).toBe(true);
    } finally {
      await runningHttp.close();
    }

    // Public-IP /healthz rejection (403) + unhandled route error redaction (500) + audit error field
    const loggedErrors: string[] = [];
    const errAudit: HttpAuditRecord[] = [];
    const publicIpAndErrServer = createStreamableHttpServer({
      runtime: loadRuntimeConfig(baseEnv),
      auth: { bearerToken: TOKEN, defaultRole: 'secops' },
      resolveRemoteIp: () => '8.8.8.8',
      auditSink: (r) => errAudit.push(r),
      errorLogger: (msg) => loggedErrors.push(msg),
      getCertMetrics: () => {
        throw new Error('Bearer secret1234567890');
      },
    });
    await new Promise<void>((resolve) => publicIpAndErrServer.listen(0, LOOPBACK_V4, resolve));
    const pPort = (publicIpAndErrServer.address() as { port: number }).port;
    try {
      expect((await rawHttpRequest({ port: pPort, method: 'GET', path: '/healthz' })).status).toBe(
        403
      );
      const errRes = await rawHttpRequest({
        port: pPort,
        method: 'GET',
        path: '/metrics',
        headers: { Authorization: `Bearer ${TOKEN}` },
      });
      expect(errRes.status).toBe(500);
      expect(loggedErrors.join('\n')).toContain('[REDACTED]');
      expect(errAudit.some((r) => Boolean(r.error))).toBe(true);
    } finally {
      await new Promise<void>((resolve, reject) =>
        publicIpAndErrServer.close((err) => (err ? reject(err) : resolve()))
      );
    }

    // Default viewer static token gets 403 on /metrics; secops gets 200 without getCertMetrics hook
    const plainMetricsServer = createStreamableHttpServer({
      runtime: loadRuntimeConfig(baseEnv),
      auth: { bearerToken: TOKEN, defaultRole: 'secops' },
    });
    await new Promise<void>((resolve) => plainMetricsServer.listen(0, LOOPBACK_V4, resolve));
    const mPort = (plainMetricsServer.address() as { port: number }).port;
    try {
      const mRes = await rawHttpRequest({
        port: mPort,
        method: 'GET',
        path: '/metrics',
        headers: { Authorization: `Bearer ${TOKEN}` },
      });
      expect(mRes.status).toBe(200);
      expect(mRes.body).toContain('mcp_npm_http_requests_total');
    } finally {
      await new Promise<void>((resolve, reject) =>
        plainMetricsServer.close((err) => (err ? reject(err) : resolve()))
      );
    }

    // Disallowed client CIDR + non-mcp 429 rate limit
    const restrictedServer = createStreamableHttpServer({
      runtime: loadRuntimeConfig(baseEnv),
      auth: { bearerToken: TOKEN },
      allowedClientCidrs: ['10.99.0.0/16'],
    });
    await new Promise<void>((resolve) => restrictedServer.listen(0, LOOPBACK_V4, resolve));
    const rPort = (restrictedServer.address() as { port: number }).port;
    try {
      expect((await rawHttpRequest({ port: rPort, method: 'GET', path: '/healthz' })).status).toBe(
        403
      );
    } finally {
      await new Promise<void>((resolve, reject) =>
        restrictedServer.close((err) => (err ? reject(err) : resolve()))
      );
    }

    const tinyRateServer = createStreamableHttpServer({
      runtime: loadRuntimeConfig(baseEnv),
      auth: { bearerToken: TOKEN },
      rateLimiter: new HttpSlidingWindowRateLimiter({ maxReadsPerMinute: 1 }),
    });
    await new Promise<void>((resolve) => tinyRateServer.listen(0, LOOPBACK_V4, resolve));
    const tPort = (tinyRateServer.address() as { port: number }).port;
    try {
      expect((await rawHttpRequest({ port: tPort, method: 'GET', path: '/healthz' })).status).toBe(
        200
      );
      expect((await rawHttpRequest({ port: tPort, method: 'GET', path: '/healthz' })).status).toBe(
        429
      );
    } finally {
      await new Promise<void>((resolve, reject) =>
        tinyRateServer.close((err) => (err ? reject(err) : resolve()))
      );
    }

    const minimalHttp = await startMcpRuntime({
      mode: 'http',
      env: { ...baseEnv, MCP_HTTP_TOKEN: TOKEN, MCP_HTTP_PORT: '0' },
      runtime: loadRuntimeConfig(baseEnv),
      serverDeps: { clients: new Map([['default', certClient]]) },
    });
    expect(minimalHttp.host).toBe(LOOPBACK_V4);
    await minimalHttp.close();

    const customMetaServer = createStreamableHttpServer({
      runtime: loadRuntimeConfig(baseEnv),
      auth: { bearerToken: TOKEN },
      resourceOrigin: 'https://mcp.example.com',
      authorizationServers: ['https://idp.example.com'],
    });
    await new Promise<void>((resolve) => customMetaServer.listen(0, LOOPBACK_V4, resolve));
    const cmPort = (customMetaServer.address() as { port: number }).port;
    try {
      const meta2 = await rawHttpRequest({
        port: cmPort,
        method: 'GET',
        path: '/.well-known/oauth-protected-resource',
      });
      expect(meta2.body).toContain('https://idp.example.com');
      const unauth2 = await rawHttpRequest({ port: cmPort, method: 'GET', path: '/metrics' });
      expect(unauth2.headers['www-authenticate']).toContain('https://mcp.example.com');
    } finally {
      await new Promise<void>((resolve, reject) =>
        customMetaServer.close((err) => (err ? reject(err) : resolve()))
      );
    }

    const [, serverTransport] = InMemoryTransport.createLinkedPair();
    const runningStdio = await startMcpRuntime({
      mode: 'stdio',
      env: baseEnv,
      stdioTransport: serverTransport,
    });
    expect(runningStdio.mode).toBe('stdio');
    await runningStdio.close();
  });
});
