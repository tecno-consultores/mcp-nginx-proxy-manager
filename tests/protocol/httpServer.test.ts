// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as net from 'node:net';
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
  type AuditSinkFn,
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

function signTestJwt(
  alg: 'ES256' | 'RS256',
  payload: Record<string, unknown>,
  privateKey: crypto.KeyObject
): string {
  const headerSeg = Buffer.from(JSON.stringify({ alg, typ: 'JWT' })).toString('base64url');
  const payloadSeg = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const signingInput = `${headerSeg}.${payloadSeg}`;
  const sig =
    alg === 'ES256'
      ? crypto.sign('sha256', Buffer.from(signingInput), {
          key: privateKey,
          dsaEncoding: 'ieee-p1363',
        })
      : crypto.sign('sha256', Buffer.from(signingInput), privateKey);
  return `${signingInput}.${sig.toString('base64url')}`;
}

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
    expect(normalizeHostHeader('[::1]evil.com')).toBe('');
    expect(normalizeHostHeader('[::1]:abc')).toBe('');
    expect(normalizeHostHeader('[::1]:70000')).toBe('');
    expect(normalizeHostHeader('[::1]:0')).toBe('');
    expect(normalizeHostHeader('[notipv6]')).toBe('');
    expect(normalizeHostHeader('localhost:abc:def')).toBe('');
    expect(normalizeHostHeader('localhost:abc')).toBe('');
    expect(normalizeHostHeader('localhost:70000')).toBe('');
    expect(normalizeHostHeader(':3000')).toBe('');
    expect(normalizeHostHeader('local host')).toBe('');
    expect(normalizeHostHeader('localhost]')).toBe('');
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
      const metaJson = JSON.parse(meta.body) as { resource: string; scopes_supported: string[] };
      expect(metaJson.resource).toBe(`http://${LOOPBACK_V4}:${port}/mcp`);
      expect(metaJson.scopes_supported).toContain('npm:mutate');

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
      const emptyBodyRes = await rawHttpRequest({
        port,
        method: 'POST',
        path: '/mcp',
        headers: mcpHeaders,
        body: '',
      });
      expect(emptyBodyRes.status).toBe(400);
      expect(emptyBodyRes.body).toContain('-32700');

      const nullParamsRes = await rawHttpRequest({
        port,
        method: 'POST',
        path: '/mcp',
        headers: mcpHeaders,
        body: JSON.stringify({ jsonrpc: '2.0', id: 10, method: 'tools/call', params: null }),
      });
      expect(nullParamsRes.status).toBe(400);
      expect(nullParamsRes.body).toContain('-32700');

      const badToolNameRes = await rawHttpRequest({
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
      });
      expect(badToolNameRes.status).toBe(200);
      expect(badToolNameRes.body).toContain('-32603');
      expect(badToolNameRes.body).toContain('invalid_type');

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

      const nullBodyRes = await rawHttpRequest({
        port,
        method: 'POST',
        path: '/mcp',
        headers: mcpHeaders,
        body: 'null',
      });
      expect(nullBodyRes.status).toBe(400);
      expect(nullBodyRes.body).toContain('-32700');

      // Empty JSON-RPC batch [] is rejected with HTTP 400 EMPTY_BATCH
      const emptyBatchRes = await rawHttpRequest({
        port,
        method: 'POST',
        path: '/mcp',
        headers: mcpHeaders,
        body: '[]',
      });
      expect(emptyBatchRes.status).toBe(400);
      expect(JSON.parse(emptyBatchRes.body)).toEqual({
        error: 'EMPTY_BATCH',
        message: 'JSON-RPC batch array must not be empty.',
      });

      // Allowed 2-call read JSON-RPC batch succeeds and returns both tool results
      const allowedBatchRes = await rawHttpRequest({
        port,
        method: 'POST',
        path: '/mcp',
        headers: mcpHeaders,
        body: JSON.stringify([
          {
            jsonrpc: '2.0',
            id: 101,
            method: 'tools/call',
            params: { name: 'npm_list_instances', arguments: {} },
          },
          {
            jsonrpc: '2.0',
            id: 102,
            method: 'tools/call',
            params: { name: 'npm_get_hosts_report', arguments: {} },
          },
        ]),
      });
      expect(allowedBatchRes.status).toBe(200);
      expect(allowedBatchRes.body).toContain('npm.protected.local');
      expect(allowedBatchRes.body).toContain('"proxy":2');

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
    } finally {
      await runningHttp.close();
    }
    expect(fs.existsSync(auditPath)).toBe(true);
    expect(fs.readFileSync(auditPath, 'utf8')).toContain('/metrics');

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
      const meta2Json = JSON.parse(meta2.body) as {
        resource: string;
        authorization_servers: string[];
      };
      expect(meta2Json.resource).toBe('https://mcp.example.com/mcp');
      expect(meta2Json.authorization_servers).toEqual(['https://idp.example.com']);
      const unauth2 = await rawHttpRequest({ port: cmPort, method: 'GET', path: '/metrics' });
      expect(unauth2.headers['www-authenticate']).toContain(
        'https://mcp.example.com/.well-known/oauth-protected-resource'
      );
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

  it('REQ-021..REQ-023 & REQ-033..REQ-034 verifies ES256/RS256 JWTs, viewer/secops mutate refusal, pre-auth 429, atomic mixed-batch quota & resilient auditSink flush', async () => {
    const fake = new FakeNpmServer();
    const runtime = loadRuntimeConfig({
      NPM_URL: 'http://npm.protected.local:81',
      NPM_EMAIL: 'agent@example.com',
      NPM_PASSWORD: 'correct-secret',
      NPM_OFFLINE: 'true',
      NPM_ALLOW_WRITES: 'true',
    });
    const nowSec = Math.floor(Date.now() / 1000);

    // 1. Real signed ES256 JWT (secops) -> 200 on /metrics, 200 on read /mcp, REFUSED RBAC_MUTATE_DENIED on mutate /mcp
    const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const ecAudits: HttpAuditRecord[] = [];
    const ecServer = createStreamableHttpServer({
      runtime,
      auth: {
        preloadedJwtPublicKeyObj: ec.publicKey,
        jwtAlg: 'ES256',
        jwtIssuer: 'https://idp.example.com',
        jwtAudience: 'mcp-npm',
        defaultToolsetProfile: 'full',
      },
      serverDeps: { clientDeps: { fetchFn: fake.createFetch() } },
      auditSink: (r) => ecAudits.push(r),
    });
    await new Promise<void>((resolve) => ecServer.listen(0, LOOPBACK_V4, resolve));
    const ecPort = (ecServer.address() as { port: number }).port;
    try {
      const es256Secops = signTestJwt(
        'ES256',
        {
          iss: 'https://idp.example.com',
          aud: 'mcp-npm',
          sub: 'secops-es256',
          mcp_role: 'secops',
          mcp_profile: 'full',
          scope: 'npm:read npm:audit',
          exp: nowSec + 300,
        },
        ec.privateKey
      );
      const mRes = await rawHttpRequest({
        port: ecPort,
        method: 'GET',
        path: '/metrics',
        headers: { Authorization: `Bearer ${es256Secops}` },
      });
      expect(mRes.status).toBe(200);

      const mcpRead = await rawHttpRequest({
        port: ecPort,
        method: 'POST',
        path: '/mcp',
        headers: {
          Authorization: `Bearer ${es256Secops}`,
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: { name: 'npm_list_instances', arguments: {} },
        }),
      });
      expect(mcpRead.status).toBe(200);
      expect(ecAudits.some((r) => r.principalId === 'secops-es256')).toBe(true);

      const secopsMutate = await rawHttpRequest({
        port: ecPort,
        method: 'POST',
        path: '/mcp',
        headers: {
          Authorization: `Bearer ${es256Secops}`,
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/call',
          params: {
            name: 'npm_create_proxy_host',
            arguments: {
              domain_names: ['es256-refused.example.com'],
              forward_scheme: 'http',
              forward_host: '10.0.0.8',
              forward_port: 8080,
            },
          },
        }),
      });
      expect(secopsMutate.status).toBe(200);
      expect(secopsMutate.body).toContain('RBAC_MUTATE_DENIED');
    } finally {
      await new Promise<void>((resolve, reject) =>
        ecServer.close((err) => (err ? reject(err) : resolve()))
      );
    }

    // 2. Real signed RS256 JWT (admin) on /metrics + /mcp AND viewer static bearer mutate refusal
    const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const rsaServer = createStreamableHttpServer({
      runtime,
      auth: {
        bearerToken: TOKEN,
        defaultRole: 'viewer',
        defaultToolsetProfile: 'full',
        preloadedJwtPublicKeyObj: rsa.publicKey,
        jwtAlg: 'RS256',
        jwtIssuer: 'https://idp.example.com',
        jwtAudience: 'mcp-npm',
      },
      serverDeps: { clientDeps: { fetchFn: fake.createFetch() } },
    });
    await new Promise<void>((resolve) => rsaServer.listen(0, LOOPBACK_V4, resolve));
    const rsaPort = (rsaServer.address() as { port: number }).port;
    try {
      const rs256Admin = signTestJwt(
        'RS256',
        {
          iss: 'https://idp.example.com',
          aud: 'mcp-npm',
          sub: 'admin-rs256',
          mcp_role: 'admin',
          mcp_profile: 'full',
          scope: 'npm:read npm:audit npm:mutate',
          exp: nowSec + 300,
        },
        rsa.privateKey
      );
      expect(
        (
          await rawHttpRequest({
            port: rsaPort,
            method: 'GET',
            path: '/metrics',
            headers: { Authorization: `Bearer ${rs256Admin}` },
          })
        ).status
      ).toBe(200);

      const adminCreate = await rawHttpRequest({
        port: rsaPort,
        method: 'POST',
        path: '/mcp',
        headers: {
          Authorization: `Bearer ${rs256Admin}`,
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: {
            name: 'npm_create_proxy_host',
            arguments: {
              domain_names: ['rs256-ok.example.com'],
              forward_scheme: 'http',
              forward_host: '10.0.0.8',
              forward_port: 8080,
            },
          },
        }),
      });
      expect(adminCreate.status).toBe(200);
      expect(adminCreate.body).toContain('rs256-ok.example.com');

      const viewerMutate = await rawHttpRequest({
        port: rsaPort,
        method: 'POST',
        path: '/mcp',
        headers: {
          Authorization: `Bearer ${TOKEN}`,
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/call',
          params: {
            name: 'npm_create_proxy_host',
            arguments: {
              domain_names: ['viewer-denied.example.com'],
              forward_scheme: 'http',
              forward_host: '10.0.0.8',
              forward_port: 8080,
            },
          },
        }),
      });
      expect(viewerMutate.status).toBe(200);
      expect(viewerMutate.body).toContain('RBAC_MUTATE_DENIED');
    } finally {
      await new Promise<void>((resolve, reject) =>
        rsaServer.close((err) => (err ? reject(err) : resolve()))
      );
    }

    // 3. Pre-auth rate limit on /mcp (missing & invalid Authorization hit 429 cleanly without starving valid principal)
    const preAuthServer = createStreamableHttpServer({
      runtime,
      auth: { bearerToken: TOKEN, defaultRole: 'admin', defaultToolsetProfile: 'full' },
      serverDeps: { clientDeps: { fetchFn: fake.createFetch() } },
      rateLimiter: new HttpSlidingWindowRateLimiter({
        maxReadsPerMinute: 2,
        maxMutationsPerMinute: 2,
      }),
    });
    await new Promise<void>((resolve) => preAuthServer.listen(0, LOOPBACK_V4, resolve));
    const prePort = (preAuthServer.address() as { port: number }).port;
    try {
      expect((await rawHttpRequest({ port: prePort, method: 'POST', path: '/mcp' })).status).toBe(
        401
      );
      expect(
        (
          await rawHttpRequest({
            port: prePort,
            method: 'POST',
            path: '/mcp',
            headers: { Authorization: 'Bearer wrong-token' },
          })
        ).status
      ).toBe(401);
      const thirdUnauth = await rawHttpRequest({ port: prePort, method: 'POST', path: '/mcp' });
      expect(thirdUnauth.status).toBe(429);
      expect(thirdUnauth.headers['retry-after']).toBe('60');
      // Valid authenticated principal is NOT starved by unauthenticated brute force
      const validReq = await rawHttpRequest({
        port: prePort,
        method: 'POST',
        path: '/mcp',
        headers: {
          Authorization: `Bearer ${TOKEN}`,
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: { name: 'npm_list_instances', arguments: {} },
        }),
      });
      expect(validReq.status).toBe(200);
    } finally {
      await new Promise<void>((resolve, reject) =>
        preAuthServer.close((err) => (err ? reject(err) : resolve()))
      );
    }

    // 4. Atomic mixed-batch rate limiting via allowDual: rejected mixed batch does NOT consume mutation quota
    const atomicServer = createStreamableHttpServer({
      runtime,
      auth: { bearerToken: TOKEN, defaultRole: 'admin', defaultToolsetProfile: 'full' },
      serverDeps: { clientDeps: { fetchFn: fake.createFetch() } },
      rateLimiter: new HttpSlidingWindowRateLimiter({
        maxReadsPerMinute: 1,
        maxMutationsPerMinute: 1,
      }),
    });
    await new Promise<void>((resolve) => atomicServer.listen(0, LOOPBACK_V4, resolve));
    const atomicPort = (atomicServer.address() as { port: number }).port;
    const atomicHeaders = {
      Authorization: `Bearer ${TOKEN}`,
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
    };
    try {
      const mixedOverRead = await rawHttpRequest({
        port: atomicPort,
        method: 'POST',
        path: '/mcp',
        headers: atomicHeaders,
        body: JSON.stringify([
          {
            jsonrpc: '2.0',
            id: 1,
            method: 'tools/call',
            params: { name: 'npm_list_instances', arguments: {} },
          },
          {
            jsonrpc: '2.0',
            id: 2,
            method: 'tools/call',
            params: { name: 'npm_get_hosts_report', arguments: {} },
          },
          {
            jsonrpc: '2.0',
            id: 3,
            method: 'tools/call',
            params: {
              name: 'npm_create_proxy_host',
              arguments: {
                domain_names: ['atomic-mix.example.com'],
                forward_scheme: 'http',
                forward_host: '10.0.0.8',
                forward_port: 8080,
                dry_run: true,
              },
            },
          },
        ]),
      });
      expect(mixedOverRead.status).toBe(429);

      // Mutation bucket is STILL intact (1 remaining) -> single mutation succeeds!
      const intactMut = await rawHttpRequest({
        port: atomicPort,
        method: 'POST',
        path: '/mcp',
        headers: atomicHeaders,
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 4,
          method: 'tools/call',
          params: {
            name: 'npm_create_proxy_host',
            arguments: {
              domain_names: ['atomic-intact.example.com'],
              forward_scheme: 'http',
              forward_host: '10.0.0.8',
              forward_port: 8080,
              dry_run: true,
            },
          },
        }),
      });
      expect(intactMut.status).toBe(200);
      expect(intactMut.body).toContain('DRY_RUN');
    } finally {
      await new Promise<void>((resolve, reject) =>
        atomicServer.close((err) => (err ? reject(err) : resolve()))
      );
    }

    // Symmetric check: rejected over-mutation mixed batch does NOT consume read quota
    const atomicServer2 = createStreamableHttpServer({
      runtime,
      auth: { bearerToken: TOKEN, defaultRole: 'admin', defaultToolsetProfile: 'full' },
      serverDeps: { clientDeps: { fetchFn: fake.createFetch() } },
      rateLimiter: new HttpSlidingWindowRateLimiter({
        maxReadsPerMinute: 1,
        maxMutationsPerMinute: 1,
      }),
    });
    await new Promise<void>((resolve) => atomicServer2.listen(0, LOOPBACK_V4, resolve));
    const atomicPort2 = (atomicServer2.address() as { port: number }).port;
    try {
      const mixedOverMut = await rawHttpRequest({
        port: atomicPort2,
        method: 'POST',
        path: '/mcp',
        headers: atomicHeaders,
        body: JSON.stringify([
          {
            jsonrpc: '2.0',
            id: 1,
            method: 'tools/call',
            params: { name: 'npm_list_instances', arguments: {} },
          },
          {
            jsonrpc: '2.0',
            id: 2,
            method: 'tools/call',
            params: {
              name: 'npm_create_proxy_host',
              arguments: {
                domain_names: ['m1.example.com'],
                forward_scheme: 'http',
                forward_host: '10.0.0.8',
                forward_port: 8080,
                dry_run: true,
              },
            },
          },
          {
            jsonrpc: '2.0',
            id: 3,
            method: 'tools/call',
            params: {
              name: 'npm_create_proxy_host',
              arguments: {
                domain_names: ['m2.example.com'],
                forward_scheme: 'http',
                forward_host: '10.0.0.8',
                forward_port: 8080,
                dry_run: true,
              },
            },
          },
        ]),
      });
      expect(mixedOverMut.status).toBe(429);

      const intactRead = await rawHttpRequest({
        port: atomicPort2,
        method: 'POST',
        path: '/mcp',
        headers: atomicHeaders,
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 4,
          method: 'tools/call',
          params: { name: 'npm_list_instances', arguments: {} },
        }),
      });
      expect(intactRead.status).toBe(200);
      expect(intactRead.body).toContain('npm.protected.local');
    } finally {
      await new Promise<void>((resolve, reject) =>
        atomicServer2.close((err) => (err ? reject(err) : resolve()))
      );
    }

    // 5. Throwing auditSink + failing flush() never crash the HTTP server and log redacted errors
    const sinkLogs: string[] = [];
    let flushCalled = 0;
    const throwingSink: AuditSinkFn = Object.assign(
      () => {
        throw new Error('disk full Bearer secret-token-abcdef1234567890');
      },
      {
        flush: async () => {
          flushCalled += 1;
          throw new Error('flush failed Bearer secret-token-abcdef1234567890');
        },
      }
    );
    const resilientServer = createStreamableHttpServer({
      runtime,
      auth: { bearerToken: TOKEN },
      auditSink: throwingSink,
      errorLogger: (m) => sinkLogs.push(m),
    });
    await new Promise<void>((resolve) => resilientServer.listen(0, LOOPBACK_V4, resolve));
    const resPort = (resilientServer.address() as { port: number }).port;
    try {
      const h1 = await rawHttpRequest({ port: resPort, method: 'GET', path: '/healthz' });
      expect(h1.status).toBe(200);
      const h2 = await rawHttpRequest({ port: resPort, method: 'GET', path: '/healthz' });
      expect(h2.status).toBe(200);
    } finally {
      await new Promise<void>((resolve, reject) =>
        resilientServer.close((err) => (err ? reject(err) : resolve()))
      );
    }
    expect(flushCalled).toBe(1);
    expect(sinkLogs.some((m) => m.includes('audit sink error'))).toBe(true);
    expect(sinkLogs.some((m) => m.includes('audit flush error'))).toBe(true);
    expect(sinkLogs.join('\n')).not.toContain('secret-token-abcdef1234567890');
  });

  it('R2-PB-04..06 enforces non-POST /mcp & malformed-body rate limits, batch audit aggregation, Host/resourceOrigin normalization, aborted body & planner nowMs', async () => {
    const fake = new FakeNpmServer();
    const runtime = loadRuntimeConfig({
      NPM_URL: 'http://npm.protected.local:81',
      NPM_EMAIL: 'agent@example.com',
      NPM_PASSWORD: 'correct-secret',
      NPM_OFFLINE: 'true',
      NPM_ALLOW_WRITES: 'true',
      NPM_APPROVAL_MODE: 'code-only',
    });

    // 1. Symmetric allowedHosts (bare IPv6 ::1 + port-suffixed host) & resourceOrigin /mcp/ normalization
    const hostNormServer = createStreamableHttpServer({
      runtime,
      auth: { bearerToken: TOKEN, defaultRole: 'admin', defaultToolsetProfile: 'full' },
      allowedHosts: ['::1', 'LOCALHOST:8080'],
      resourceOrigin: 'https://mcp.example.com/mcp/',
    });
    await new Promise<void>((resolve) => hostNormServer.listen(0, LOOPBACK_V4, resolve));
    const hnPort = (hostNormServer.address() as { port: number }).port;
    try {
      expect(
        (
          await rawHttpRequest({
            port: hnPort,
            method: 'GET',
            path: '/healthz',
            headers: { Host: '[::1]:3000' },
          })
        ).status
      ).toBe(200);
      expect(
        (
          await rawHttpRequest({
            port: hnPort,
            method: 'GET',
            path: '/healthz',
            headers: { Host: 'localhost:3000' },
          })
        ).status
      ).toBe(200);
      expect(
        (
          await rawHttpRequest({
            port: hnPort,
            method: 'GET',
            path: '/healthz',
            headers: { Host: '[::1]evil.com' },
          })
        ).status
      ).toBe(403);
      expect(
        (
          await rawHttpRequest({
            port: hnPort,
            method: 'GET',
            path: '/healthz',
            headers: { Host: 'localhost:abc:def' },
          })
        ).status
      ).toBe(403);

      const metaNorm = await rawHttpRequest({
        port: hnPort,
        method: 'GET',
        path: '/.well-known/oauth-protected-resource',
        headers: { Host: 'localhost:3000' },
      });
      expect((JSON.parse(metaNorm.body) as { resource: string }).resource).toBe(
        'https://mcp.example.com/mcp'
      );
      const unauthNorm = await rawHttpRequest({
        port: hnPort,
        method: 'GET',
        path: '/metrics',
        headers: { Host: 'localhost:3000' },
      });
      expect(unauthNorm.headers['www-authenticate']).toContain(
        'https://mcp.example.com/.well-known/oauth-protected-resource'
      );
    } finally {
      await new Promise<void>((resolve, reject) =>
        hostNormServer.close((err) => (err ? reject(err) : resolve()))
      );
    }

    // 2. Non-POST /mcp 405 floods are IP rate-limited AND authenticated malformed/413 floods charge principal read quota
    const floodServer = createStreamableHttpServer({
      runtime,
      auth: { bearerToken: TOKEN, defaultRole: 'admin', defaultToolsetProfile: 'full' },
      serverDeps: { clientDeps: { fetchFn: fake.createFetch() } },
      rateLimiter: new HttpSlidingWindowRateLimiter({
        maxReadsPerMinute: 2,
        maxMutationsPerMinute: 1,
      }),
    });
    await new Promise<void>((resolve) => floodServer.listen(0, LOOPBACK_V4, resolve));
    const fPort = (floodServer.address() as { port: number }).port;
    try {
      // Non-POST /mcp hits IP limiter (limit 2 -> 405, 405, 429)
      expect((await rawHttpRequest({ port: fPort, method: 'GET', path: '/mcp' })).status).toBe(405);
      expect((await rawHttpRequest({ port: fPort, method: 'DELETE', path: '/mcp' })).status).toBe(
        405
      );
      const flood405 = await rawHttpRequest({ port: fPort, method: 'GET', path: '/mcp' });
      expect(flood405.status).toBe(429);
      expect(flood405.headers['retry-after']).toBe('60');

      // Authenticated malformed/1 MiB floods charge principal read quota (limit 2 -> 415, 400, 429, 429+close)
      expect(
        (
          await rawHttpRequest({
            port: fPort,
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
            port: fPort,
            method: 'POST',
            path: '/mcp',
            headers: { Authorization: `Bearer ${TOKEN}`, 'Content-Type': 'application/json' },
            body: '{bad',
          })
        ).status
      ).toBe(400);
      expect(
        (
          await rawHttpRequest({
            port: fPort,
            method: 'POST',
            path: '/mcp',
            headers: { Authorization: `Bearer ${TOKEN}`, 'Content-Type': 'application/json' },
            body: '{bad-again',
          })
        ).status
      ).toBe(429);
      const oversizedAfterLimit = await rawHttpRequest({
        port: fPort,
        method: 'POST',
        path: '/mcp',
        headers: { Authorization: `Bearer ${TOKEN}`, 'Content-Type': 'application/json' },
        body: 'x'.repeat(1_048_600),
      });
      expect(oversizedAfterLimit.status).toBe(429);

      // R2-PB-06: npm_test_http_challenge charges mutation bucket (limit 1 -> 200, then 429)
      const testHttpBody = JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { name: 'npm_test_http_challenge', arguments: { domains: ['app.example.com'] } },
      });
      const mcpHeaders = {
        Authorization: `Bearer ${TOKEN}`,
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
      };
      expect(
        (
          await rawHttpRequest({
            port: fPort,
            method: 'POST',
            path: '/mcp',
            headers: mcpHeaders,
            body: testHttpBody,
          })
        ).status
      ).toBe(200);
      expect(
        (
          await rawHttpRequest({
            port: fPort,
            method: 'POST',
            path: '/mcp',
            headers: mcpHeaders,
            body: testHttpBody,
          })
        ).status
      ).toBe(429);
    } finally {
      await new Promise<void>((resolve, reject) =>
        floodServer.close((err) => (err ? reject(err) : resolve()))
      );
    }

    // 3. Batch audit aggregation + aborted stream handling + planner nowMs clock wiring
    let clock = 1_000_000;
    const batchAudits: HttpAuditRecord[] = [];
    const batchErrors: string[] = [];
    const clockServer = createStreamableHttpServer({
      runtime,
      auth: { bearerToken: TOKEN, defaultRole: 'admin', defaultToolsetProfile: 'full' },
      serverDeps: {
        clientDeps: { fetchFn: fake.createFetch() },
        nowMs: () => clock,
      },
      auditSink: (r) => batchAudits.push(r),
      errorLogger: (m) => batchErrors.push(m),
    });
    await new Promise<void>((resolve) => clockServer.listen(0, LOOPBACK_V4, resolve));
    const cPort = (clockServer.address() as { port: number }).port;
    const mcpHeaders = {
      Authorization: `Bearer ${TOKEN}`,
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
    };
    try {
      const multiBatch = await rawHttpRequest({
        port: cPort,
        method: 'POST',
        path: '/mcp',
        headers: mcpHeaders,
        body: JSON.stringify([
          {
            jsonrpc: '2.0',
            id: 1,
            method: 'tools/call',
            params: { name: 'npm_list_instances', arguments: {} },
          },
          {
            jsonrpc: '2.0',
            id: 2,
            method: 'tools/call',
            params: {
              name: 'npm_enable_host',
              arguments: { family: 'proxy-hosts', id: 1, dry_run: true },
            },
          },
          {
            jsonrpc: '2.0',
            id: 3,
            method: 'tools/call',
            params: {
              name: 'npm_plan_destructive_change',
              arguments: { action: 'disable', resource_path: '/nginx/proxy-hosts', target_id: 1 },
            },
          },
          {
            jsonrpc: '2.0',
            id: 4,
            method: 'tools/call',
            params: { name: 'npm_get_proxy_host', arguments: { id: 2 } },
          },
        ]),
      });
      expect(multiBatch.status).toBe(200);
      const batchRecord = batchAudits.find((r) => r.tool?.includes('npm_enable_host'));
      expect(batchRecord?.tool).toBe(
        'npm_list_instances,npm_enable_host,npm_plan_destructive_change,npm_get_proxy_host'
      );
      expect(batchRecord?.resource).toBe('proxy-hosts,/nginx/proxy-hosts');
      expect(batchRecord?.targetId).toBe('1,2');

      // Advance injected clock > 300s -> plan from batch expires inside shared HybridSafeModePlanner!
      const planIdMatch = /plan_[0-9a-f]{16}/.exec(multiBatch.body);
      const codeMatch = /"approvalCode"\s*:\s*"([0-9A-F]{8})"/.exec(multiBatch.body);
      expect(planIdMatch).not.toBeNull();
      expect(codeMatch).not.toBeNull();
      clock += 301_000;
      const expiredApply = await rawHttpRequest({
        port: cPort,
        method: 'POST',
        path: '/mcp',
        headers: mcpHeaders,
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 5,
          method: 'tools/call',
          params: {
            name: 'npm_apply_planned_change',
            arguments: { plan_id: planIdMatch![0], approval_code: codeMatch![1] },
          },
        }),
      });
      expect(expiredApply.status).toBe(200);
      expect(expiredApply.body).toContain('PLAN_NOT_FOUND');

      // Aborted/truncated body stream resolves cleanly without hanging or leaking raw stream errors
      await new Promise<void>((resolve) => {
        const sock = net.connect({ host: LOOPBACK_V4, port: cPort }, () => {
          sock.write(
            [
              'POST /mcp HTTP/1.1',
              `Host: ${LOOPBACK_V4}:${cPort}`,
              `Authorization: Bearer ${TOKEN}`,
              'Content-Type: application/json',
              'Content-Length: 500',
              '',
              '{"partial":true',
            ].join('\r\n')
          );
          setTimeout(() => {
            sock.destroy();
          }, 20);
        });
        sock.once('close', () => resolve());
        sock.once('error', () => resolve());
      });
      // Subsequent request succeeds immediately, confirming server stayed healthy with zero unhandled errors
      const afterAbort = await rawHttpRequest({ port: cPort, method: 'GET', path: '/healthz' });
      expect(afterAbort.status).toBe(200);
      expect(batchErrors).toEqual([]);
    } finally {
      await new Promise<void>((resolve, reject) =>
        clockServer.close((err) => (err ? reject(err) : resolve()))
      );
    }
  });
});
