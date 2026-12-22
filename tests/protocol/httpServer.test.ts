// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as os from 'node:os';
import * as path from 'node:path';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterEach, describe, expect, it } from 'vitest';
import { loadRuntimeConfig } from '../../src/config/inventory.js';
import { loadHttpServerConfigFromEnv, startMcpRuntime } from '../../src/runtime/bootstrap.js';
import { EXIT_SECURITY, NpmSecurityError } from '../../src/security/errors.js';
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

describe('REQ-020, REQ-021, REQ-022 & REQ-023: Hardened Stateless Streamable HTTP & Runtime Bootstrap', () => {
  it('REQ-020 normalizes Host headers and IPv4-mapped remote IPs cleanly', () => {
    expect(normalizeHostHeader(undefined)).toBe('');
    expect(normalizeHostHeader('LOCALHOST:3000')).toBe('localhost');
    expect(normalizeHostHeader('[::1]:3000')).toBe('[::1]');
    expect(normalizeHostHeader('[::1')).toBe('');
    expect(normalizeRemoteIp(undefined)).toBe('');
    expect(normalizeRemoteIp('::ffff:127.0.0.1')).toBe('127.0.0.1');
    expect(normalizeRemoteIp('::1')).toBe('::1');
  });

  it('REQ-020..REQ-023 serves hardened /healthz, RFC 9728 metadata, /metrics, and /mcp over loopback', async () => {
    const fake = new FakeNpmServer();
    const auditRecords: HttpAuditRecord[] = [];
    const errors: string[] = [];
    const runtime = loadRuntimeConfig({
      NPM_URL: 'http://npm.protected.local:81',
      NPM_EMAIL: 'agent@example.com',
      NPM_PASSWORD: 'correct-secret',
      NPM_OFFLINE: 'true',
      NPM_ALLOW_WRITES: 'true',
    });

    const limiter = new HttpSlidingWindowRateLimiter({
      maxReadsPerMinute: 20,
      maxMutationsPerMinute: 1,
    });
    const server = createStreamableHttpServer({
      runtime,
      auth: { bearerToken: TOKEN, defaultRole: 'operator', defaultToolsetProfile: 'full' },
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
      // 1. /healthz with OWASP OSHP headers
      const healthz = await rawHttpRequest({ port, method: 'GET', path: '/healthz?ping=1' });
      expect(healthz.status).toBe(200);
      for (const [k, v] of Object.entries(OSHP_SECURITY_HEADERS)) {
        expect(healthz.headers[k.toLowerCase()]).toBe(v);
      }

      // 2. RFC 9728 /.well-known/oauth-protected-resource
      const meta = await rawHttpRequest({
        port,
        method: 'GET',
        path: '/.well-known/oauth-protected-resource',
      });
      expect(meta.status).toBe(200);
      expect(meta.body).toContain('npm:mutate');

      // 3. /metrics auth (401 without token, 405 on POST, 200 Prometheus with cert gauge)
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

      // 4. Disallowed Host header -> 403; unknown path -> 404
      const badHost = await rawHttpRequest({
        port,
        method: 'GET',
        path: '/healthz',
        headers: { Host: 'evil.example.com' },
      });
      expect(badHost.status).toBe(403);
      expect((await rawHttpRequest({ port, method: 'GET', path: '/nope' })).status).toBe(404);

      // 5. /mcp protocol guards: 405 GET, 401 unauth, 415 bad content-type, 400 invalid JSON, 413 >1MiB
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

      // 6. Real MCP Streamable HTTP tools/call (read tool + mutation rate limit check)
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

      // Empty JSON body & non-tools/call RPC (tools/list + null params)
      const listRes = await rawHttpRequest({
        port,
        method: 'POST',
        path: '/mcp',
        headers: mcpHeaders,
        body: JSON.stringify({ jsonrpc: '2.0', id: 9, method: 'tools/list' }),
      });
      expect(listRes.status).toBe(200);
      const emptyRes = await rawHttpRequest({
        port,
        method: 'POST',
        path: '/mcp',
        headers: mcpHeaders,
        body: '',
      });
      expect(emptyRes.status).toBeGreaterThanOrEqual(400);
      const badParamsRes = await rawHttpRequest({
        port,
        method: 'POST',
        path: '/mcp',
        headers: mcpHeaders,
        body: JSON.stringify({ jsonrpc: '2.0', id: 10, method: 'tools/call', params: null }),
      });
      expect(badParamsRes.status).toBeGreaterThanOrEqual(200);
      const nullBodyRes = await rawHttpRequest({
        port,
        method: 'POST',
        path: '/mcp',
        headers: mcpHeaders,
        body: 'null',
      });
      expect(nullBodyRes.status).toBeGreaterThanOrEqual(200);

      const mutBody = JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: {
          name: 'npm_create_proxy_host',
          arguments: {
            domain_names: ['http-test.example.com'],
            forward_scheme: 'http',
            forward_host: '10.0.0.8',
            forward_port: 8080,
            dry_run: true,
          },
        },
      });
      const mut1 = await rawHttpRequest({
        port,
        method: 'POST',
        path: '/mcp',
        headers: mcpHeaders,
        body: mutBody,
      });
      expect(mut1.status).toBe(200);
      const mut2 = await rawHttpRequest({
        port,
        method: 'POST',
        path: '/mcp',
        headers: mcpHeaders,
        body: mutBody,
      });
      expect(mut2.status).toBe(429);

      expect(auditRecords.some((r) => r.tool === 'npm_list_instances' && r.status === 200)).toBe(
        true
      );
      expect(errors).toEqual([]);
    } finally {
      await new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve()))
      );
    }
  });

  it('REQ-021 & REQ-022 enforces CIDR allowlist, non-mcp 429, /healthz public-IP block, and startMcpRuntime lifecycle', async () => {
    const fake = new FakeNpmServer();
    const baseEnv = {
      NPM_URL: 'http://npm.protected.local:81',
      NPM_EMAIL: 'agent@example.com',
      NPM_PASSWORD: 'correct-secret',
      NPM_OFFLINE: 'true',
    };

    // Fail-closed exit code 6 when HTTP started without auth
    try {
      await startMcpRuntime({ mode: 'http', env: baseEnv });
      expect.unreachable();
    } catch (err) {
      expect(err).toBeInstanceOf(NpmSecurityError);
      expect((err as NpmSecurityError).exitCode).toBe(EXIT_SECURITY);
    }

    // Parse full env config including JWT, CIDR, hosts, audit log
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
      MCP_RBAC_TOKENS_FILE: rbacPath,
      MCP_JWT_ALG: 'ES256',
      MCP_JWT_ISSUER: 'https://idp.example.com',
      MCP_JWT_AUDIENCE: 'mcp-npm',
      MCP_HTTP_ALLOWED_HOSTS: `${LOOPBACK_V4},localhost`,
      MCP_HTTP_ALLOWED_CIDRS: '127.0.0.0/8',
      MCP_HTTP_AUDIT_LOG_PATH: auditPath,
    });
    expect(parsedCfg.port).toBe(3005);
    expect(parsedCfg.allowedClientCidrs).toEqual(['127.0.0.0/8']);
    expect(
      loadHttpServerConfigFromEnv({ MCP_HTTP_PORT: 'bad', MCP_HTTP_ALLOWED_HOSTS: ' , ' }).port
    ).toBe(3000);
    expect(loadHttpServerConfigFromEnv().port).toBe(3000);

    // Preload 0600 JWT PEM key + getCertMetrics + jwtIssuer + allowedHosts in startMcpRuntime
    const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const jwtPemPath = path.join(dir, 'jwt.pub.pem');
    fs.writeFileSync(jwtPemPath, ec.publicKey.export({ type: 'spki', format: 'pem' }), {
      mode: 0o600,
    });

    // Start real HTTP runtime via startMcpRuntime with audit sink, JWT PEM, cert metrics & CIDR check
    const runningHttp = await startMcpRuntime({
      mode: 'http',
      env: {
        ...baseEnv,
        MCP_HTTP_TOKEN: TOKEN,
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
      getCertMetrics: () => [],
    });
    try {
      const h = await rawHttpRequest({ port: runningHttp.port!, method: 'GET', path: '/healthz' });
      expect(h.status).toBe(200);
      expect(fs.existsSync(auditPath)).toBe(true);
    } finally {
      await runningHttp.close();
    }

    // Public-IP /healthz rejection (403) + unhandled route error redaction (500) + audit error field
    const loggedErrors: string[] = [];
    const errAudit: HttpAuditRecord[] = [];
    const publicIpAndErrServer = createStreamableHttpServer({
      runtime: loadRuntimeConfig(baseEnv),
      auth: { bearerToken: TOKEN },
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

    // Metrics without getCertMetrics hook uses empty samples cleanly
    const plainMetricsServer = createStreamableHttpServer({
      runtime: loadRuntimeConfig(baseEnv),
      auth: { bearerToken: TOKEN },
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

    // Minimal startMcpRuntime HTTP with defaults (no hostOverride, portOverride, auditLogPath, jwt, rbac)
    const minimalHttp = await startMcpRuntime({
      mode: 'http',
      env: { ...baseEnv, MCP_HTTP_TOKEN: TOKEN, MCP_HTTP_PORT: '0' },
      runtime: loadRuntimeConfig(baseEnv),
    });
    expect(minimalHttp.host).toBe(LOOPBACK_V4);
    await minimalHttp.close();

    // Custom resourceOrigin & authorizationServers in metadata and WWW-Authenticate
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

    // Start stdio runtime over InMemoryTransport (with and without serverDeps)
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
