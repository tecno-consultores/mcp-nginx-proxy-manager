// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { execFileSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as https from 'node:https';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import * as tls from 'node:tls';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { fetch as undiciFetch } from 'undici';
import { afterEach, describe, expect, it } from 'vitest';
import { NpmClient } from '../../src/client/npmClient.js';
import { DEFAULT_PROXY_DEFAULTS, type NpmInstanceConfig } from '../../src/config/inventory.js';
import { startMcpRuntime } from '../../src/runtime/bootstrap.js';
import { NpmSecurityError, NpmTransportError } from '../../src/security/errors.js';
import { createPinnedDnsAgent } from '../../src/security/ssrfGuard.js';
import { defaultTlsProbe } from '../../src/services/diagnose.js';
import { evaluateAuditSnapshot } from '../../src/services/securityAudit.js';
import { PACKAGE_VERSION } from '../../src/version.js';
import { FakeNpmServer } from '../fakeNpmServer.js';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const DIST_CLI = path.join(REPO_ROOT, 'dist/cli.js');
const tempDirs: string[] = [];

function makeTempDir(prefix = 'mcp-npm-rw-'): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

interface TestTlsBundle {
  readonly caPath: string;
  readonly rogueCaPath: string;
  readonly leafKeyPem: string;
  readonly leafCertPem: string;
  readonly leafFingerprintSha256: string;
}

function generateTestTlsBundle(dir: string): TestTlsBundle {
  const caKey = path.join(dir, 'ca.key');
  const caCert = path.join(dir, 'ca.crt');
  const rogueKey = path.join(dir, 'rogue.key');
  const rogueCert = path.join(dir, 'rogue.crt');
  const leafKey = path.join(dir, 'leaf.key');
  const leafCsr = path.join(dir, 'leaf.csr');
  const leafCert = path.join(dir, 'leaf.crt');
  const extFile = path.join(dir, 'ext.cnf');

  fs.writeFileSync(
    extFile,
    'subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n'
  );
  execFileSync('openssl', [
    'req',
    '-x509',
    '-newkey',
    'ec',
    '-pkeyopt',
    'ec_paramgen_curve:prime256v1',
    '-nodes',
    '-keyout',
    caKey,
    '-out',
    caCert,
    '-days',
    '10',
    '-subj',
    '/CN=Test-Root-CA',
  ]);
  execFileSync('openssl', [
    'req',
    '-x509',
    '-newkey',
    'ec',
    '-pkeyopt',
    'ec_paramgen_curve:prime256v1',
    '-nodes',
    '-keyout',
    rogueKey,
    '-out',
    rogueCert,
    '-days',
    '10',
    '-subj',
    '/CN=Rogue-CA',
  ]);
  execFileSync('openssl', [
    'req',
    '-newkey',
    'ec',
    '-pkeyopt',
    'ec_paramgen_curve:prime256v1',
    '-nodes',
    '-keyout',
    leafKey,
    '-out',
    leafCsr,
    '-subj',
    '/CN=localhost',
  ]);
  execFileSync('openssl', [
    'x509',
    '-req',
    '-in',
    leafCsr,
    '-CA',
    caCert,
    '-CAkey',
    caKey,
    '-CAcreateserial',
    '-out',
    leafCert,
    '-days',
    '10',
    '-extfile',
    extFile,
  ]);

  const leafCertPem = fs.readFileSync(leafCert, 'utf8');
  const x509 = new crypto.X509Certificate(leafCertPem);
  return {
    caPath: caCert,
    rogueCaPath: rogueCert,
    leafKeyPem: fs.readFileSync(leafKey, 'utf8'),
    leafCertPem,
    leafFingerprintSha256: x509.fingerprint256.replaceAll(':', '').toLowerCase(),
  };
}

async function readIncomingBody(req: http.IncomingMessage): Promise<string | undefined> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array));
  }
  return chunks.length > 0 ? Buffer.concat(chunks).toString('utf8') : undefined;
}

async function startHttpFakeNpmServer(fake: FakeNpmServer): Promise<{
  readonly port: number;
  readonly close: () => Promise<void>;
}> {
  const fakeFetch = fake.createFetch();
  const server = http.createServer((req, res) => {
    void (async () => {
      const body = await readIncomingBody(req);
      const headers: Record<string, string> = {};
      for (const [k, v] of Object.entries(req.headers)) {
        if (typeof v === 'string') {
          headers[k] = v;
        }
      }
      const response = await fakeFetch(`http://127.0.0.1${req.url ?? '/'}`, {
        method: req.method ?? 'GET',
        headers,
        ...(body !== undefined ? { body } : {}),
      });
      res.statusCode = response.status;
      response.headers.forEach((val, key) => res.setHeader(key, val));
      const buf = Buffer.from(await response.arrayBuffer());
      res.end(buf);
    })();
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as net.AddressInfo;
  return {
    port: addr.port,
    close: () =>
      new Promise<void>((resolve, reject) => server.close((e) => (e ? reject(e) : resolve()))),
  };
}

function makeRealInstance(overrides: Partial<NpmInstanceConfig>): NpmInstanceConfig {
  return {
    id: 'real-tls',
    url: 'https://127.0.0.1:443',
    email: 'agent@example.com',
    password: 'correct-secret',
    timeoutMs: 5000,
    allowWrites: true,
    protectedDomains: ['127.0.0.1'],
    proxyDefaults: { ...DEFAULT_PROXY_DEFAULTS },
    ...overrides,
  };
}

describe('REQ-038 & REQ-040: Real-World Offline Integration Suite (Subprocess, TLS TOFU, Sockets, HTTP & Trimodal L13)', () => {
  it('REQ-038 executes real CLI subprocess via .bin symlink (--version, --help, upgrade --dir --json, export-compliance --from-snapshot)', () => {
    const dir = makeTempDir('mcp-npm-bin-');
    const binDir = path.join(dir, '.bin');
    fs.mkdirSync(binDir, { recursive: true });
    const symlinkBin = path.join(binDir, 'mcp-nginx-proxy-manager');
    fs.symlinkSync(DIST_CLI, symlinkBin);

    const ver = execFileSync(symlinkBin, ['--version'], { encoding: 'utf8' }).trim();
    expect(ver).toBe(PACKAGE_VERSION);

    const help = execFileSync(symlinkBin, ['--help'], { encoding: 'utf8' });
    expect(help).toContain('--from-snapshot');

    const skillDir = path.join(dir, 'skills');
    const upgOut = execFileSync(symlinkBin, ['upgrade', '--offline', '--dir', skillDir, '--json'], {
      encoding: 'utf8',
      env: { ...process.env, HOME: dir, NPM_OFFLINE: 'true' },
    });
    const upgJson = JSON.parse(upgOut) as { skills_synced: boolean; status: string };
    expect(upgJson.skills_synced).toBe(true);
    expect(fs.statSync(path.join(skillDir, 'SKILL.md')).mode & 0o777).toBe(0o600);

    const snapPath = path.join(dir, 'snap.json');
    const sarifDir = path.join(dir, 'sarif-out');
    fs.writeFileSync(
      snapPath,
      JSON.stringify({
        version: { major: 2, minor: 17, revision: 1 },
        proxyHosts: [{ id: 1, enabled: true, certificate_id: 0, ssl_forced: false }],
      }),
      { mode: 0o600 }
    );
    const expOut = execFileSync(
      symlinkBin,
      ['export-compliance', '--output-dir', sarifDir, '--from-snapshot', snapPath],
      { encoding: 'utf8' }
    );
    const expJson = JSON.parse(expOut) as { sarifPath: string; findingCount: number };
    expect(expJson.findingCount).toBeGreaterThan(0);
    expect(fs.statSync(expJson.sarifPath).mode & 0o777).toBe(0o600);
  });

  it('REQ-038 runs real StdioClientTransport subprocess against dist/cli.js serve --stdio and shuts down cleanly', async () => {
    const fake = new FakeNpmServer();
    const npmSrv = await startHttpFakeNpmServer(fake);
    const transport = new StdioClientTransport({
      command: process.execPath,
      args: [DIST_CLI, 'serve', '--stdio'],
      env: {
        ...process.env,
        NPM_URL: `http://127.0.0.1:${npmSrv.port}`,
        NPM_EMAIL: 'agent@example.com',
        NPM_PASSWORD: 'correct-secret',
        NPM_OFFLINE: 'true',
      },
      stderr: 'pipe',
    });
    const client = new Client({ name: 'real-stdio-it', version: '1.2.0' });
    try {
      await client.connect(transport);
      const listed = await client.listTools();
      expect(listed.tools).toHaveLength(24);
      const health = await client.callTool({ name: 'npm_get_instance_health', arguments: {} });
      expect((health.structuredContent as { ok: boolean }).ok).toBe(true);
    } finally {
      await client.close();
      await npmSrv.close();
    }
  });

  it('REQ-031 & REQ-040 enforces real HTTPS custom CA and pre-HTTP-byte SHA-256 TOFU pinning on local https.createServer', async () => {
    const dir = makeTempDir('mcp-npm-tls-');
    const bundle = generateTestTlsBundle(dir);
    const fake = new FakeNpmServer();
    const fakeFetch = fake.createFetch();
    let httpsRequestsReceived = 0;

    const srv = https.createServer(
      { key: bundle.leafKeyPem, cert: bundle.leafCertPem },
      (req, res) => {
        void (async () => {
          httpsRequestsReceived += 1;
          const body = await readIncomingBody(req);
          const headers: Record<string, string> = {};
          for (const [k, v] of Object.entries(req.headers)) {
            if (typeof v === 'string') headers[k] = v;
          }
          const response = await fakeFetch(`https://127.0.0.1${req.url ?? '/'}`, {
            method: req.method ?? 'GET',
            headers,
            ...(body !== undefined ? { body } : {}),
          });
          res.statusCode = response.status;
          response.headers.forEach((val, key) => res.setHeader(key, val));
          res.end(Buffer.from(await response.arrayBuffer()));
        })();
      }
    );
    await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', resolve));
    const port = (srv.address() as net.AddressInfo).port;
    const url = `https://127.0.0.1:${port}`;

    try {
      // 1. Custom CA succeeds
      const caClient = new NpmClient(makeRealInstance({ url, tlsCaFile: bundle.caPath }));
      try {
        expect(await caClient.getVersion()).toEqual({ major: 2, minor: 17, revision: 1 });
      } finally {
        await caClient.close();
      }

      // 2. Wrong CA rejected
      const rogueClient = new NpmClient(makeRealInstance({ url, tlsCaFile: bundle.rogueCaPath }));
      try {
        await expect(rogueClient.getVersion()).rejects.toThrow(NpmTransportError);
      } finally {
        await rogueClient.close();
      }

      // 3. Matching SHA-256 TOFU pin (no CA) succeeds
      const pinOkClient = new NpmClient(
        makeRealInstance({ url, tlsFingerprintSha256: bundle.leafFingerprintSha256 })
      );
      try {
        expect(await pinOkClient.getVersion()).toEqual({ major: 2, minor: 17, revision: 1 });
      } finally {
        await pinOkClient.close();
      }

      // 4. Mismatched SHA-256 TOFU pin REJECTED BEFORE ANY HTTP BYTES REACH SERVER!
      const beforeMismatch = httpsRequestsReceived;
      const pinBadClient = new NpmClient(
        makeRealInstance({ url, tlsFingerprintSha256: '00'.repeat(32) })
      );
      try {
        await expect(pinBadClient.getVersion()).rejects.toThrow(NpmSecurityError);
        expect(httpsRequestsReceived).toBe(beforeMismatch);
      } finally {
        await pinBadClient.close();
      }

      // 5. CA + TOFU combo: valid CA + wrong pin rejected; valid CA + valid pin succeeds
      const comboBad = new NpmClient(
        makeRealInstance({ url, tlsCaFile: bundle.caPath, tlsFingerprintSha256: 'ff'.repeat(32) })
      );
      try {
        await expect(comboBad.getVersion()).rejects.toThrow(NpmSecurityError);
      } finally {
        await comboBad.close();
      }
      const comboOk = new NpmClient(
        makeRealInstance({
          url,
          tlsCaFile: bundle.caPath,
          tlsFingerprintSha256: bundle.leafFingerprintSha256,
        })
      );
      try {
        expect(await comboOk.getVersion()).toEqual({ major: 2, minor: 17, revision: 1 });
      } finally {
        await comboOk.close();
      }
    } finally {
      await new Promise<void>((resolve, reject) => srv.close((e) => (e ? reject(e) : resolve())));
    }
  });

  it('REQ-030 & REQ-038 probes real tls.createServer and terminates quickly on real TCP blackhole timeout', async () => {
    const dir = makeTempDir('mcp-npm-probe-');
    const bundle = generateTestTlsBundle(dir);

    const tlsSrv = tls.createServer({ key: bundle.leafKeyPem, cert: bundle.leafCertPem }, (s) => {
      s.end();
    });
    await new Promise<void>((resolve) => tlsSrv.listen(0, '127.0.0.1', resolve));
    const tlsPort = (tlsSrv.address() as net.AddressInfo).port;

    const bhSockets = new Set<net.Socket>();
    const blackhole = net.createServer((sock) => {
      bhSockets.add(sock);
      sock.once('close', () => bhSockets.delete(sock));
      // Intentionally accept TCP connection and never respond to TLS ClientHello
    });
    await new Promise<void>((resolve) => blackhole.listen(0, '127.0.0.1', resolve));
    const bhPort = (blackhole.address() as net.AddressInfo).port;

    try {
      const liveProbe = await defaultTlsProbe('127.0.0.1', 'localhost', tlsPort, 2000);
      expect(liveProbe.authorized).toBe(false);
      expect(liveProbe.error).toMatch(/self-signed|unable to verify/i);

      const t0 = Date.now();
      const timedOut = await defaultTlsProbe('127.0.0.1', 'localhost', bhPort, 250);
      const elapsed = Date.now() - t0;
      expect(timedOut.authorized).toBe(false);
      expect(timedOut.error).toMatch(/timed out/i);
      expect(elapsed).toBeLessThan(2000);
    } finally {
      for (const s of bhSockets) {
        s.destroy();
      }
      await new Promise<void>((resolve) => tlsSrv.close(() => resolve()));
      await new Promise<void>((resolve) => blackhole.close(() => resolve()));
    }
  });

  it('REQ-030 & REQ-038 triggers real AbortSignal.timeout on slow HTTP server and routes createPinnedDnsAgent strictly to pinned IP', async () => {
    const slowSrv = http.createServer((req, res) => {
      if (req.url === '/ping') {
        res.statusCode = 200;
        res.end('pong-pinned');
        return;
      }
      setTimeout(() => {
        if (!res.writableEnded) {
          res.statusCode = 200;
          res.end('{}');
        }
      }, 1500);
    });
    await new Promise<void>((resolve) => slowSrv.listen(0, '127.0.0.1', resolve));
    const port = (slowSrv.address() as net.AddressInfo).port;

    const pinnedAgent = createPinnedDnsAgent([{ address: '127.0.0.1', family: 4 }]);
    const slowClient = new NpmClient(
      makeRealInstance({ url: `http://127.0.0.1:${port}`, timeoutMs: 250 })
    );
    try {
      const pinnedRes = await undiciFetch(`http://pinned-ssrf-test.invalid:${port}/ping`, {
        dispatcher: pinnedAgent,
      });
      expect(pinnedRes.status).toBe(200);
      expect(await pinnedRes.text()).toBe('pong-pinned');

      await expect(slowClient.get('/nginx/proxy-hosts')).rejects.toThrow(NpmTransportError);
      expect(slowClient.circuitBreaker.getConsecutiveFailures()).toBe(1);
    } finally {
      await pinnedAgent.close();
      await slowClient.close();
      await new Promise<void>((resolve) => slowSrv.close(() => resolve()));
    }
  });

  it('REQ-034 & REQ-038 runs multi-request StreamableHTTPClientTransport (plan->apply, concurrent PUT mutex, live /metrics cert gauge)', async () => {
    const fake = new FakeNpmServer();
    const npmSrv = await startHttpFakeNpmServer(fake);
    const token = 'h'.repeat(40);
    const running = await startMcpRuntime({
      mode: 'http',
      portOverride: 0,
      env: {
        NPM_URL: `http://127.0.0.1:${npmSrv.port}`,
        NPM_EMAIL: 'agent@example.com',
        NPM_PASSWORD: 'correct-secret',
        NPM_OFFLINE: 'true',
        NPM_ALLOW_WRITES: 'true',
        NPM_APPROVAL_MODE: 'code-only',
        NPM_PLAN_SIGNING_SECRET: 'p'.repeat(40),
        MCP_HTTP_TOKEN: token,
        MCP_HTTP_STATIC_ROLE: 'admin',
        MCP_HTTP_STATIC_PROFILE: 'full',
      },
    });
    const baseUrl = `http://${running.host}:${running.port}`;
    const transport = new StreamableHTTPClientTransport(new URL(`${baseUrl}/mcp`), {
      requestInit: { headers: { Authorization: `Bearer ${token}` } },
    });
    const client = new Client({ name: 'real-http-it', version: '1.2.0' });

    try {
      await client.connect(transport);
      // Concurrent PUT updates share ResourceUpdateMutex across HTTP requests
      const [u1, u2] = await Promise.all([
        client.callTool({
          name: 'npm_update_proxy_host',
          arguments: { id: 1, updates: { caching_enabled: true } },
        }),
        client.callTool({
          name: 'npm_update_proxy_host',
          arguments: { id: 1, updates: { forward_port: 8888 } },
        }),
      ]);
      expect((u1.structuredContent as { ok: boolean }).ok).toBe(true);
      expect((u2.structuredContent as { ok: boolean }).ok).toBe(true);
      const after = await client.callTool({ name: 'npm_get_proxy_host', arguments: { id: 1 } });
      const host = (after.structuredContent as { data: { proxy_host: Record<string, unknown> } })
        .data.proxy_host;
      expect(host.caching_enabled).toBe(true);
      expect(host.forward_port).toBe(8888);

      // Multi-request Hybrid Safe Mode plan -> apply across separate stateless HTTP calls
      const planRes = await client.callTool({
        name: 'npm_plan_destructive_change',
        arguments: { action: 'disable', resource_path: '/nginx/proxy-hosts', target_id: 1 },
      });
      const plan = (
        planRes.structuredContent as { data: { plan: { planId: string; approvalCode: string } } }
      ).data.plan;
      const applyRes = await client.callTool({
        name: 'npm_apply_planned_change',
        arguments: { plan_id: plan.planId, approval_code: plan.approvalCode },
      });
      expect((applyRes.structuredContent as { data: { applied: boolean } }).data.applied).toBe(
        true
      );

      // Live /metrics cert gauge populated lazily from real NPM server
      const metricsRes = await fetch(`${baseUrl}/metrics`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      expect(metricsRes.status).toBe(200);
      const metricsText = await metricsRes.text();
      expect(metricsText).toContain('npm_certificate_expiry_timestamp_seconds');
      expect(metricsText).toContain('app.example.com');
    } finally {
      await client.close();
      await running.close();
      await npmSrv.close();
    }
  });

  it('REQ-038 validates Trimodal L13 audit fixtures (Virgin empty, Nominal hardened, Degraded insecure)', () => {
    const nowMs = Date.parse('2026-12-22T00:00:00.000Z');
    const virgin = evaluateAuditSnapshot({
      instanceId: 'virgin',
      version: { major: 2, minor: 17, revision: 1 },
      proxyHosts: [],
      redirectionHosts: [],
      deadHosts: [],
      streams: [],
      certificates: [],
      accessLists: [],
      settings: [{ id: 'default-site', value: '404' }],
      nowMs,
    });
    expect(virgin.totalChecks).toBe(21);
    expect(virgin.failedChecks).toBe(0);

    const nominal = evaluateAuditSnapshot({
      instanceId: 'nominal',
      version: { major: 2, minor: 17, revision: 1 },
      proxyHosts: [
        {
          id: 1,
          enabled: true,
          certificate_id: 1,
          ssl_forced: true,
          hsts_enabled: true,
          http2_support: true,
          block_exploits: true,
          access_list_id: 1,
          caching_enabled: false,
          advanced_config: '',
        },
      ],
      redirectionHosts: [
        { id: 1, enabled: true, certificate_id: 1, ssl_forced: true, block_exploits: true },
      ],
      deadHosts: [{ id: 1, enabled: true, certificate_id: 1 }],
      streams: [{ id: 1, enabled: true, certificate_id: 1 }],
      certificates: [{ id: 1, expires_on: '2027-06-01T00:00:00.000Z' }],
      accessLists: [
        {
          id: 1,
          pass_auth: false,
          items: [{ username: 'ops' }],
          clients: [{ address: '10.0.0.0/8', directive: 'allow' }],
        },
      ],
      settings: [{ id: 'default-site', value: '404' }],
      nowMs,
    });
    expect(nominal.totalChecks).toBe(21);
    expect(nominal.failedChecks).toBe(0);

    const degraded = evaluateAuditSnapshot({
      instanceId: 'degraded',
      version: { major: 2, minor: 11, revision: 3 },
      proxyHosts: [{ id: 1, enabled: true, certificate_id: 0, ssl_forced: false }],
      redirectionHosts: [],
      deadHosts: [],
      streams: [],
      certificates: [{ id: 1, expires_on: '2025-01-01T00:00:00.000Z' }],
      accessLists: [{ id: 1, clients: [{ address: 'all', directive: 'allow' }] }],
      settings: [{ id: 'default-site', value: 'congratulations' }],
      nowMs,
    });
    expect(degraded.summary.CRITICAL).toBeGreaterThanOrEqual(1);
    expect(degraded.results.find((c) => c.id === 'NPM-SEC-021')?.status).toBe('FAIL');
  });
});
