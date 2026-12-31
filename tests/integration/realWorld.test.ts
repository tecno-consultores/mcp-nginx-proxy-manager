// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { execFileSync, spawn } from 'node:child_process';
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
import { Agent, fetch as undiciFetch } from 'undici';
import { afterEach, describe, expect, it } from 'vitest';
import { InstanceCircuitBreaker } from '../../src/client/circuitBreaker.js';
import { NpmClient } from '../../src/client/npmClient.js';
import { DEFAULT_PROXY_DEFAULTS, type NpmInstanceConfig } from '../../src/config/inventory.js';
import { startMcpRuntime } from '../../src/runtime/bootstrap.js';
import { NpmSecurityError, NpmTransportError } from '../../src/security/errors.js';
import { OidcJwksVerifier } from '../../src/security/oidcJwks.js';
import { createPinnedDnsAgent } from '../../src/security/ssrfGuard.js';
import { defaultTlsProbe, verifyTlsDeployment } from '../../src/services/diagnose.js';
import { runFleetBatchAudit } from '../../src/services/fleetBatch.js';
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

async function proxyToFakeFetch(
  fakeFetch: typeof fetch,
  scheme: 'http' | 'https',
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
  const response = await fakeFetch(`${scheme}://127.0.0.1${req.url ?? '/'}`, {
    method: req.method ?? 'GET',
    headers,
    ...(body !== undefined ? { body } : {}),
  });
  res.statusCode = response.status;
  response.headers.forEach((val, key) => res.setHeader(key, val));
  res.end(Buffer.from(await response.arrayBuffer()));
}

function handleAsyncServerError(res: http.ServerResponse): void {
  if (!res.writableEnded) {
    res.statusCode = 500;
    res.end();
  }
}

async function startHttpFakeNpmServer(fake: FakeNpmServer): Promise<{
  readonly port: number;
  readonly close: () => Promise<void>;
}> {
  const fakeFetch = fake.createFetch();
  const server = http.createServer((req, res) => {
    void proxyToFakeFetch(fakeFetch, 'http', req, res).catch(() => handleAsyncServerError(res));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as net.AddressInfo;
  return {
    port: addr.port,
    close: () =>
      new Promise<void>((resolve, reject) => server.close((e) => (e ? reject(e) : resolve()))),
  };
}

function runStdioSigtermExitCheck(npmPort: number): Promise<{
  readonly code: number | null;
  readonly signal: NodeJS.Signals | null;
}> {
  const child = spawn(process.execPath, [DIST_CLI, 'serve', '--stdio'], {
    env: {
      ...process.env,
      NPM_URL: `http://127.0.0.1:${npmPort}`,
      NPM_EMAIL: 'agent@example.com',
      NPM_PASSWORD: 'correct-secret',
      NPM_OFFLINE: 'true',
    },
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  return new Promise((resolve, reject) => {
    let stdoutBuf = '';
    let signaled = false;
    const killTimeout = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error('Timed out waiting for SIGTERM graceful exit'));
    }, 5000);
    killTimeout.unref();
    child.stdout.on('data', (chunk: Buffer) => {
      stdoutBuf += chunk.toString('utf8');
      if (!signaled && stdoutBuf.includes('"id":1')) {
        signaled = true;
        const sigTimer = setTimeout(() => child.kill('SIGTERM'), 25);
        sigTimer.unref();
      }
    });
    child.once('error', (err) => {
      clearTimeout(killTimeout);
      reject(err);
    });
    child.once('exit', (code, signal) => {
      clearTimeout(killTimeout);
      resolve({ code, signal });
    });
    child.stdin.write(
      `${JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-03-26',
          capabilities: {},
          clientInfo: { name: 'sigterm-test', version: '1.0.0' },
        },
      })}\n`
    );
  });
}

async function startToggleableFlakyNpmServer(fake: FakeNpmServer): Promise<{
  readonly port: number;
  readonly setFailMode: (fail: boolean) => void;
  readonly close: () => Promise<void>;
}> {
  let failMode = true;
  const fakeFetch = fake.createFetch();
  const server = http.createServer((req, res) => {
    if (failMode) {
      res.statusCode = 503;
      res.end(JSON.stringify({ error: { message: 'upstream overloaded' } }));
      return;
    }
    void proxyToFakeFetch(fakeFetch, 'http', req, res).catch(() => handleAsyncServerError(res));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as net.AddressInfo).port;
  return {
    port,
    setFailMode: (fail: boolean) => {
      failMode = fail;
    },
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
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

describe('REQ-025, REQ-030..REQ-032, REQ-037..REQ-038 & REQ-040: Real-World Offline Integration Suite (Subprocess, TLS TOFU, Sockets, HTTP & Trimodal L13)', () => {
  it('REQ-025, REQ-030 & REQ-040 executes real CLI subprocess via .bin symlink (--version, --help, upgrade --dir --json, export-compliance --from-snapshot)', () => {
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

  it('REQ-025, REQ-030 & REQ-040 runs real StdioClientTransport subprocess against dist/cli.js serve --stdio and shuts down cleanly', async () => {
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
      expect(listed.tools).toHaveLength(25);
      const health = await client.callTool({ name: 'npm_get_instance_health', arguments: {} });
      expect((health.structuredContent as { ok: boolean }).ok).toBe(true);
    } finally {
      await client.close();
      await npmSrv.close();
    }

    // Real OS SIGTERM on spawned dist/cli.js serve --stdio must exit cleanly with code 0
    const exitResult = await runStdioSigtermExitCheck(npmSrv.port);
    expect(exitResult.code).toBe(0);
    expect(exitResult.signal).toBeNull();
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
        httpsRequestsReceived += 1;
        void proxyToFakeFetch(fakeFetch, 'https', req, res).catch(() =>
          handleAsyncServerError(res)
        );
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

  it('REQ-037 & REQ-040 probes real tls.createServer and terminates quickly on real TCP blackhole timeout', async () => {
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

    const earlyCloseSockets = new Set<net.Socket>();
    const earlyCloseSrv = net.createServer((sock) => {
      earlyCloseSockets.add(sock);
      sock.once('close', () => earlyCloseSockets.delete(sock));
      sock.resume();
      sock.end();
    });
    await new Promise<void>((resolve) => earlyCloseSrv.listen(0, '127.0.0.1', resolve));
    const earlyClosePort = (earlyCloseSrv.address() as net.AddressInfo).port;

    const fake = new FakeNpmServer();
    const pinnedClient = new NpmClient(
      makeRealInstance({ url: 'http://127.0.0.1:81', allowWrites: false }),
      { fetchFn: fake.createFetch() }
    );

    try {
      const liveProbe = await defaultTlsProbe('127.0.0.1', 'localhost', tlsPort, 2000);
      expect(liveProbe.authorized).toBe(false);
      expect(liveProbe.error).toMatch(/self-signed|unable to verify/i);

      const defaultOptsProbe = await defaultTlsProbe('127.0.0.1', 'localhost', tlsPort, {});
      expect(defaultOptsProbe.authorized).toBe(false);

      // R2-PB-03: verifyTlsDeployment pins DNS lookup records into tls.connect (no DNS rebinding TOCTOU)
      const pinnedRes = await verifyTlsDeployment(pinnedClient, {
        certificateId: 1,
        domain: 'app.example.com',
        probeHost: 'pinned-rebind-test.invalid',
        port: tlsPort,
        timeoutMs: 2000,
        dnsLookupFn: async () => [{ address: '127.0.0.1', family: 4 }],
      });
      expect(pinnedRes.status).toBe('tls_connection_failed');
      expect(String(pinnedRes.detail)).toMatch(/self-signed|unable to verify/i);

      // Early TCP close before TLS handshake settles immediately without hanging until timeout
      const tClose = Date.now();
      const closedProbe = await defaultTlsProbe('127.0.0.1', 'localhost', earlyClosePort, 2000);
      expect(closedProbe.authorized).toBe(false);
      expect(closedProbe.error).toBeTruthy();
      expect(Date.now() - tClose).toBeLessThan(1500);

      const t0 = Date.now();
      const timedOut = await defaultTlsProbe('127.0.0.1', 'localhost', bhPort, 250);
      const elapsed = Date.now() - t0;
      expect(timedOut.authorized).toBe(false);
      expect(timedOut.error).toMatch(/timed out/i);
      expect(elapsed).toBeLessThan(2000);
    } finally {
      await pinnedClient.close();
      for (const s of bhSockets) {
        s.destroy();
      }
      for (const s of earlyCloseSockets) {
        s.destroy();
      }
      await new Promise<void>((resolve) => tlsSrv.close(() => resolve()));
      await new Promise<void>((resolve) => blackhole.close(() => resolve()));
      await new Promise<void>((resolve) => earlyCloseSrv.close(() => resolve()));
    }
  });

  it('REQ-037 & REQ-040 triggers real AbortSignal.timeout on slow HTTP server and routes createPinnedDnsAgent strictly to pinned IP', async () => {
    const slowSrv = http.createServer((req, res) => {
      if (req.url === '/ping') {
        res.statusCode = 200;
        res.end('pong-pinned');
        return;
      }
      const timer = setTimeout(() => {
        if (!res.writableEnded) {
          res.statusCode = 200;
          res.end('{}');
        }
      }, 1500);
      timer.unref();
      req.on('close', () => clearTimeout(timer));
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

  it('REQ-032 & REQ-040 runs multi-request StreamableHTTPClientTransport (plan->apply, concurrent PUT mutex, live /metrics cert gauge)', async () => {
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

      // JSON-RPC batch request over live Streamable HTTP server executes both calls
      const batchRes = await fetch(`${baseUrl}/mcp`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
        },
        body: JSON.stringify([
          {
            jsonrpc: '2.0',
            id: 501,
            method: 'tools/call',
            params: { name: 'npm_list_instances', arguments: {} },
          },
          {
            jsonrpc: '2.0',
            id: 502,
            method: 'tools/call',
            params: { name: 'npm_get_hosts_report', arguments: {} },
          },
        ]),
      });
      expect(batchRes.status).toBe(200);
      const batchText = await batchRes.text();
      expect(batchText).toContain('"id":501');
      expect(batchText).toContain('"id":502');
    } finally {
      await client.close();
      await running.close();
      await npmSrv.close();
    }

    // Real HTTP circuit-breaker open -> half-open -> closed recovery against local server
    let clock = 10_000;
    const flakySrv = await startToggleableFlakyNpmServer(new FakeNpmServer());
    const breaker = new InstanceCircuitBreaker({
      failureThreshold: 3,
      resetTimeoutMs: 5_000,
      now: () => clock,
    });
    const cbClient = new NpmClient(
      makeRealInstance({ url: `http://127.0.0.1:${flakySrv.port}`, timeoutMs: 2000 }),
      { circuitBreaker: breaker, now: () => clock }
    );
    try {
      for (let i = 0; i < 3; i += 1) {
        await expect(cbClient.getVersion()).rejects.toThrow();
      }
      expect(breaker.getState()).toBe('OPEN');
      await expect(cbClient.getVersion()).rejects.toThrow(/Circuit breaker OPEN/);

      flakySrv.setFailMode(false);
      clock += 6_000;
      expect(breaker.getState()).toBe('HALF_OPEN');
      expect(await cbClient.getVersion()).toEqual({ major: 2, minor: 17, revision: 1 });
      expect(breaker.getState()).toBe('CLOSED');
    } finally {
      await cbClient.close();
      await flakySrv.close();
    }
  });

  it('REQ-030, REQ-038 & REQ-040 validates Trimodal L13 audit fixtures (Virgin empty, Nominal hardened, Degraded insecure) directly and via CLI export-compliance --from-snapshot', () => {
    const nowMs = Date.parse('2026-12-22T00:00:00.000Z');
    const virginFixture = {
      version: { major: 2, minor: 17, revision: 1 },
      proxyHosts: [],
      redirectionHosts: [],
      deadHosts: [],
      streams: [],
      certificates: [],
      accessLists: [],
      settings: [{ id: 'default-site', value: '404' }],
    };
    const nominalFixture = {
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
      certificates: [{ id: 1, expires_on: '2099-06-01T00:00:00.000Z' }],
      accessLists: [
        {
          id: 1,
          pass_auth: false,
          items: [{ username: 'ops' }],
          clients: [{ address: '10.0.0.0/8', directive: 'allow' }],
        },
      ],
      settings: [{ id: 'default-site', value: '404' }],
    };
    const degradedFixture = {
      version: { major: 2, minor: 11, revision: 3 },
      proxyHosts: [{ id: 1, enabled: true, certificate_id: 0, ssl_forced: false }],
      redirectionHosts: [],
      deadHosts: [],
      streams: [],
      certificates: [{ id: 1, expires_on: '2025-01-01T00:00:00.000Z' }],
      accessLists: [{ id: 1, clients: [{ address: 'all', directive: 'allow' }] }],
      settings: [{ id: 'default-site', value: 'congratulations' }],
    };

    const virgin = evaluateAuditSnapshot({ instanceId: 'virgin', ...virginFixture, nowMs });
    expect(virgin.totalChecks).toBe(21);
    expect(virgin.failedChecks).toBe(0);

    const nominal = evaluateAuditSnapshot({ instanceId: 'nominal', ...nominalFixture, nowMs });
    expect(nominal.totalChecks).toBe(21);
    expect(nominal.failedChecks).toBe(0);

    const degraded = evaluateAuditSnapshot({ instanceId: 'degraded', ...degradedFixture, nowMs });
    expect(degraded.summary.CRITICAL).toBeGreaterThanOrEqual(1);
    expect(degraded.results.find((c) => c.id === 'NPM-SEC-021')?.status).toBe('FAIL');

    // Run all 3 Trimodal L13 fixtures through real CLI export-compliance --from-snapshot
    const trimodalDir = makeTempDir('mcp-npm-l13-');
    const sarifOutDir = path.join(trimodalDir, 'sarif');
    for (const [name, fixture, expectZero] of [
      ['virgin', virginFixture, true],
      ['nominal', nominalFixture, true],
      ['degraded', degradedFixture, false],
    ] as const) {
      const snapFile = path.join(trimodalDir, `${name}.json`);
      fs.writeFileSync(snapFile, JSON.stringify(fixture), { mode: 0o600 });
      const raw = execFileSync(
        process.execPath,
        [
          DIST_CLI,
          'export-compliance',
          '--output-dir',
          sarifOutDir,
          '--from-snapshot',
          snapFile,
          '--instance',
          name,
        ],
        { encoding: 'utf8' }
      );
      const parsed = JSON.parse(raw) as { sarifPath: string; findingCount: number };
      expect(fs.statSync(parsed.sarifPath).mode & 0o777).toBe(0o600);
      const sarifDoc = JSON.parse(fs.readFileSync(parsed.sarifPath, 'utf8')) as {
        runs: Array<{ results: Array<{ ruleId: string; level: string }> }>;
      };
      if (expectZero) {
        expect(parsed.findingCount).toBe(0);
        expect(sarifDoc.runs[0]!.results).toHaveLength(0);
      } else {
        expect(parsed.findingCount).toBeGreaterThan(0);
        expect(sarifDoc.runs[0]!.results.some((r) => r.ruleId === 'NPM-SEC-021')).toBe(true);
      }
    }
  });

  it('REQ-042, REQ-044 & REQ-046 verifies loopback HTTPS JWKS rotation and concurrent multi-instance batch timeout budgets', async () => {
    const dir = makeTempDir('mcp-npm-v130-');
    const tlsBundle = generateTestTlsBundle(dir);
    const k1 = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const k2 = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const toJwk = (pub: crypto.KeyObject, kid: string): Record<string, unknown> => ({
      ...(pub.export({ format: 'jwk' }) as Record<string, unknown>),
      kid,
      use: 'sig',
      alg: 'ES256',
    });
    const signToken = (priv: crypto.KeyObject, kid: string, sub: string): string => {
      const hdr = Buffer.from(JSON.stringify({ alg: 'ES256', typ: 'JWT', kid })).toString(
        'base64url'
      );
      const pl = Buffer.from(
        JSON.stringify({
          iss: 'https://127.0.0.1',
          aud: 'mcp-npm',
          sub,
          mcp_role: 'secops',
          scope: 'npm:read npm:audit',
          exp: Math.floor(Date.now() / 1000) + 300,
        })
      ).toString('base64url');
      const sig = crypto
        .sign('sha256', Buffer.from(`${hdr}.${pl}`), { key: priv, dsaEncoding: 'ieee-p1363' })
        .toString('base64url');
      return `${hdr}.${pl}.${sig}`;
    };

    let activeKeys = [toJwk(k1.publicKey, 'rw-k1')];
    const jwksSrv = https.createServer(
      { key: tlsBundle.leafKeyPem, cert: tlsBundle.leafCertPem },
      (_req, res) => {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ keys: activeKeys }));
      }
    );
    await new Promise<void>((resolve) => jwksSrv.listen(0, '127.0.0.1', resolve));
    const jwksPort = (jwksSrv.address() as net.AddressInfo).port;
    const caDispatcher = new Agent({ connect: { ca: fs.readFileSync(tlsBundle.caPath) } });

    const fastSrv = await startHttpFakeNpmServer(new FakeNpmServer());
    const slowSrv = http.createServer((_req, res) => {
      const t = setTimeout(() => {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ status: 'OK' }));
      }, 1_500);
      t.unref();
    });
    await new Promise<void>((resolve) => slowSrv.listen(0, '127.0.0.1', resolve));
    const slowPort = (slowSrv.address() as net.AddressInfo).port;

    const fastClient = new NpmClient(
      makeRealInstance({ id: 'fast-node', url: `http://127.0.0.1:${fastSrv.port}` })
    );
    const slowClient = new NpmClient(
      makeRealInstance({ id: 'slow-node', url: `http://127.0.0.1:${slowPort}` })
    );

    try {
      const verifier = new OidcJwksVerifier({
        jwksUrl: `https://127.0.0.1:${jwksPort}/.well-known/jwks.json`,
        allowedHosts: ['127.0.0.1'],
        expectedAlg: 'ES256',
        issuer: 'https://127.0.0.1',
        audience: 'mcp-npm',
        allowNonStandardPort: true,
        allowLoopbackForTest: true,
        fetchFn: (url, init) => undiciFetch(url, { ...init, dispatcher: caDispatcher }),
      });

      const first = await verifier.verifyToken(signToken(k1.privateKey, 'rw-k1', 'alice'));
      expect(first?.principalId).toBe('alice');

      activeKeys = [toJwk(k2.publicKey, 'rw-k2')];
      const rotated = await verifier.verifyToken(signToken(k2.privateKey, 'rw-k2', 'bob'));
      expect(rotated?.principalId).toBe('bob');

      const batch = await runFleetBatchAudit([fastClient, slowClient], {
        mode: 'health',
        concurrency: 2,
        perInstanceTimeoutMs: 500,
      });
      expect(batch.total).toBe(2);
      expect(batch.succeeded).toBe(1);
      expect(batch.timedOut).toBe(1);
      expect(batch.results.find((r) => r.instanceId === 'fast-node')?.status).toBe('OK');
      expect(batch.results.find((r) => r.instanceId === 'slow-node')?.status).toBe('TIMEOUT');
    } finally {
      await Promise.all([
        fastClient.close(),
        slowClient.close(),
        caDispatcher.close(),
        fastSrv.close(),
        new Promise<void>((resolve) => jwksSrv.close(() => resolve())),
        new Promise<void>((resolve) => slowSrv.close(() => resolve())),
      ]);
    }
  });
});
