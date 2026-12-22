// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { NpmClient } from '../../src/client/npmClient.js';
import { loadRuntimeConfig } from '../../src/config/inventory.js';
import { NpmSecurityError, NpmValidationError } from '../../src/security/errors.js';
import {
  canonicalizeNpmSnapshot,
  diffNpmConfig,
  saveGoldenSnapshot0600,
} from '../../src/services/configDiff.js';
import { checkNpmCves, isVersionLessThan } from '../../src/services/cveMatcher.js';
import {
  auditExpiringCertificates,
  createProxyHostWithLetsEncrypt,
  domainMatchesList,
  findHostByDomain,
  verifyTlsDeployment,
} from '../../src/services/diagnose.js';
import { buildSarif210Report, exportComplianceSarif0600 } from '../../src/services/sarifExport.js';
import { evaluateAuditSnapshot, runNpmSecurityAudit } from '../../src/services/securityAudit.js';
import { FakeNpmServer } from '../fakeNpmServer.js';

const tempDirs: string[] = [];
const PUBLIC_DNS = async () => [{ address: '104.21.10.5' }];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-npm-secops-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

function makeClient(fake: FakeNpmServer, extraEnv: Record<string, string> = {}) {
  const runtime = loadRuntimeConfig({
    NPM_URL: 'http://npm.protected.local:81',
    NPM_EMAIL: 'agent@example.com',
    NPM_PASSWORD: 'correct-secret',
    ...extraEnv,
  });
  return {
    runtime,
    client: new NpmClient(runtime.instances.get('default')!, { fetchFn: fake.createFetch() }),
  };
}

describe("REQ-015: SRE Diagnostics & One-Shot Let's Encrypt Workflow", () => {
  it('REQ-015 performs cross-resource domain lookup and expiring certificate audit with used_by', async () => {
    expect(domainMatchesList('a.sub.example.com', ['*.sub.example.com'])).toBe(true);
    expect(domainMatchesList('deep.a.sub.example.com', ['*.sub.example.com'], false)).toBe(false);
    expect(domainMatchesList('deep.a.sub.example.com', ['*.sub.example.com'], true)).toBe(true);

    const fake = new FakeNpmServer();
    fake.proxyHosts.set(50, { id: 50, domain_names: ['nocert.example.com'], certificate_id: 0 });
    fake.proxyHosts.set(51, { id: 51 });
    fake.certificates.set(50, { id: 50, provider: 'other' });
    const { client } = makeClient(fake);
    const lookup = await findHostByDomain(client, 'app.example.com');
    expect((lookup.proxy_hosts as unknown[]).length).toBe(1);
    expect((lookup.certificates as unknown[]).length).toBe(1);
    const lookupNoCert = await findHostByDomain(client, 'nocert.example.com');
    expect(
      ((lookupNoCert.proxy_hosts as Record<string, unknown>[])[0] as any).certificate
    ).toBeNull();

    const nowMs = Date.parse('2026-12-22T00:00:00.000Z');
    const expiring = await auditExpiringCertificates(client, 30, nowMs);
    expect(expiring).toHaveLength(1);
    expect(expiring[0]!.days_left).toBe(8);
    expect((expiring[0]!.used_by as unknown[]).length).toBe(4);
    await expect(auditExpiringCertificates(client, 0, nowMs)).rejects.toThrow(NpmValidationError);
    await expect(auditExpiringCertificates(client, 4000, nowMs)).rejects.toThrow(
      NpmValidationError
    );
  });

  it('REQ-015 verifies live TLS deployment against configured cert expiry across all outcomes', async () => {
    const fake = new FakeNpmServer();
    const { client } = makeClient(fake);
    const base = { certificateId: 1, domain: 'app.example.com', probeHost: '10.0.0.1' };

    expect(
      (
        await verifyTlsDeployment(client, {
          ...base,
          probeFn: async () => ({ authorized: true, validTo: '2026-12-30T00:00:00.000Z' }),
        })
      ).status
    ).toBe('expiry_matches');
    expect(
      (
        await verifyTlsDeployment(client, {
          ...base,
          probeFn: async () => ({ authorized: true, validTo: '2026-12-25T00:00:00.000Z' }),
        })
      ).status
    ).toBe('served_expires_earlier');
    expect(
      (
        await verifyTlsDeployment(client, {
          ...base,
          probeFn: async () => ({ authorized: true, validTo: '2027-01-10T00:00:00.000Z' }),
        })
      ).status
    ).toBe('served_expires_later');
    expect(
      (
        await verifyTlsDeployment(client, {
          ...base,
          probeFn: async () => ({ authorized: false, error: 'ECONNREFUSED' }),
        })
      ).status
    ).toBe('tls_connection_failed');
    expect(
      (
        await verifyTlsDeployment(client, {
          ...base,
          probeFn: async () => ({ authorized: false }),
        })
      ).status
    ).toBe('certificate_unverified');
    expect(
      (
        await verifyTlsDeployment(client, {
          ...base,
          probeFn: async () => ({ authorized: true }),
        })
      ).status
    ).toBe('served_expiry_unavailable');
    expect(
      (await verifyTlsDeployment(client, { ...base, domain: 'other.example.com' })).status
    ).toBe('domain_not_covered');
    fake.certificates.set(99, { id: 99, domain_names: ['noexp.example.com'] });
    expect(
      (
        await verifyTlsDeployment(client, {
          ...base,
          certificateId: 99,
          domain: 'noexp.example.com',
        })
      ).status
    ).toBe('configured_expiry_unavailable');
    fake.certificates.set(98, { id: 98 });
    expect(
      (
        await verifyTlsDeployment(client, {
          ...base,
          certificateId: 98,
          domain: 'noexp.example.com',
        })
      ).status
    ).toBe('domain_not_covered');
    await expect(verifyTlsDeployment(client, { ...base, domain: '*.example.com' })).rejects.toThrow(
      NpmValidationError
    );
  });

  it("REQ-015 creates proxy host with Let's Encrypt (dry_run redacted, live success, and timeout recovery)", async () => {
    const fake = new FakeNpmServer();
    const { client, runtime } = makeClient(fake, { NPM_ALLOW_WRITES: 'true' });

    const preview = await createProxyHostWithLetsEncrypt(client, runtime, {
      domainNames: ['*.demo.example.com'],
      forwardScheme: 'http',
      forwardHost: '10.0.0.50',
      forwardPort: 3000,
      dnsChallenge: true,
      dnsProvider: 'cloudflare',
      dnsProviderCredentials: 'dns_cloudflare_api_token=secret123',
      dryRun: true,
    });
    expect(preview.dry_run).toBe(true);
    expect(JSON.stringify(preview)).not.toContain('secret123');

    const created = await createProxyHostWithLetsEncrypt(client, runtime, {
      domainNames: ['new.example.com'],
      forwardScheme: 'http',
      forwardHost: '10.0.0.50',
      forwardPort: 3000,
    });
    expect(created.ok).toBe(true);

    // Timeout on POST /nginx/certificates triggers recovery lookup (ignoring non-LE certs)
    fake.certificates.set(77, { id: 77, provider: 'other', domain_names: ['npm.protected.local'] });
    const baseFetch = fake.createFetch();
    const timeoutClient = new NpmClient(runtime.instances.get('default')!, {
      fetchFn: async (input, init) => {
        const u = input instanceof URL ? input.toString() : '';
        if (u.endsWith('/api/nginx/certificates') && init?.method === 'POST') {
          const e = new Error('timeout');
          e.name = 'TimeoutError';
          throw e;
        }
        return baseFetch(input, init);
      },
    });
    const recovered = await createProxyHostWithLetsEncrypt(timeoutClient, runtime, {
      domainNames: ['npm.protected.local'],
      forwardScheme: 'http',
      forwardHost: '10.0.0.50',
      forwardPort: 3000,
    });
    expect(recovered.ok).toBe(false);
    expect(recovered.failed_step).toBe('create_certificate');
    expect((recovered.created_certificate as Record<string, unknown>).id).toBe(2);

    // Timeout recovery when 0 certificates match requested domains returns null
    const noMatchRecovered = await createProxyHostWithLetsEncrypt(timeoutClient, runtime, {
      domainNames: ['never-created.example.com'],
      forwardScheme: 'http',
      forwardHost: '10.0.0.50',
      forwardPort: 3000,
    });
    expect(noMatchRecovered.created_certificate).toBeNull();

    // Timeout recovery when GET /nginx/certificates also fails or returns 0 matches
    const timeoutAndListFailClient = new NpmClient(runtime.instances.get('default')!, {
      fetchFn: async (input, init) => {
        const u = input instanceof URL ? input.toString() : '';
        if (u.endsWith('/api/nginx/certificates') && init?.method === 'POST') {
          const e = new Error('timeout');
          e.name = 'TimeoutError';
          throw e;
        }
        if (u.endsWith('/api/nginx/certificates') && (!init?.method || init.method === 'GET')) {
          return new Response('err', { status: 500 });
        }
        return baseFetch(input, init);
      },
    });
    const unrecovered = await createProxyHostWithLetsEncrypt(timeoutAndListFailClient, runtime, {
      domainNames: ['unrecovered.example.com'],
      forwardScheme: 'http',
      forwardHost: '10.0.0.50',
      forwardPort: 3000,
    });
    expect(unrecovered.created_certificate).toBeNull();

    // Non-timeout cert failure + step 2 proxy host failure returning partial created_certificate
    const step2FailClient = new NpmClient(runtime.instances.get('default')!, {
      fetchFn: async (input, init) => {
        const u = input instanceof URL ? input.toString() : '';
        if (u.endsWith('/api/nginx/proxy-hosts') && init?.method === 'POST') {
          return new Response(JSON.stringify({ error: { message: 'dup domain' } }), {
            status: 400,
          });
        }
        return baseFetch(input, init);
      },
    });
    const partialFail = await createProxyHostWithLetsEncrypt(step2FailClient, runtime, {
      domainNames: ['step2fail.example.com'],
      forwardScheme: 'http',
      forwardHost: '10.0.0.50',
      forwardPort: 3000,
    });
    expect(partialFail.ok).toBe(false);
    expect(partialFail.failed_step).toBe('create_proxy_host');
    expect(partialFail.created_certificate).toBeTruthy();

    const step1ApiFailClient = new NpmClient(runtime.instances.get('default')!, {
      fetchFn: async (input, init) => {
        const u = input instanceof URL ? input.toString() : '';
        if (u.endsWith('/api/nginx/certificates') && init?.method === 'POST') {
          return new Response(JSON.stringify({ error: { message: 'certbot failed' } }), {
            status: 400,
          });
        }
        return baseFetch(input, init);
      },
    });
    const certApiFail = await createProxyHostWithLetsEncrypt(step1ApiFailClient, runtime, {
      domainNames: ['step1fail.example.com'],
      forwardScheme: 'http',
      forwardHost: '10.0.0.50',
      forwardPort: 3000,
    });
    expect(certApiFail.ok).toBe(false);
    expect(certApiFail.created_certificate).toBeNull();
  });
});

describe('REQ-016, REQ-017 & REQ-018: Security Audit (20 checks), Drift Diff, CVE Matcher & SARIF 2.1.0', () => {
  it('REQ-016 & REQ-018 evaluates 20 hardening checks and exports 0600 SARIF 2.1.0', async () => {
    const fake = new FakeNpmServer();
    const { client } = makeClient(fake);
    const liveReport = await runNpmSecurityAudit(client, Date.parse('2026-12-22T00:00:00.000Z'));
    expect(liveReport.totalChecks).toBe(20);

    // Degraded snapshot triggers failures across CRITICAL/HIGH/MEDIUM/LOW
    const degraded = evaluateAuditSnapshot({
      instanceId: 'prod',
      version: { major: 2, minor: 12, revision: 0 },
      proxyHosts: [
        {
          id: 1,
          enabled: true,
          certificate_id: 0,
          ssl_forced: false,
          hsts_enabled: false,
          http2_support: false,
          block_exploits: false,
          advanced_config: 'add_header X 1;',
          access_list_id: 1,
          caching_enabled: true,
        },
        {
          id: 2,
          enabled: true,
          certificate_id: 1,
          ssl_forced: false,
          hsts_enabled: false,
          http2_support: false,
          block_exploits: false,
        },
        { id: 3, enabled: false },
      ],
      redirectionHosts: [
        { id: 1, enabled: true, certificate_id: 1, ssl_forced: false, block_exploits: false },
      ],
      deadHosts: [{ id: 1, enabled: true, certificate_id: 0 }],
      streams: [{ id: 1, enabled: true, certificate_id: 0 }],
      certificates: [
        { id: 1, expires_on: '2026-01-01T00:00:00.000Z' },
        { id: 2, expires_on: '2026-12-28T00:00:00.000Z' },
      ],
      accessLists: [
        { id: 1, items: [], clients: [], pass_auth: true },
        { id: 2, items: [{ username: 'u' }], clients: [] },
      ],
      settings: [{ id: 'default-site', value: 'congratulations' }],
      nowMs: Date.parse('2026-12-22T00:00:00.000Z'),
    });
    expect(degraded.summary.CRITICAL).toBe(1);
    expect(degraded.failedChecks).toBeGreaterThanOrEqual(15);

    const sarif = buildSarif210Report(degraded);
    expect(sarif.version).toBe('2.1.0');
    const dir = makeTempDir();
    const exp = exportComplianceSarif0600(dir, degraded);
    expect(fs.statSync(exp.sarifPath).mode & 0o777).toBe(0o600);
    expect(fs.readFileSync(exp.sarifSha256Path, 'utf8').trim()).toBe(exp.sarifSha256);
    expect(exp.findingCount).toBe(degraded.failedChecks);
  });

  it('REQ-017 computes canonical drift diff with SHA-256 and detached Ed25519 signature verification', () => {
    const dir = makeTempDir();
    const basePath = path.join(dir, 'golden.json');
    const snap1 = {
      created_on: '2026-01-01',
      host: { port: 80, secret: 'should-redact' },
      extra: 1,
    };
    const saved = saveGoldenSnapshot0600(basePath, snap1);
    expect(canonicalizeNpmSnapshot(snap1)).toContain('[REDACTED]');

    // Same declarative config with different volatile timestamp -> zero drift
    const noDrift = diffNpmConfig(basePath, {
      created_on: '2026-12-22',
      host: { port: 80, secret: 'other' },
      extra: 1,
    });
    expect(noDrift.drifted).toBe(false);

    // Mutated config -> added, removed, changed detected
    const drifted = diffNpmConfig(basePath, { host: { port: 443, secret: 'x' }, addedKey: true });
    expect(drifted.drifted).toBe(true);
    expect(drifted.changes.map((c) => c.kind).toSorted((a, b) => a.localeCompare(b))).toEqual([
      'added',
      'changed',
      'removed',
    ]);

    // SHA-256 mismatch rejected
    expect(() => diffNpmConfig(basePath, snap1, { expectedSha256: '00'.repeat(32) })).toThrow(
      NpmSecurityError
    );

    // Detached Ed25519 signature verification
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const pubPath = path.join(dir, 'pub.pem');
    const sigPath = path.join(dir, 'golden.sig');
    fs.writeFileSync(pubPath, publicKey.export({ type: 'spki', format: 'pem' }), { mode: 0o600 });
    const sig = crypto.sign(null, fs.readFileSync(basePath), privateKey).toString('base64');
    fs.writeFileSync(sigPath, sig, { mode: 0o600 });

    const verified = diffNpmConfig(basePath, snap1, {
      expectedSha256: saved.sha256,
      ed25519PublicKeyPath: pubPath,
      signatureFilePath: sigPath,
    });
    expect(verified.signatureVerified).toBe(true);

    // Missing sigPath or invalid sig fails closed
    expect(() => diffNpmConfig(basePath, snap1, { ed25519PublicKeyPath: pubPath })).toThrow(
      NpmSecurityError
    );
    fs.writeFileSync(sigPath, Buffer.alloc(64).toString('base64'), { mode: 0o600 });
    expect(() =>
      diffNpmConfig(basePath, snap1, { ed25519PublicKeyPath: pubPath, signatureFilePath: sigPath })
    ).toThrow(NpmSecurityError);
  });

  it('REQ-018 matches offline CVE catalog and opt-in NVD v2.0 with air-gap bypass', async () => {
    expect(isVersionLessThan('2.11.3', '2.11.4')).toBe(true);
    expect(isVersionLessThan('2.17.1', '2.11.4')).toBe(false);
    expect(isVersionLessThan('1.9.9', '2.0.0')).toBe(true);
    expect(isVersionLessThan('3.0.0', '2.17.0')).toBe(false);
    expect(isVersionLessThan('v2', '2.1.0')).toBe(true);
    expect(isVersionLessThan('', '2.0.0')).toBe(true);

    const oldReport = await checkNpmCves('2.11.3', { offlineMode: true, queryNvd: true });
    expect(oldReport.nvdQueried).toBe(false);
    expect(oldReport.matches.length).toBeGreaterThanOrEqual(2);

    const nvdBody = JSON.stringify({
      vulnerabilities: [
        {
          cve: {
            id: 'CVE-2026-99999',
            severity: 'CRITICAL',
            descriptions: [{ value: 'Synthetic NVD item' }],
          },
        },
        {
          cve: {
            id: 'CVE-2024-46256', // duplicate with offline catalog
            severity: 'UNKNOWN_SEV',
            descriptions: [],
          },
        },
        { cve: { id: 'CVE-2026-88888', severity: 123 } },
        { cve: null },
      ],
    });
    const onlineReport = await checkNpmCves('2.11.3', {
      offlineMode: false,
      queryNvd: true,
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () => new Response(nvdBody, { status: 200 }),
    });
    expect(onlineReport.nvdQueried).toBe(true);
    expect(onlineReport.matches.map((m) => m.cveId)).toContain('CVE-2026-99999');
    expect(onlineReport.matches.map((m) => m.cveId)).toContain('CVE-2026-88888');

    // Non-array vulnerabilities & HTTP 500 from NVD return empty NVD matches gracefully
    const badJsonReport = await checkNpmCves('2.17.1', {
      offlineMode: false,
      queryNvd: true,
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () =>
        new Response(JSON.stringify({ vulnerabilities: 'bad' }), { status: 200 }),
    });
    expect(badJsonReport.matches).toEqual([]);
    const errNvdReport = await checkNpmCves('2.17.1', {
      offlineMode: false,
      queryNvd: true,
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () => new Response('err', { status: 503 }),
    });
    expect(errNvdReport.matches).toEqual([]);
    expect((await checkNpmCves('2.17.1')).matches).toEqual([]);
  });
});
