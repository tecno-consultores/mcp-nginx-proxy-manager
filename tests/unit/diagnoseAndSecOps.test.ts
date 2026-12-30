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
import {
  evaluateAuditSnapshot,
  parseAuditSnapshotFromJson,
  runNpmSecurityAudit,
} from '../../src/services/securityAudit.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from '../../src/version.js';
import { FakeNpmServer } from '../fakeNpmServer.js';

const tempDirs: string[] = [];
const PUBLIC_DNS = async () => [{ address: '104.21.10.5' }];
const TEST_ED25519 = crypto.generateKeyPairSync('ed25519');
const TEST_RSA_PUB_PEM = crypto
  .generateKeyPairSync('rsa', { modulusLength: 2048 })
  .publicKey.export({ type: 'spki', format: 'pem' });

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

describe("REQ-015 & REQ-037: SRE Diagnostics, Metadata Probe Guard & One-Shot Let's Encrypt Workflow", () => {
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

  it('REQ-015 & REQ-030 verifies live TLS deployment, validates port, and blocks cloud metadata/link-local targets', async () => {
    const fake = new FakeNpmServer();
    const { client } = makeClient(fake);
    const base = { certificateId: 1, domain: 'app.example.com', probeHost: '10.0.0.1' };

    // REQ-030: Cloud metadata & link-local probe targets blocked; RFC 1918 LAN IPs allowed
    await expect(
      verifyTlsDeployment(client, {
        ...base,
        probeHost: '169.254.169.254',
        probeFn: async () => ({ authorized: true }),
      })
    ).rejects.toThrow(NpmSecurityError);
    await expect(
      verifyTlsDeployment(client, {
        ...base,
        probeHost: 'fe80::1',
        probeFn: async () => ({ authorized: true }),
      })
    ).rejects.toThrow(NpmSecurityError);
    await expect(
      verifyTlsDeployment(client, {
        ...base,
        probeHost: 'metadata.internal',
        dnsLookupFn: async () => [{ address: '169.254.169.254' }],
        probeFn: async () => ({ authorized: true }),
      })
    ).rejects.toThrow(NpmSecurityError);
    await expect(
      verifyTlsDeployment(client, {
        ...base,
        probeHost: 'unresolved.internal',
        dnsLookupFn: async () => [],
        probeFn: async () => ({ authorized: true }),
      })
    ).rejects.toThrow(NpmSecurityError);
    await expect(
      verifyTlsDeployment(client, { ...base, port: 0, probeFn: async () => ({ authorized: true }) })
    ).rejects.toThrow(NpmValidationError);

    expect(
      (
        await verifyTlsDeployment(client, {
          ...base,
          probeHost: 'lan-proxy.internal',
          dnsLookupFn: async () => [{ address: '10.0.0.1' }],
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
      (
        await verifyTlsDeployment(client, {
          ...base,
          domain: 'other.example.com',
          probeFn: async () => ({ authorized: true }),
        })
      ).status
    ).toBe('domain_not_covered');
    fake.certificates.set(99, { id: 99, domain_names: ['noexp.example.com'] });
    expect(
      (
        await verifyTlsDeployment(client, {
          ...base,
          certificateId: 99,
          domain: 'noexp.example.com',
          probeFn: async () => ({ authorized: true }),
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
          probeFn: async () => ({ authorized: true }),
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

    fake.certificates.set(77, {
      id: 77,
      provider: 'other',
      domain_names: ['recovered.example.com'],
    });
    fake.certificates.set(78, {
      id: 78,
      provider: 'letsencrypt',
      domain_names: ['recovered.example.com'],
      expires_on: '2027-06-01T00:00:00.000Z',
    });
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
      domainNames: ['recovered.example.com'],
      forwardScheme: 'http',
      forwardHost: '10.0.0.50',
      forwardPort: 3000,
    });
    expect(recovered.ok).toBe(false);
    expect(recovered.failed_step).toBe('create_certificate');
    expect((recovered.created_certificate as Record<string, unknown>).id).toBe(78);

    const noMatchRecovered = await createProxyHostWithLetsEncrypt(timeoutClient, runtime, {
      domainNames: ['never-created.example.com'],
      forwardScheme: 'http',
      forwardHost: '10.0.0.50',
      forwardPort: 3000,
    });
    expect(noMatchRecovered.created_certificate).toBeNull();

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

    // Missing or non-positive certificate id fails closed before creating an unattached proxy host
    for (const badCertBody of [{ provider: 'letsencrypt' }, { id: 0 }, { id: -5 }]) {
      let proxyPostCalled = false;
      const badCertIdClient = new NpmClient(runtime.instances.get('default')!, {
        fetchFn: async (input, init) => {
          const u = input instanceof URL ? input.toString() : '';
          if (u.endsWith('/api/nginx/certificates') && init?.method === 'POST') {
            return new Response(JSON.stringify(badCertBody), { status: 201 });
          }
          if (u.endsWith('/api/nginx/proxy-hosts') && init?.method === 'POST') {
            proxyPostCalled = true;
          }
          return baseFetch(input, init);
        },
      });
      const badCertRes = await createProxyHostWithLetsEncrypt(badCertIdClient, runtime, {
        domainNames: ['badcertid.example.com'],
        forwardScheme: 'http',
        forwardHost: '10.0.0.50',
        forwardPort: 3000,
      });
      expect(badCertRes.ok).toBe(false);
      expect(badCertRes.failed_step).toBe('create_proxy_host');
      expect(badCertRes.error).toBe('Certificate creation returned no valid positive id');
      expect(badCertRes.created_proxy_host).toBeNull();
      expect(proxyPostCalled).toBe(false);
    }
  });
});

describe('REQ-016..REQ-018, REQ-034 & REQ-038: 21-Check Security Audit (NPM-SEC-021), Drift Ed25519, Real NVD v2.0 & SARIF', () => {
  it('REQ-016, REQ-018 & REQ-038 evaluates 21 hardening checks (with ?expand=items,clients & NPM-SEC-021) and exports 0600 SARIF', async () => {
    const fake = new FakeNpmServer();
    const { client } = makeClient(fake);
    const liveReport = await runNpmSecurityAudit(client, Date.parse('2026-12-22T00:00:00.000Z'));
    expect(liveReport.totalChecks).toBe(21);
    const liveSec012 = liveReport.results.find((c) => c.id === 'NPM-SEC-012');
    expect(liveSec012?.status).toBe('PASS'); // expanded items/clients populated!

    // parseAuditSnapshotFromJson validation
    expect(() => parseAuditSnapshotFromJson(null, 'x')).toThrow(NpmValidationError);
    expect(() => parseAuditSnapshotFromJson({ proxyHosts: 'bad' }, 'x')).toThrow(
      NpmValidationError
    );
    const parsedSnap = parseAuditSnapshotFromJson(
      { version: { major: 2, minor: 17 }, proxyHosts: [null, { id: 1 }] },
      'snap',
      Date.parse('2026-12-22T00:00:00.000Z')
    );
    expect(parsedSnap.proxyHosts).toHaveLength(1);
    expect(parsedSnap.version).toEqual({ major: 2, minor: 17, revision: 0 });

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
          advanced_config: '',
          locations: [
            null,
            { path: '/clean', advanced_config: '   ' },
            { path: '/custom', advanced_config: 'proxy_set_header X-Custom 1;' },
          ],
        },
        { id: 3, enabled: false },
      ],
      redirectionHosts: [
        { id: 1, enabled: true, certificate_id: 1, ssl_forced: false, block_exploits: false },
      ],
      deadHosts: [
        { id: 1, enabled: true, certificate_id: 0 },
        { id: 2, enabled: true, certificate_id: -1 },
        { id: 3, enabled: true, certificate_id: '0' },
      ],
      streams: [{ id: 1, enabled: true, certificate_id: 0 }],
      certificates: [
        { id: 1, expires_on: '2026-01-01T00:00:00.000Z' },
        { id: 2, expires_on: '2026-12-28T00:00:00.000Z' },
      ],
      accessLists: [
        { id: 1, items: [], clients: [], pass_auth: true },
        { id: 2, items: [{ username: 'u' }], clients: [{ address: 'all', directive: 'allow' }] },
        { id: 3, items: [], clients: [{ address: '0.0.0.0/0', directive: 'allow' }] },
        { id: 4, items: [], clients: [{ address: '::0/0', directive: 'allow' }] },
        {
          id: 5,
          items: [],
          clients: [{ address: '0:0:0:0:0:0:0:0/0', directive: 'allow' }],
        },
        { id: 6, items: [], clients: [{ address: '10.0.0.0/0', directive: 'allow' }] },
        {
          id: 7,
          items: [],
          clients: [
            null,
            { address: '0.0.0.0/0', directive: 'deny' },
            { address: '10.0.0.0/8', directive: 'allow' },
            { address: 'not-an-ip/0', directive: 'allow' },
            { address: '192.168.1.1', directive: 'allow' },
          ],
        },
      ],
      settings: [{ id: 'default-site', value: 'congratulations' }],
      nowMs: Date.parse('2026-12-22T00:00:00.000Z'),
    });
    expect(degraded.totalChecks).toBe(21);
    expect(degraded.summary.CRITICAL).toBe(1);
    const sec006 = degraded.results.find((c) => c.id === 'NPM-SEC-006');
    expect(sec006?.status).toBe('FAIL');
    expect(sec006?.affectedIds).toEqual([1, 2]);
    const sec020 = degraded.results.find((c) => c.id === 'NPM-SEC-020');
    expect(sec020?.status).toBe('FAIL');
    expect(sec020?.affectedIds).toEqual([1, 2, 3]);
    const sec021 = degraded.results.find((c) => c.id === 'NPM-SEC-021');
    expect(sec021?.status).toBe('FAIL');
    expect(sec021?.severity).toBe('HIGH');
    expect(sec021?.affectedIds).toEqual([2, 3, 4, 5, 6]);
    expect(degraded.failedChecks).toBeGreaterThanOrEqual(16);

    const sarif = buildSarif210Report(degraded) as {
      $schema: string;
      version: string;
      runs: Array<{
        tool: {
          driver: {
            name: string;
            version: string;
            rules: Array<{
              id: string;
              name: string;
              shortDescription: { text: string };
              properties: { severity: string; domain: string };
            }>;
          };
        };
        results: Array<{
          ruleId: string;
          level: string;
          message: { text: string };
          locations: Array<{ physicalLocation: { artifactLocation: { uri: string } } }>;
          partialFingerprints: { primaryLocationLineHash: string };
          properties: { severity: string; domain: string; affectedIds: number[] };
        }>;
      }>;
    };
    expect(sarif.$schema).toBe('https://json.schemastore.org/sarif-2.1.0.json');
    expect(sarif.version).toBe('2.1.0');
    const run0 = sarif.runs[0]!;
    expect(run0.tool.driver.name).toBe(PACKAGE_NAME);
    expect(run0.tool.driver.version).toBe(PACKAGE_VERSION);
    expect(run0.tool.driver.rules).toHaveLength(21);
    expect(run0.tool.driver.rules[0]!.name).toBe(
      run0.tool.driver.rules[0]!.id.replaceAll('-', '_')
    );
    expect(run0.tool.driver.rules[0]!.shortDescription.text.length).toBeGreaterThan(3);
    expect(run0.tool.driver.rules[0]!.properties.severity).toBeTruthy();
    expect(run0.tool.driver.rules[0]!.properties.domain).toBeTruthy();
    expect(run0.results).toHaveLength(degraded.failedChecks);

    const critRes = run0.results.find((r) => r.properties.severity === 'CRITICAL')!;
    const highRes = run0.results.find((r) => r.properties.severity === 'HIGH')!;
    const medRes = run0.results.find((r) => r.properties.severity === 'MEDIUM')!;
    const lowRes = run0.results.find((r) => r.properties.severity === 'LOW')!;
    expect(critRes.level).toBe('error');
    expect(highRes.level).toBe('error');
    expect(medRes.level).toBe('warning');
    expect(lowRes.level).toBe('note');
    expect(critRes.message.text).toContain(': ');
    expect(critRes.locations[0]!.physicalLocation.artifactLocation.uri).toBe(
      `npm://prod/${critRes.properties.domain.toLowerCase()}`
    );
    const expectedHash = crypto
      .createHash('sha256')
      .update(`prod:${critRes.ruleId}:${critRes.properties.affectedIds.join(',')}`, 'utf8')
      .digest('hex');
    expect(critRes.partialFingerprints.primaryLocationLineHash).toBe(expectedHash);

    // Explicit LOW severity maps to 'note' and unsafe instanceId is sanitized in filename
    const lowSarif = buildSarif210Report({
      ...degraded,
      instanceId: 'prod / eu',
      failedChecks: 1,
      results: [
        {
          id: 'NPM-SEC-999',
          title: 'Low check',
          severity: 'LOW',
          domain: 'Settings',
          status: 'FAIL',
          affectedIds: [1, 2],
          reason: 'low detail',
        },
      ],
    }) as typeof sarif;
    expect(lowSarif.runs[0]!.results[0]!.level).toBe('note');
    expect(lowSarif.runs[0]!.results[0]!.locations[0]!.physicalLocation.artifactLocation.uri).toBe(
      'npm://prod / eu/settings'
    );

    const dir = makeTempDir();
    const exp = exportComplianceSarif0600(dir, { ...degraded, instanceId: 'prod / eu' });
    expect(path.basename(exp.sarifPath)).toBe('prod___eu.sarif');
    expect(exp.sarifSha256Path).toBe(`${exp.sarifPath}.sha256`);
    expect(fs.statSync(exp.sarifPath).mode & 0o777).toBe(0o600);
    const sarifRaw = fs.readFileSync(exp.sarifPath, 'utf8');
    expect(sarifRaw.endsWith('\n')).toBe(true);
    const recomputed = crypto.createHash('sha256').update(sarifRaw, 'utf8').digest('hex');
    expect(exp.sarifSha256).toBe(recomputed);
    expect(fs.readFileSync(exp.sarifSha256Path, 'utf8')).toBe(`${exp.sarifSha256}\n`);
    expect(exp.findingCount).toBe(degraded.failedChecks);
  });

  it('REQ-017 & REQ-034 computes canonical drift diff and enforces strict Ed25519 key type verification', () => {
    const dir = makeTempDir();
    const basePath = path.join(dir, 'golden.json');
    const snap1 = {
      created_on: '2026-01-01',
      host: { port: 80, secret: 'should-redact' },
      tags: ['a', 'b'],
      extra: 1,
    };
    const saved = saveGoldenSnapshot0600(basePath, snap1);
    expect(saved.sha256).toHaveLength(64);
    expect(fs.readFileSync(`${basePath}.sha256`, 'utf8')).toBe(`${saved.sha256}\n`);
    expect(canonicalizeNpmSnapshot(snap1)).toContain('[REDACTED]');

    const noDrift = diffNpmConfig(basePath, {
      created_on: '2026-12-22',
      host: { port: 80, secret: 'other' },
      tags: ['a', 'b'],
      extra: 1,
    });
    expect(noDrift.drifted).toBe(false);
    expect(noDrift.changes).toEqual([]);
    expect(noDrift.signatureVerified).toBe(false);
    expect(noDrift.baselineSha256).toBe(saved.sha256);

    const drifted = diffNpmConfig(basePath, {
      host: { port: 443, secret: 'x' },
      tags: ['a', 'c'],
      addedKey: true,
    });
    expect(drifted.drifted).toBe(true);
    expect(drifted.changes.map((c) => c.kind).toSorted((a, b) => a.localeCompare(b))).toEqual([
      'added',
      'changed',
      'changed',
      'removed',
    ]);
    expect(drifted.changes.find((c) => c.path === 'host.port')).toEqual({
      path: 'host.port',
      kind: 'changed',
      baseline: 80,
      live: 443,
    });
    expect(drifted.changes.find((c) => c.path === 'addedKey')).toEqual({
      path: 'addedKey',
      kind: 'added',
      live: true,
    });
    expect(drifted.changes.find((c) => c.path === 'extra')).toEqual({
      path: 'extra',
      kind: 'removed',
      baseline: 1,
    });

    // Uppercase expectedSha256 matches case-insensitively; mismatch & empty/whitespace fail closed
    expect(
      diffNpmConfig(basePath, snap1, { expectedSha256: saved.sha256.toUpperCase() }).drifted
    ).toBe(false);
    expect(() => diffNpmConfig(basePath, snap1, { expectedSha256: '00'.repeat(32) })).toThrow(
      /SHA-256/
    );
    expect(() => diffNpmConfig(basePath, snap1, { expectedSha256: '' })).toThrow(/SHA-256/);
    expect(() => diffNpmConfig(basePath, snap1, { expectedSha256: '   \n' })).toThrow(/SHA-256/);

    // Truncated empty .sha256 sidecar fails closed
    const truncBase = path.join(dir, 'truncated-sidecar.json');
    fs.writeFileSync(truncBase, canonicalizeNpmSnapshot(snap1), { mode: 0o600 });
    fs.writeFileSync(`${truncBase}.sha256`, '   \n', { mode: 0o600 });
    expect(() => diffNpmConfig(truncBase, snap1)).toThrow(/SHA-256/);

    // Dangling .sha256 sidecar symlink fails closed with SYMLINK_BLOCKED
    const danglingBase = path.join(dir, 'dangling-sidecar.json');
    fs.writeFileSync(danglingBase, canonicalizeNpmSnapshot(snap1), { mode: 0o600 });
    fs.symlinkSync(path.join(dir, 'nonexistent-sha-target'), `${danglingBase}.sha256`);
    expect(() => diffNpmConfig(danglingBase, snap1)).toThrow(NpmSecurityError);

    // Prototype keys (toString / constructor) use Object.hasOwn and report removed/added accurately
    const protoBase = path.join(dir, 'proto-keys.json');
    saveGoldenSnapshot0600(protoBase, { toString: 'base-val', keep: 1 });
    const protoDiff = diffNpmConfig(protoBase, { constructor: 'live-val', keep: 1 });
    expect(protoDiff.drifted).toBe(true);
    expect(protoDiff.changes.find((c) => c.path === 'toString')).toEqual({
      path: 'toString',
      kind: 'removed',
      baseline: 'base-val',
    });
    expect(protoDiff.changes.find((c) => c.path === 'constructor')).toEqual({
      path: 'constructor',
      kind: 'added',
      live: 'live-val',
    });

    // Detached Ed25519 signature verification
    const { publicKey, privateKey } = TEST_ED25519;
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

    // REQ-031: Reject non-Ed25519 (RSA) public key PEM fail-closed
    const rsaPubPath = path.join(dir, 'rsa-pub.pem');
    fs.writeFileSync(rsaPubPath, TEST_RSA_PUB_PEM, {
      mode: 0o600,
    });
    expect(() =>
      diffNpmConfig(basePath, snap1, {
        ed25519PublicKeyPath: rsaPubPath,
        signatureFilePath: sigPath,
      })
    ).toThrow(/Ed25519/);

    // Sidecar removed, empty baseline, malformed PEM, and non-object JSON baseline
    const noSidecarPath = path.join(dir, 'nosidecar.json');
    fs.writeFileSync(noSidecarPath, JSON.stringify({ extra: 1 }), { mode: 0o600 });
    expect(diffNpmConfig(noSidecarPath, { extra: 1 }).drifted).toBe(false);

    const emptyBase = path.join(dir, 'empty.json');
    fs.writeFileSync(emptyBase, '   ', { mode: 0o600 });
    expect(() => diffNpmConfig(emptyBase, snap1)).toThrow(NpmSecurityError);

    const badJsonBase = path.join(dir, 'badjson.json');
    fs.writeFileSync(badJsonBase, '{bad-json', { mode: 0o600 });
    expect(() => diffNpmConfig(badJsonBase, snap1)).toThrow(NpmSecurityError);

    const arrayBase = path.join(dir, 'array.json');
    fs.writeFileSync(arrayBase, '[]', { mode: 0o600 });
    expect(() => diffNpmConfig(arrayBase, snap1)).toThrow(NpmSecurityError);

    const badPemPath = path.join(dir, 'bad.pem');
    fs.writeFileSync(badPemPath, 'not-a-pem', { mode: 0o600 });
    expect(() =>
      diffNpmConfig(basePath, snap1, {
        ed25519PublicKeyPath: badPemPath,
        signatureFilePath: sigPath,
      })
    ).toThrow(/Invalid Ed25519/);

    expect(() => diffNpmConfig(basePath, snap1, { ed25519PublicKeyPath: pubPath })).toThrow(
      NpmSecurityError
    );
    expect(() => diffNpmConfig(basePath, snap1, { signatureFilePath: sigPath })).toThrow(
      /requires a configured Ed25519 public key/
    );
    fs.writeFileSync(sigPath, Buffer.alloc(64).toString('base64'), { mode: 0o600 });
    expect(() =>
      diffNpmConfig(basePath, snap1, { ed25519PublicKeyPath: pubPath, signatureFilePath: sigPath })
    ).toThrow(NpmSecurityError);
  });

  it('REQ-018 & REQ-038 matches real NIST NVD v2.0 CVSS v4.0/v3.1/v2 metrics, English descriptions & version-aware CPE ranges', async () => {
    expect(isVersionLessThan('2.11.3', '2.11.4')).toBe(true);
    expect(isVersionLessThan('2.17.1', '2.11.4')).toBe(false);
    expect(isVersionLessThan('1.9.9', '2.0.0')).toBe(true);
    expect(isVersionLessThan('3.0.0', '2.17.0')).toBe(false);
    expect(isVersionLessThan('v2', '2.1.0')).toBe(true);
    expect(isVersionLessThan('', '2.0.0')).toBe(true);
    // Prerelease suffix parses numeric patch cleanly (2.11.4-rc.1 -> [2, 11, 4], not [2, 11, 0])
    expect(isVersionLessThan('2.11.4-rc.1', '2.11.4')).toBe(false);
    expect(isVersionLessThan('2.11.4-rc.1', '2.11.5')).toBe(true);
    expect(isVersionLessThan('2.11.3', '2.11.4-rc.1')).toBe(true);

    const oldReport = await checkNpmCves('2.11.3', { offlineMode: true, queryNvd: true });
    expect(oldReport.nvdQueried).toBe(false);
    expect(oldReport.matches.length).toBeGreaterThanOrEqual(2);

    const nvdBody = JSON.stringify({
      vulnerabilities: [
        {
          cve: {
            id: 'CVE-2026-99999',
            metrics: {
              cvssMetricV31: [{ cvssData: { baseSeverity: 'CRITICAL', baseScore: 9.8 } }],
            },
            descriptions: [
              { lang: 'es', value: 'Descripción en español' },
              { lang: 'en', value: 'Critical auth bypass in legacy NPM' },
            ],
            configurations: [
              {
                nodes: [
                  {
                    cpeMatch: [
                      {
                        vulnerable: true,
                        versionStartIncluding: '2.0.0',
                        versionEndExcluding: '2.12.0',
                      },
                    ],
                  },
                ],
              },
            ],
          },
        },
        {
          cve: {
            id: 'CVE-2026-77777',
            metrics: {
              cvssMetricV2: [{ baseSeverity: 'HIGH' }],
            },
            descriptions: [{ lang: 'en', value: 'Inclusive upper bound advisory' }],
            configurations: [
              {
                nodes: [
                  {
                    cpeMatch: [
                      { vulnerable: false, versionEndIncluding: '9.9.9' },
                      { vulnerable: true, versionEndIncluding: '2.11.3' },
                    ],
                  },
                ],
              },
            ],
          },
        },
        {
          cve: {
            id: 'CVE-2026-66666',
            metrics: { cvssMetricV40: [{ cvssData: { baseSeverity: 'LOW' } }] },
            descriptions: [{ lang: 'en', value: 'Unbounded NVD advisory' }],
            configurations: [{ nodes: [{ cpeMatch: [{ vulnerable: true }] }] }],
          },
        },
        {
          cve: {
            id: 'CVE-2026-55555',
            metrics: { cvssMetricV31: [null, { cvssData: { baseSeverity: 'BOGUS' } }] },
            descriptions: null,
            configurations: [
              { nodes: [{ cpeMatch: [{ vulnerable: true, versionStartIncluding: '2.15.0' }] }] },
            ],
          },
        },
        {
          cve: {
            id: 'CVE-2026-44444',
            vulnStatus: 'Rejected',
            metrics: { cvssMetricV31: [{ cvssData: { baseSeverity: 'CRITICAL' } }] },
            descriptions: [{ lang: 'en', value: 'Rejected advisory must be ignored' }],
            configurations: [
              { nodes: [{ cpeMatch: [{ vulnerable: true, versionEndExcluding: '9.9.9' }] }] },
            ],
          },
        },
        {
          cve: {
            id: 'CVE-2026-33333',
            descriptions: [{ lang: 'en', value: 'Exclusive start bound advisory' }],
            configurations: [
              {
                nodes: [
                  {
                    cpeMatch: [
                      {
                        vulnerable: true,
                        versionStartExcluding: '2.10.0',
                        versionEndExcluding: '2.12.0',
                      },
                    ],
                  },
                ],
              },
            ],
          },
        },
        {
          cve: {
            id: 'CVE-2026-22222',
            descriptions: [{ lang: 'en', value: 'Exact CPE field 5 version match' }],
            configurations: [
              {
                nodes: [
                  {
                    cpeMatch: [
                      {
                        vulnerable: true,
                        criteria: 'cpe:2.3:a:jc21:nginx_proxy_manager:2.10.4:*:*:*:*:*:*:*',
                      },
                    ],
                  },
                ],
              },
            ],
          },
        },
        {
          cve: {
            id: 'CVE-2026-11111',
            descriptions: [{ lang: 'en', value: 'All non-vulnerable CPE rows must not match' }],
            configurations: [
              {
                nodes: [
                  {
                    cpeMatch: [
                      {
                        vulnerable: false,
                        criteria: 'cpe:2.3:a:jc21:nginx_proxy_manager:*:*:*:*:*:*:*:*',
                      },
                    ],
                  },
                ],
              },
            ],
          },
        },
        {
          cve: {
            id: 'CVE-2026-88888',
            descriptions: [{ lang: 'en', value: 'Foreign Node.js CPE must be ignored' }],
            configurations: [
              {
                nodes: [
                  {
                    cpeMatch: [
                      {
                        vulnerable: true,
                        criteria: 'cpe:2.3:a:nodejs:node.js:*:*:*:*:*:*:*:*',
                        versionEndExcluding: '99.0.0',
                      },
                    ],
                  },
                ],
              },
            ],
          },
        },
        {
          cve: {
            id: 'CVE-2026-88889',
            descriptions: [{ lang: 'en', value: 'Hyphenated NPM CPE matches' }],
            configurations: [
              {
                nodes: [
                  {
                    cpeMatch: [
                      {
                        vulnerable: true,
                        criteria: 'cpe:2.3:a:nginxproxymanager:nginx-proxy-manager:*:*:*:*:*:*:*:*',
                        versionEndExcluding: '2.12.0',
                      },
                    ],
                  },
                ],
              },
            ],
          },
        },
        {
          cve: {
            id: 'CVE-2024-46256', // duplicate with offline catalog
            descriptions: [],
          },
        },
        { cve: null },
      ],
    });

    // Detected 2.11.3 matches CVE-2026-99999 (CRITICAL, EN desc), CVE-2026-77777 (HIGH, >2.11.3), CVE-2026-66666 (LOW)
    const onlineOld = await checkNpmCves('2.11.3', {
      offlineMode: false,
      queryNvd: true,
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () => new Response(nvdBody, { status: 200 }),
    });
    expect(onlineOld.nvdQueried).toBe(true);
    const crit = onlineOld.matches.find((m) => m.cveId === 'CVE-2026-99999');
    expect(crit?.severity).toBe('CRITICAL');
    expect(crit?.summary).toBe('Critical auth bypass in legacy NPM');
    expect(crit?.fixedVersion).toBe('2.12.0');
    const inc = onlineOld.matches.find((m) => m.cveId === 'CVE-2026-77777');
    expect(inc?.severity).toBe('HIGH');
    expect(inc?.fixedVersion).toBe('>2.11.3');
    expect(onlineOld.matches.find((m) => m.cveId === 'CVE-2026-66666')?.severity).toBe('LOW');
    expect(onlineOld.matches.map((m) => m.cveId)).not.toContain('CVE-2026-88888');
    expect(onlineOld.matches.map((m) => m.cveId)).toContain('CVE-2026-88889');

    // Detected 2.17.1 does NOT false-positive on CPE ranges fixed in <2.12.0 or <=2.11.3, Rejected, exact CPE 2.10.4, foreign CPE, or all-vulnerable:false!
    const onlinePatched = await checkNpmCves('2.17.1', {
      offlineMode: false,
      queryNvd: true,
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () => new Response(nvdBody, { status: 200 }),
    });
    expect(onlinePatched.matches.map((m) => m.cveId)).not.toContain('CVE-2026-99999');
    expect(onlinePatched.matches.map((m) => m.cveId)).not.toContain('CVE-2026-77777');
    expect(onlinePatched.matches.map((m) => m.cveId)).not.toContain('CVE-2026-44444');
    expect(onlinePatched.matches.map((m) => m.cveId)).not.toContain('CVE-2026-33333');
    expect(onlinePatched.matches.map((m) => m.cveId)).not.toContain('CVE-2026-22222');
    expect(onlinePatched.matches.map((m) => m.cveId)).not.toContain('CVE-2026-11111');
    expect(onlinePatched.matches.map((m) => m.cveId)).not.toContain('CVE-2026-88888');
    expect(onlinePatched.matches.map((m) => m.cveId)).not.toContain('CVE-2026-88889');
    expect(onlinePatched.matches.map((m) => m.cveId)).toContain('CVE-2026-66666');

    // Boundary checks for versionStartExcluding (2.10.0 excluded, 2.10.4 matches exact CPE & range) & prerelease 2.11.4-rc.1
    const atExcludedStart = await checkNpmCves('2.10.0', {
      offlineMode: false,
      queryNvd: true,
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () => new Response(nvdBody, { status: 200 }),
    });
    expect(atExcludedStart.matches.map((m) => m.cveId)).not.toContain('CVE-2026-33333');
    expect(atExcludedStart.matches.map((m) => m.cveId)).not.toContain('CVE-2026-22222');

    const atExactCpe = await checkNpmCves('2.10.4', {
      offlineMode: false,
      queryNvd: true,
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () => new Response(nvdBody, { status: 200 }),
    });
    expect(atExactCpe.matches.map((m) => m.cveId)).toContain('CVE-2026-33333');
    expect(atExactCpe.matches.find((m) => m.cveId === 'CVE-2026-22222')?.fixedVersion).toBe(
      '>2.10.4'
    );

    const atPrerelease = await checkNpmCves('2.11.4-rc.1', {
      offlineMode: false,
      queryNvd: true,
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () => new Response(nvdBody, { status: 200 }),
    });
    expect(isVersionLessThan('2.11.2', '2.11.4-rc.1')).toBe(true);
    expect(atPrerelease.matches.map((m) => m.cveId)).not.toContain('CVE-2024-46257');
    expect(atPrerelease.matches.map((m) => m.cveId)).toContain('CVE-2026-33333');

    const badJsonReport = await checkNpmCves('2.17.1', {
      offlineMode: false,
      queryNvd: true,
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () =>
        new Response(JSON.stringify({ vulnerabilities: 'bad' }), { status: 200 }),
    });
    expect(badJsonReport.matches).toEqual([]);
    const malformedNvd = await checkNpmCves('2.17.1', {
      offlineMode: false,
      queryNvd: true,
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () => new Response('{not-json', { status: 200 }),
    });
    expect(malformedNvd.matches).toEqual([]);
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
