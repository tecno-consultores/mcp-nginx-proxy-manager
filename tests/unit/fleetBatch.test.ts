// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores
// Unit tests for REQ-044 & REQ-045 (multi-instance concurrent health/audit batch orchestrator).

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { describe, expect, it } from 'vitest';
import { InstanceCircuitBreaker } from '../../src/client/circuitBreaker.js';
import type { NpmClient } from '../../src/client/npmClient.js';
import { DEFAULT_PROXY_DEFAULTS, type RuntimeConfig } from '../../src/config/inventory.js';
import { NpmConfigError } from '../../src/security/errors.js';
import { createNpmMcpServer } from '../../src/server/mcpServer.js';
import { runFleetBatchAudit } from '../../src/services/fleetBatch.js';

function makeStubNpmClient(id: string, behavior: 'ok' | 'slow' | 'error'): NpmClient {
  const breaker = new InstanceCircuitBreaker();
  return {
    config: {
      id,
      url: `http://127.0.0.1:81`,
      email: 'lab@example.test',
      password: 'FAKE_TEST_ONLY_PASSWORD',
      timeoutMs: 5000,
      allowWrites: false,
      protectedDomains: [],
      proxyDefaults: DEFAULT_PROXY_DEFAULTS,
    },
    circuitBreaker: breaker,
    getVersion: async () => {
      if (behavior === 'slow') {
        await new Promise((r) => setTimeout(r, 650));
      }
      if (behavior === 'error') {
        throw new Error('ECONNREFUSED Bearer FAKE_TEST_ONLY_LEAK_TOKEN');
      }
      return { major: 2, minor: 17, revision: 1 };
    },
    get: async (path: string) => {
      if (behavior === 'slow') {
        await new Promise((r) => setTimeout(r, 650));
      }
      if (behavior === 'error') {
        throw new Error('502 Bad Gateway');
      }
      if (path === '/nginx/proxy-hosts') {
        return [{ id: 1, enabled: true, certificate_id: 0, ssl_forced: false }];
      }
      return [];
    },
    close: async () => undefined,
  } as unknown as NpmClient;
}

describe('REQ-044 & REQ-045: Multi-instance concurrent health/audit batch orchestrator', () => {
  it('REQ-044 isolates timeout and error instances fail-soft while enforcing bounded concurrency and redaction', async () => {
    const clients = [
      makeStubNpmClient('edge-b', 'ok'),
      makeStubNpmClient('edge-a', 'ok'),
      makeStubNpmClient('edge-slow', 'slow'),
      makeStubNpmClient('edge-down', 'error'),
    ];

    const report = await runFleetBatchAudit(clients, {
      mode: 'health',
      concurrency: 2,
      perInstanceTimeoutMs: 500,
    });
    expect(report.total).toBe(4);
    expect(report.succeeded).toBe(2);
    expect(report.timedOut).toBe(1);
    expect(report.failed).toBe(1);
    expect(report.budgetBreached).toBe(1);
    expect(report.results.map((r) => r.instanceId)).toEqual([
      'edge-a',
      'edge-b',
      'edge-down',
      'edge-slow',
    ]);
    const down = report.results.find((r) => r.instanceId === 'edge-down');
    expect(down?.error).toContain('Bearer [REDACTED]');
    expect(down?.error).not.toContain('FAKE_TEST_ONLY_LEAK_TOKEN');
    const slow = report.results.find((r) => r.instanceId === 'edge-slow');
    expect(slow?.status).toBe('TIMEOUT');
    expect(slow?.withinBudget).toBe(false);

    const auditReport = await runFleetBatchAudit(clients, {
      mode: 'audit',
      instances: ['edge-a'],
      perInstanceTimeoutMs: 5000,
    });
    expect(auditReport.total).toBe(1);
    expect(auditReport.succeeded).toBe(1);
    expect(auditReport.results[0]?.auditSummary?.totalChecks).toBe(21);
    expect(auditReport.results[0]?.auditSummary?.failedChecks).toBeGreaterThanOrEqual(1);

    await expect(runFleetBatchAudit(clients, { instances: ['nonexistent'] })).rejects.toThrow(
      NpmConfigError
    );
  });

  it('REQ-045 exposes npm_batch_fleet_audit as 40th tool enforcing npm:audit scope for audit/both modes', async () => {
    const c1 = makeStubNpmClient('prod-1', 'ok');
    const c2 = makeStubNpmClient('prod-2', 'ok');
    const runtime: RuntimeConfig = {
      instances: new Map([
        ['prod-1', c1.config],
        ['prod-2', c2.config],
      ]),
      defaultInstanceId: 'prod-1',
      toolsetProfile: 'sre-ro',
      toolsAllow: [],
      toolsDeny: [],
      allowWrites: false,
      allowAdvancedConfig: false,
      allowAccountMutation: false,
      allowCertExport: false,
      allowProtectedDomainOverride: false,
      approvalMode: 'code-only',
      offline: true,
      protectedDomainsExplicit: false,
    };

    const clientsMap = new Map<string, NpmClient>([
      ['prod-1', c1],
      ['prod-2', c2],
    ]);

    // Viewer principal (no npm:audit): health succeeds, audit denied fail-closed
    const viewerSrv = createNpmMcpServer({
      runtime,
      clients: clientsMap,
      principalHasAudit: false,
    });
    const [vCt, vSt] = InMemoryTransport.createLinkedPair();
    const vClient = new Client({ name: 'batch-viewer', version: '1.3.0' });
    await Promise.all([viewerSrv.server.connect(vSt), vClient.connect(vCt)]);
    try {
      const healthRes = await vClient.callTool({
        name: 'npm_batch_fleet_audit',
        arguments: { mode: 'health', concurrency: 2 },
      });
      expect(healthRes.isError).not.toBe(true);
      expect((healthRes.structuredContent as { data: { succeeded: number } }).data.succeeded).toBe(
        2
      );

      const deniedAudit = await vClient.callTool({
        name: 'npm_batch_fleet_audit',
        arguments: { mode: 'audit' },
      });
      const deniedBody = deniedAudit.structuredContent as { ok: boolean; status: string };
      expect(deniedBody.ok).toBe(false);
      expect(deniedBody.status).toBe('REFUSED');
    } finally {
      await vClient.close();
      await viewerSrv.server.close();
    }

    // SecOps principal (has npm:audit): audit succeeds
    const secSrv = createNpmMcpServer({
      runtime,
      clients: clientsMap,
      principalHasAudit: true,
    });
    const [sCt, sSt] = InMemoryTransport.createLinkedPair();
    const sClient = new Client({ name: 'batch-secops', version: '1.3.0' });
    await Promise.all([secSrv.server.connect(sSt), sClient.connect(sCt)]);
    try {
      const auditRes = await sClient.callTool({
        name: 'npm_batch_fleet_audit',
        arguments: { mode: 'both', concurrency: 2, per_instance_timeout_ms: 5000 },
      });
      expect(auditRes.isError).not.toBe(true);
      expect((auditRes.structuredContent as { data: { succeeded: number } }).data.succeeded).toBe(
        2
      );

      const defaultArgsRes = await sClient.callTool({
        name: 'npm_batch_fleet_audit',
        arguments: { instances: ['prod-1'] },
      });
      expect(
        (defaultArgsRes.structuredContent as { data: { total: number; succeeded: number } }).data
      ).toMatchObject({ total: 1, succeeded: 1 });
    } finally {
      await sClient.close();
      await secSrv.server.close();
    }

    const emptyReport = await runFleetBatchAudit([]);
    expect(emptyReport.total).toBe(0);
    expect(emptyReport.p95LatencyMs).toBe(0);
    expect(emptyReport.maxLatencyMs).toBe(0);
    expect(emptyReport.mode).toBe('health');

    // Clamp bounds, deterministic alphabetical ordering, npmVersion, latency budget & p95 invariants
    const clampedLo = await runFleetBatchAudit(
      [makeStubNpmClient('zeta', 'ok'), makeStubNpmClient('alpha', 'ok')],
      { mode: 'health', concurrency: 0, perInstanceTimeoutMs: 100 }
    );
    expect(clampedLo.concurrency).toBe(1);
    expect(clampedLo.perInstanceTimeoutMs).toBe(500);
    expect(clampedLo.results.map((r) => r.instanceId)).toEqual(['alpha', 'zeta']);
    expect(clampedLo.results[0]?.npmVersion).toBe('2.17.1');
    expect(clampedLo.results[0]?.withinBudget).toBe(true);
    expect(clampedLo.budgetBreached).toBe(0);
    expect(clampedLo.totalDurationMs).toBeGreaterThanOrEqual(0);
    expect(clampedLo.totalDurationMs).toBeLessThan(10_000);

    const clampedHi = await runFleetBatchAudit(
      [makeStubNpmClient('b-slow', 'slow'), makeStubNpmClient('a-fast', 'ok')],
      { mode: 'health', concurrency: 99, perInstanceTimeoutMs: 500 }
    );
    expect(clampedHi.concurrency).toBe(10);
    expect(clampedHi.timedOut).toBe(1);
    expect(clampedHi.budgetBreached).toBe(1);
    expect(clampedHi.maxLatencyMs).toBeGreaterThanOrEqual(450);
    expect(clampedHi.p95LatencyMs).toBeGreaterThanOrEqual(450);
    const slowRes = clampedHi.results.find((r) => r.instanceId === 'b-slow');
    expect(slowRes?.withinBudget).toBe(false);
    expect(slowRes?.error).toMatch(/exceeded latency budget of 500ms/);

    const clampedMaxBudget = await runFleetBatchAudit([makeStubNpmClient('solo', 'ok')], {
      mode: 'health',
      perInstanceTimeoutMs: 999_999,
    });
    expect(clampedMaxBudget.perInstanceTimeoutMs).toBe(60_000);

    const baseClient = makeStubNpmClient('str-err', 'ok');
    const stringThrowClient = {
      ...baseClient,
      getVersion: () =>
        ({
          then: (_res: unknown, rej: (e: unknown) => void) => {
            rej('non-error-throw');
          },
        }) as unknown as ReturnType<NpmClient['getVersion']>,
    } as NpmClient;
    const strReport = await runFleetBatchAudit([stringThrowClient], { mode: 'health' });
    expect(strReport.failed).toBe(1);
    expect(strReport.results[0]?.error).toContain('non-error-throw');
  });
});
