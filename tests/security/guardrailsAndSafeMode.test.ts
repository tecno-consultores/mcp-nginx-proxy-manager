// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { describe, expect, it } from 'vitest';
import { NpmClient } from '../../src/client/npmClient.js';
import { loadRuntimeConfig, type RuntimeConfig } from '../../src/config/inventory.js';
import {
  GuardrailRefusalError,
  assertAccountMutationAllowed,
  assertAdvancedConfigAllowed,
  assertCertExportAllowed,
  assertNotSelfAccount,
  assertNotTokenOracle,
  assertProtectedDependentsClear,
  assertProtectedDomainsClear,
  assertWriteGates,
  matchedProtectedDomains,
} from '../../src/security/guardrails.js';
import { NpmSecurityError } from '../../src/security/errors.js';
import { HybridSafeModePlanner, executeWithRollback } from '../../src/services/safeMode.js';
import { FakeNpmServer } from '../fakeNpmServer.js';

function makeRuntime(overrides: Record<string, string> = {}): RuntimeConfig {
  return loadRuntimeConfig({
    NPM_URL: 'http://npm.protected.local:81',
    NPM_EMAIL: 'agent@example.com',
    NPM_PASSWORD: 'correct-secret',
    NPM_PROTECTED_DOMAINS: '*.corp.net',
    ...overrides,
  });
}

describe('REQ-011: S1-S8 Layered Guardrails Anti-Bypass Matrix', () => {
  it('REQ-011 matches protected domains with bidirectional wildcards while excluding apex', () => {
    expect(matchedProtectedDomains(['app.corp.net'], ['*.corp.net'])).toEqual(['*.corp.net']);
    expect(matchedProtectedDomains(['*.protected.local'], ['npm.protected.local'])).toEqual([
      'npm.protected.local',
    ]);
    // Apex is NOT covered by *.corp.net per Nginx semantics
    expect(matchedProtectedDomains(['corp.net'], ['*.corp.net'])).toEqual([]);
    expect(matchedProtectedDomains('not-an-array', ['*.corp.net'])).toEqual([]);
    // ANY domain match protects the whole host
    expect(
      matchedProtectedDomains(['spare.example.com', 'npm.protected.local'], ['npm.protected.local'])
    ).toEqual(['npm.protected.local']);
  });

  it('REQ-011 enforces D13 /tokens oracle exclusion, write gates, S6, S8, and advanced_config latch', () => {
    expect(() => assertNotTokenOracle('/tokens')).toThrow(GuardrailRefusalError);
    expect(() => assertNotTokenOracle('/tokens/2fa')).toThrow(GuardrailRefusalError);
    expect(() => assertNotTokenOracle('/nginx/proxy-hosts')).not.toThrow();

    const roRuntime = makeRuntime();
    const inst = roRuntime.instances.get('default')!;
    expect(() => assertWriteGates({ runtime: roRuntime, instance: inst })).toThrow(
      GuardrailRefusalError
    );

    const rwRuntime = makeRuntime({ NPM_ALLOW_WRITES: 'true' });
    const rwInst = rwRuntime.instances.get('default')!;
    expect(() =>
      assertWriteGates({ runtime: rwRuntime, instance: { ...rwInst, allowWrites: false } })
    ).toThrow(GuardrailRefusalError);
    expect(() =>
      assertWriteGates({ runtime: rwRuntime, instance: rwInst, principalHasMutate: false })
    ).toThrow(GuardrailRefusalError);
    expect(() =>
      assertWriteGates({ runtime: rwRuntime, instance: rwInst, principalHasMutate: true })
    ).not.toThrow();

    // advanced_config latch on host & nested locations
    expect(() =>
      assertAdvancedConfigAllowed(roRuntime, 'proxy_pass http://169.254.169.254;')
    ).toThrow(GuardrailRefusalError);
    expect(() =>
      assertAdvancedConfigAllowed(roRuntime, '', [{ advanced_config: 'alias /etc/;' }])
    ).toThrow(GuardrailRefusalError);
    const advRuntime = makeRuntime({ NPM_ALLOW_ADVANCED_CONFIG: 'true' });
    expect(() => assertAdvancedConfigAllowed(advRuntime, 'add_header X-Test 1;')).not.toThrow();

    // S6 path-prefix latch on /users & /settings
    expect(() => assertAccountMutationAllowed(roRuntime, '/users')).toThrow(GuardrailRefusalError);
    expect(() => assertAccountMutationAllowed(roRuntime, '/users/2/2fa')).toThrow(
      GuardrailRefusalError
    );
    expect(() => assertAccountMutationAllowed(roRuntime, '/settings/default-site')).toThrow(
      GuardrailRefusalError
    );
    const accRuntime = makeRuntime({ NPM_ALLOW_ACCOUNT_MUTATION: 'true' });
    expect(() => assertAccountMutationAllowed(accRuntime, '/users/2')).not.toThrow();

    // S8 cert export latch
    expect(() => assertCertExportAllowed(roRuntime)).toThrow(GuardrailRefusalError);
    expect(() =>
      assertCertExportAllowed(makeRuntime({ NPM_ALLOW_CERT_EXPORT: 'true' }))
    ).not.toThrow();
  });

  it('REQ-011 enforces non-overridable S7 self-account lock and S1 live-state + reverse dependency scan', async () => {
    const fake = new FakeNpmServer();
    const runtime = makeRuntime({ NPM_ALLOW_WRITES: 'true' });
    const client = new NpmClient(runtime.instances.get('default')!, {
      fetchFn: fake.createFetch(),
    });

    // S7: 'me' refused without round-trip; user 1 matches email; user 2 passes
    const callsBefore = fake.requestCount;
    await expect(assertNotSelfAccount(client, 'me')).rejects.toThrow(GuardrailRefusalError);
    expect(fake.requestCount).toBe(callsBefore);
    await expect(assertNotSelfAccount(client, 1)).rejects.toThrow(GuardrailRefusalError);
    await expect(assertNotSelfAccount(client, 2)).resolves.toBeUndefined();

    // S1 live-state check blocks protected proxy host #2, allows non-protected #1
    await expect(assertProtectedDomainsClear(client, runtime, 'proxy-hosts', 2)).rejects.toThrow(
      GuardrailRefusalError
    );
    const host1 = await assertProtectedDomainsClear(client, runtime, 'proxy-hosts', 1);
    expect(host1.id).toBe(1);

    // S1 fail-closed on malformed proxy host lacking domain_names
    fake.proxyHosts.set(9, { id: 9 });
    await expect(assertProtectedDomainsClear(client, runtime, 'proxy-hosts', 9)).rejects.toThrow(
      GuardrailRefusalError
    );
    // Streams may legitimately omit domain_names
    await expect(assertProtectedDomainsClear(client, runtime, 'streams', 1)).resolves.toBeDefined();

    // S1 reverse dependency scan blocks deleting cert #2 and access list #1 used by protected host #2
    await expect(
      assertProtectedDependentsClear(client, runtime, 'certificates', 2)
    ).rejects.toThrow(GuardrailRefusalError);
    await expect(
      assertProtectedDependentsClear(client, runtime, 'access-lists', 1)
    ).rejects.toThrow(GuardrailRefusalError);
    // Cert #1 is only bound to non-protected hosts
    await expect(
      assertProtectedDependentsClear(client, runtime, 'certificates', 1)
    ).resolves.toBeUndefined();

    // Explicit NPM_ALLOW_SELF_MUTATION=true overrides S1
    const selfMutRuntime = makeRuntime({ NPM_ALLOW_SELF_MUTATION: 'true' });
    await expect(
      assertProtectedDomainsClear(client, selfMutRuntime, 'proxy-hosts', 2)
    ).resolves.toBeDefined();
    await expect(
      assertProtectedDependentsClear(client, selfMutRuntime, 'certificates', 2)
    ).resolves.toBeUndefined();
  });
});

describe('REQ-012: Hybrid Safe Mode HMAC Planner & Logical Rollback', () => {
  it('REQ-012 verifies HMAC signature, TTL <= 300s, single-use nonce anti-replay, and adaptive approvals', () => {
    const clock = 1_000_000;
    const planner = new HybridSafeModePlanner({
      signingSecret: 'unit-test-hmac-secret-32-bytes-long',
      now: () => clock,
    });
    const plan = planner.createPlan({
      instanceId: 'default',
      action: 'delete',
      resourcePath: '/nginx/proxy-hosts',
      targetId: 1,
      previewSnapshot: { id: 1 },
      ttlSeconds: 600, // clamped to 300
    });
    expect(plan.expiresAtMs - plan.createdAtMs).toBe(300_000);
    expect(planner.getPlan(plan.planId)?.planId).toBe(plan.planId);

    // Tampered signature rejected
    expect(() =>
      planner.verifyAndConsume(
        { ...plan, signatureHex: '00'.repeat(32) },
        { approvalMode: 'code-only', approvalCode: plan.approvalCode }
      )
    ).toThrow(NpmSecurityError);

    // Wrong approval code / missing elicitation / auto missing both rejected
    expect(() =>
      planner.verifyAndConsume(plan, { approvalMode: 'code-only', approvalCode: 'WRONG' })
    ).toThrow(NpmSecurityError);
    expect(() =>
      planner.verifyAndConsume(plan, {
        approvalMode: 'elicitation-required',
        explicitApproved: false,
      })
    ).toThrow(NpmSecurityError);
    expect(() => planner.verifyAndConsume(plan, { approvalMode: 'auto' })).toThrow(
      NpmSecurityError
    );

    // Expired plan rejected
    expect(() =>
      planner.verifyAndConsume(plan, {
        approvalMode: 'code-only',
        approvalCode: plan.approvalCode,
        nowMs: clock + 301_000,
      })
    ).toThrow(NpmSecurityError);

    // Valid consume succeeds once, replay rejected
    planner.verifyAndConsume(plan, { approvalMode: 'auto', approvalCode: plan.approvalCode });
    expect(() =>
      planner.verifyAndConsume(plan, { approvalMode: 'auto', approvalCode: plan.approvalCode })
    ).toThrow(NpmSecurityError);
  });

  it('REQ-012 executes logical rollback on apply failure, verify failure, and handles rollback error', async () => {
    const ok = await executeWithRollback({
      takeSnapshot: async () => ({ id: 1 }),
      apply: async () => ({ updated: true }),
      verify: async () => true,
      rollback: async () => undefined,
    });
    expect(ok.applied).toBe(true);
    expect(ok.rolledBack).toBe(false);

    let restored: Record<string, unknown> | null = null;
    const verifyFail = await executeWithRollback({
      takeSnapshot: async () => ({ id: 1, old: true }),
      apply: async () => ({ updated: true }),
      verify: async () => false,
      rollback: async (snap) => {
        restored = snap;
      },
    });
    expect(verifyFail.applied).toBe(false);
    expect(verifyFail.rolledBack).toBe(true);
    expect(restored).toEqual({ id: 1, old: true });

    const applyFailAndRbFail = await executeWithRollback({
      takeSnapshot: async () => ({ id: 1 }),
      apply: async () => {
        throw new Error('upstream 500');
      },
      rollback: async () => {
        throw new Error('rollback also failed');
      },
    });
    expect(applyFailAndRbFail.applied).toBe(false);
    expect(applyFailAndRbFail.rolledBack).toBe(false);
    expect(applyFailAndRbFail.rollbackError).toContain('rollback also failed');
    expect(applyFailAndRbFail.failureReason).toContain('upstream 500');

    // Non-Error throws & default verify omitted
    const okNoVerify = await executeWithRollback({
      takeSnapshot: async () => ({ id: 1 }),
      apply: async () => ({ ok: true }),
      rollback: async () => undefined,
    });
    expect(okNoVerify.applied).toBe(true);

    const nonErrorThrow = await executeWithRollback({
      takeSnapshot: async () => ({ id: 1 }),
      apply: async () => {
        // eslint-disable-next-line @typescript-eslint/only-throw-error
        throw 'plain-apply-failure';
      },
      rollback: async () => {
        // eslint-disable-next-line @typescript-eslint/only-throw-error
        throw 'plain-rollback-failure';
      },
    });
    expect(nonErrorThrow.failureReason).toBe('plain-apply-failure');
    expect(nonErrorThrow.rollbackError).toBe('plain-rollback-failure');
  });
});
