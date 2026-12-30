// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { describe, expect, it } from 'vitest';
import { NpmClient } from '../../src/client/npmClient.js';
import { loadRuntimeConfig, type RuntimeConfig } from '../../src/config/inventory.js';
import { NpmSecurityError, NpmValidationError } from '../../src/security/errors.js';
import {
  GuardrailRefusalError,
  assertAccountMutationAllowed,
  assertAdvancedConfigAllowed,
  assertAuditScopeAllowed,
  assertCertExportAllowed,
  assertIncomingProtectedDomainsClear,
  assertNotSelfAccount,
  assertNotTokenOracle,
  assertProtectedDependentsClear,
  assertProtectedDomainsClear,
  assertStreamTargetClear,
  assertWriteGates,
  isAccountOrSettingsPath,
  matchedProtectedDomains,
} from '../../src/security/guardrails.js';
import {
  HybridSafeModePlanner,
  computeSnapshotSha256,
  executeWithRollback,
} from '../../src/services/safeMode.js';
import { FakeNpmServer } from '../fakeNpmServer.js';

function makeRuntime(
  overrides: Record<string, string> = {},
  warnFn?: (msg: string) => void
): RuntimeConfig {
  return loadRuntimeConfig(
    {
      NPM_URL: 'http://npm.protected.local:81',
      NPM_EMAIL: 'agent@example.com',
      NPM_PASSWORD: 'correct-secret',
      NPM_PROTECTED_DOMAINS: '*.corp.net',
      ...overrides,
    },
    warnFn
  );
}

function expectRefusal(fn: () => unknown, control: string): void {
  try {
    fn();
    expect.unreachable(`expected GuardrailRefusalError(${control})`);
  } catch (err) {
    expect(err).toBeInstanceOf(GuardrailRefusalError);
    const refusal = err as GuardrailRefusalError;
    expect(refusal.control).toBe(control);
    expect(refusal.message.length).toBeGreaterThan(5);
    expect(refusal.remedy.length).toBeGreaterThan(5);
    expect(refusal.code).toBe(`GUARDRAIL_${control}`);
  }
}

async function expectRefusalAsync(promise: Promise<unknown>, control: string): Promise<void> {
  try {
    await promise;
    expect.unreachable(`expected GuardrailRefusalError(${control})`);
  } catch (err) {
    expect(err).toBeInstanceOf(GuardrailRefusalError);
    const refusal = err as GuardrailRefusalError;
    expect(refusal.control).toBe(control);
    expect(refusal.message.length).toBeGreaterThan(5);
    expect(refusal.remedy.length).toBeGreaterThan(5);
  }
}

describe('REQ-011, REQ-033 & REQ-035: S1-S8 Layered Guardrails Anti-Bypass Matrix', () => {
  it('REQ-011 matches protected domains with bidirectional wildcards while excluding apex', () => {
    expect(matchedProtectedDomains([' APP.CORP.NET. '], ['*.corp.net'])).toEqual(['*.corp.net']);
    expect(matchedProtectedDomains(['*.protected.local'], ['npm.protected.local'])).toEqual([
      'npm.protected.local',
    ]);
    // Apex is NOT covered by *.corp.net per Nginx semantics
    expect(matchedProtectedDomains(['corp.net'], ['*.corp.net'])).toEqual([]);
    expect(matchedProtectedDomains(['.corp.net'], ['*.corp.net'])).toEqual([]);
    expect(matchedProtectedDomains('not-an-array', ['*.corp.net'])).toEqual([]);
    expect(matchedProtectedDomains([123, 'app.corp.net'], ['*.corp.net'])).toEqual(['*.corp.net']);
    // ANY domain match protects the whole host
    expect(
      matchedProtectedDomains(['spare.example.com', 'npm.protected.local'], ['npm.protected.local'])
    ).toEqual(['npm.protected.local']);
    // Canonical IPv4-mapped & expanded/bracketed IPv6 S1 bypass attempts are blocked
    expect(matchedProtectedDomains(['::ffff:127.0.0.1'], ['127.0.0.1'])).toEqual(['127.0.0.1']);
    expect(matchedProtectedDomains(['[::ffff:7f00:1]'], ['127.0.0.1'])).toEqual(['127.0.0.1']);
    expect(matchedProtectedDomains(['0:0:0:0:0:0:0:1'], ['::1'])).toEqual([
      '0000:0000:0000:0000:0000:0000:0000:0001',
    ]);
    expect(matchedProtectedDomains(['[::1]'], ['::1'])).toEqual([
      '0000:0000:0000:0000:0000:0000:0000:0001',
    ]);
  });

  it('REQ-011 & REQ-033 enforces D13 /tokens oracle, write gates, npm:audit scope, S6, S8, and advanced_config latch', () => {
    for (const tokenBypass of [
      '/tokens',
      ' /TOKENS/2fa ',
      '//tokens',
      '///tokens/2fa',
      '/tokens?foo=1',
      '/tokens#frag',
      '/%74okens',
      '/tokens%2F2fa',
      '/nginx/../tokens',
      '/nginx/..',
      '/nginx/.',
      '/nginx/%2e%2e/tokens',
      '/%zz',
      '/foo%3f/../tokens',
      '/foo%23/../tokens',
      '/tokens\\2fa',
      '/tokens%5c2fa',
      '/tok\tens',
      '/nginx/.\t./tokens',
      '/tokens%09',
    ]) {
      expectRefusal(() => assertNotTokenOracle(tokenBypass), 'D13');
    }
    expect(() => assertNotTokenOracle('/nginx/proxy-hosts')).not.toThrow();

    const roRuntime = makeRuntime();
    const inst = roRuntime.instances.get('default')!;
    expectRefusal(() => assertWriteGates({ runtime: roRuntime, instance: inst }), 'READ_ONLY');

    const rwRuntime = makeRuntime({ NPM_ALLOW_WRITES: 'true' });
    const rwInst = rwRuntime.instances.get('default')!;
    expectRefusal(
      () => assertWriteGates({ runtime: rwRuntime, instance: { ...rwInst, allowWrites: false } }),
      'INSTANCE_READ_ONLY'
    );
    expectRefusal(
      () => assertWriteGates({ runtime: rwRuntime, instance: rwInst, principalHasMutate: false }),
      'RBAC_MUTATE_DENIED'
    );
    expect(() =>
      assertWriteGates({ runtime: rwRuntime, instance: rwInst, principalHasMutate: true })
    ).not.toThrow();

    // REQ-033: npm:audit scope gate
    expectRefusal(() => assertAuditScopeAllowed(false), 'RBAC_AUDIT_DENIED');
    expect(() => assertAuditScopeAllowed(true)).not.toThrow();
    expect(() => assertAuditScopeAllowed()).not.toThrow();

    // advanced_config latch on host & nested locations
    expectRefusal(
      () => assertAdvancedConfigAllowed(roRuntime, 'proxy_pass http://169.254.169.254;'),
      'ADVANCED_CONFIG'
    );
    expectRefusal(
      () => assertAdvancedConfigAllowed(roRuntime, '', [{ advanced_config: 'alias /etc/;' }]),
      'ADVANCED_CONFIG'
    );
    expect(() =>
      assertAdvancedConfigAllowed(roRuntime, '   \t\n  ', [{ advanced_config: '  ' }])
    ).not.toThrow();
    const advRuntime = makeRuntime({ NPM_ALLOW_ADVANCED_CONFIG: 'true' });
    expect(() => assertAdvancedConfigAllowed(advRuntime, 'add_header X-Test 1;')).not.toThrow();

    // S6 path-prefix latch on /users & /settings with canonicalization & traversal/percent fail-closed
    for (const s6Path of [
      '/users',
      '/users/2/2fa',
      '//users/2',
      '/USERS/2',
      '/%75sers/2',
      '/users%2f2',
      '/users?expand=1',
      '/settings/default-site',
      '/settings#default',
      '/%73ettings/default-site',
    ]) {
      expect(isAccountOrSettingsPath(s6Path), s6Path).toBe(true);
      expectRefusal(() => assertAccountMutationAllowed(roRuntime, s6Path), 'S6');
    }
    expect(isAccountOrSettingsPath('/nginx/proxy-hosts')).toBe(false);
    expect(() => assertAccountMutationAllowed(roRuntime, '/nginx/proxy-hosts')).not.toThrow();
    const accRuntime = makeRuntime({ NPM_ALLOW_ACCOUNT_MUTATION: 'true' });
    expect(() => assertAccountMutationAllowed(accRuntime, '/users/2')).not.toThrow();
    for (const malformedS6 of [
      '/users/..',
      '/users/.',
      '/nginx/../users',
      '/%zz',
      '/foo%3f/../users/2',
      '/foo%23/../settings/1',
      '/users\\2',
      '/users%5c2',
      '/us\ters/2',
      '/settings%0d/1',
    ]) {
      expectRefusal(() => isAccountOrSettingsPath(malformedS6), 'S6');
      expectRefusal(() => assertAccountMutationAllowed(accRuntime, malformedS6), 'S6');
    }

    // S8 cert export latch
    expectRefusal(() => assertCertExportAllowed(roRuntime), 'S8');
    expect(() =>
      assertCertExportAllowed(makeRuntime({ NPM_ALLOW_CERT_EXPORT: 'true' }))
    ).not.toThrow();
  });

  it('REQ-011 & REQ-035 enforces non-overridable S7 (including missing email) and complete S1 on create/update/streams/deps', async () => {
    const fake = new FakeNpmServer();
    const runtime = makeRuntime({ NPM_ALLOW_WRITES: 'true' });
    const inst = runtime.instances.get('default')!;
    const client = new NpmClient(inst, {
      fetchFn: fake.createFetch(),
    });

    // S7: 'me' refused without round-trip; user 1 matches email; user 2 passes; missing email fails closed; traversal rejected
    const callsBefore = fake.requestCount;
    await expectRefusalAsync(assertNotSelfAccount(client, 'me'), 'S7');
    expect(fake.requestCount).toBe(callsBefore);
    await expectRefusalAsync(assertNotSelfAccount(client, 1), 'S7');
    await expect(assertNotSelfAccount(client, 2)).resolves.toBeUndefined();
    fake.users.set(3, { id: 3, name: 'No Email User' });
    await expectRefusalAsync(assertNotSelfAccount(client, 3), 'S7');
    await expect(assertNotSelfAccount(client, '../tokens')).rejects.toThrow(NpmValidationError);
    await expect(assertNotSelfAccount(client, '999999999999999999999999')).rejects.toThrow(
      NpmValidationError
    );
    await expect(assertNotSelfAccount(client, Number.MAX_SAFE_INTEGER + 1)).rejects.toThrow(
      NpmValidationError
    );

    // S7 & S1 fail closed with GuardrailRefusalError (not raw TypeError) when upstream returns null/non-object
    const nullUpstreamClient = new NpmClient(inst, {
      fetchFn: async (input) => {
        const u = input instanceof URL ? input.toString() : '';
        if (u.endsWith('/api/tokens')) {
          return new Response(JSON.stringify({ token: 'tok' }), { status: 200 });
        }
        return new Response('null', { status: 200 });
      },
    });
    await expectRefusalAsync(assertNotSelfAccount(nullUpstreamClient, 2), 'S7');
    await expectRefusalAsync(
      assertProtectedDomainsClear(nullUpstreamClient, runtime, 'proxy-hosts', 1),
      'S1'
    );

    // S1 incoming domain & stream target guards (create/update protection)
    expectRefusal(
      () => assertIncomingProtectedDomainsClear(runtime, inst, ['npm.protected.local'], 'create'),
      'S1'
    );
    expectRefusal(
      () => assertIncomingProtectedDomainsClear(runtime, inst, ['api.corp.net'], 'update'),
      'S1'
    );
    expect(() =>
      assertIncomingProtectedDomainsClear(runtime, inst, ['safe.example.com'], 'create')
    ).not.toThrow();
    expectRefusal(
      () => assertStreamTargetClear(runtime, inst, 'npm.protected.local', 'stream'),
      'S1'
    );
    // S1 stream guard fails closed on missing, non-string, or blank forwarding_host, and blocks IPv4-mapped/IPv6 bypass
    expectRefusal(() => assertStreamTargetClear(runtime, inst, undefined, 'stream'), 'S1');
    expectRefusal(() => assertStreamTargetClear(runtime, inst, '   ', 'stream'), 'S1');
    const ipInst = { ...inst, protectedDomains: ['127.0.0.1', '::1'] };
    expectRefusal(
      () => assertStreamTargetClear(runtime, ipInst, '::ffff:127.0.0.1', 'stream'),
      'S1'
    );
    expectRefusal(() => assertStreamTargetClear(runtime, ipInst, '[::1]', 'stream'), 'S1');
    expect(() => assertStreamTargetClear(runtime, inst, '10.0.0.20', 'stream')).not.toThrow();

    // S1 live-state check blocks protected proxy host #2 and stream targeting protected host, allows #1
    await expectRefusalAsync(assertProtectedDomainsClear(client, runtime, 'proxy-hosts', 2), 'S1');
    const host1 = await assertProtectedDomainsClear(client, runtime, 'proxy-hosts', 1);
    expect(host1.id).toBe(1);

    fake.streams.set(5, {
      id: 5,
      incoming_port: 8443,
      forwarding_host: 'npm.protected.local',
      forwarding_port: 81,
    });
    await expectRefusalAsync(assertProtectedDomainsClear(client, runtime, 'streams', 5), 'S1');
    fake.streams.set(6, { id: 6, incoming_port: 8444 });
    await expectRefusalAsync(assertProtectedDomainsClear(client, runtime, 'streams', 6), 'S1');
    fake.streams.delete(5);
    fake.streams.delete(6);
    await expect(assertProtectedDomainsClear(client, runtime, 'streams', 1)).resolves.toBeDefined();

    // S1 fail-closed on malformed proxy host lacking domain_names
    fake.proxyHosts.set(9, { id: 9 });
    await expectRefusalAsync(assertProtectedDomainsClear(client, runtime, 'proxy-hosts', 9), 'S1');

    // S1 fail-closed when upstream returns non-array for reverse dependency host list
    const malformedListClient = new NpmClient(inst, {
      fetchFn: async (input) => {
        const u = input instanceof URL ? input.toString() : '';
        if (u.endsWith('/api/tokens')) {
          return new Response(JSON.stringify({ token: 'tok' }), { status: 200 });
        }
        return new Response(JSON.stringify({ unexpected: 'object' }), { status: 200 });
      },
    });
    await expectRefusalAsync(
      assertProtectedDependentsClear(malformedListClient, runtime, 'access-lists', 1),
      'S1'
    );

    // S1 reverse dependency scan blocks deleting cert #2 and access list #1 used by protected host #2
    await expectRefusalAsync(
      assertProtectedDependentsClear(client, runtime, 'certificates', 2),
      'S1'
    );
    await expectRefusalAsync(
      assertProtectedDependentsClear(client, runtime, 'access-lists', 1),
      'S1'
    );
    // Cert #1 is only bound to non-protected hosts
    await expect(
      assertProtectedDependentsClear(client, runtime, 'certificates', 1)
    ).resolves.toBeUndefined();

    // Redirection, dead host & stream reverse dep scans
    fake.redirectionHosts.set(99, {
      id: 99,
      domain_names: ['npm.protected.local'],
      certificate_id: 99,
    });
    await expectRefusalAsync(
      assertProtectedDependentsClear(client, runtime, 'certificates', 99),
      'S1'
    );
    fake.redirectionHosts.delete(99);
    fake.deadHosts.set(99, { id: 99, domain_names: ['npm.protected.local'], certificate_id: 98 });
    await expectRefusalAsync(
      assertProtectedDependentsClear(client, runtime, 'certificates', 98),
      'S1'
    );
    fake.deadHosts.delete(99);
    fake.streams.set(99, { id: 99, forwarding_host: 'npm.protected.local', certificate_id: 97 });
    await expectRefusalAsync(
      assertProtectedDependentsClear(client, runtime, 'certificates', 97),
      'S1'
    );
    fake.streams.delete(99);

    // S1 reverse dependency scan fails closed when matching dependent host/stream has missing/invalid domain_names or forwarding_host
    fake.proxyHosts.set(88, { id: 88, certificate_id: 77 });
    await expectRefusalAsync(
      assertProtectedDependentsClear(client, runtime, 'certificates', 77),
      'S1'
    );
    fake.proxyHosts.delete(88);

    fake.redirectionHosts.set(88, { id: 88, domain_names: 'not-array', certificate_id: 76 });
    await expectRefusalAsync(
      assertProtectedDependentsClear(client, runtime, 'certificates', 76),
      'S1'
    );
    fake.redirectionHosts.delete(88);

    fake.streams.set(88, { id: 88, certificate_id: 75 });
    await expectRefusalAsync(
      assertProtectedDependentsClear(client, runtime, 'certificates', 75),
      'S1'
    );
    fake.streams.delete(88);

    fake.streams.set(89, { id: 89, forwarding_host: '   ', certificate_id: 74 });
    await expectRefusalAsync(
      assertProtectedDependentsClear(client, runtime, 'certificates', 74),
      'S1'
    );
    fake.streams.delete(89);

    // Non-object entry inside host list is ignored safely
    const listWithNullClient = new NpmClient(inst, {
      fetchFn: async (input) => {
        const u = input instanceof URL ? input.toString() : '';
        if (u.endsWith('/api/tokens')) {
          return new Response(JSON.stringify({ token: 'tok' }), { status: 200 });
        }
        const payload = JSON.stringify([null, { id: 1, access_list_id: 99, domain_names: [] }]);
        return new Response(payload, { status: 200 });
      },
    });
    await expect(
      assertProtectedDependentsClear(listWithNullClient, runtime, 'access-lists', 50)
    ).resolves.toBeUndefined();

    // Explicit NPM_ALLOW_PROTECTED_DOMAIN_OVERRIDE=true overrides S1 without deprecation warning
    const warnings1: string[] = [];
    const overrideRuntime = makeRuntime({ NPM_ALLOW_PROTECTED_DOMAIN_OVERRIDE: 'true' }, (m) =>
      warnings1.push(m)
    );
    expect(warnings1).toEqual([]);
    await expect(
      assertProtectedDomainsClear(client, overrideRuntime, 'proxy-hosts', 2)
    ).resolves.toBeDefined();
    await expect(
      assertProtectedDependentsClear(client, overrideRuntime, 'certificates', 2)
    ).resolves.toBeUndefined();
    expect(() =>
      assertIncomingProtectedDomainsClear(overrideRuntime, inst, ['npm.protected.local'], 'create')
    ).not.toThrow();
    expect(() =>
      assertStreamTargetClear(overrideRuntime, inst, 'npm.protected.local', 'stream')
    ).not.toThrow();

    // Deprecated alias NPM_ALLOW_SELF_MUTATION=true emits stderr warning and overrides S1
    const warnings2: string[] = [];
    const legacyRuntime = makeRuntime({ NPM_ALLOW_SELF_MUTATION: 'true' }, (m) =>
      warnings2.push(m)
    );
    expect(warnings2.join('\n')).toContain('NPM_ALLOW_PROTECTED_DOMAIN_OVERRIDE');
    expect(legacyRuntime.allowProtectedDomainOverride).toBe(true);
  });
});

describe('REQ-012, REQ-032 & REQ-036: Hybrid Safe Mode HMAC Planner, Drift Check, TTL Eviction & Rollback', () => {
  it('REQ-012, REQ-032 & REQ-036 enforces >=32-char signingSecret, HMAC, TTL eviction, snapshot drift, and anti-replay', () => {
    expect(() => new HybridSafeModePlanner({ signingSecret: 'too-short' })).toThrow(
      NpmSecurityError
    );

    // Default random signingSecret, ttlSeconds < 10 clamping, and explicitApproved: true
    const defaultPlanner = new HybridSafeModePlanner();
    const shortPlan = defaultPlanner.createPlan({
      instanceId: 'default',
      action: 'delete',
      resourcePath: '/nginx/proxy-hosts',
      targetId: 7,
      previewSnapshot: { id: 7 },
      ttlSeconds: 3, // clamped to 10s
    });
    expect(shortPlan.expiresAtMs - shortPlan.createdAtMs).toBe(10_000);
    defaultPlanner.verifyAndConsume(shortPlan, {
      approvalMode: 'elicitation-required',
      explicitApproved: true,
    });
    expect(defaultPlanner.getConsumedNonceCount()).toBe(1);

    let clock = 1_000_000;
    const planner = new HybridSafeModePlanner({
      signingSecret: 'unit-test-hmac-secret-32-bytes-long',
      now: () => clock,
    });
    const plan = planner.createPlan({
      instanceId: 'default',
      action: 'delete',
      resourcePath: '/nginx/proxy-hosts',
      targetId: 1,
      previewSnapshot: { id: 1, domain_names: ['a.example.com'] },
      ttlSeconds: 600, // clamped to 300
    });
    const planDefaultTtl = planner.createPlan({
      instanceId: 'default',
      action: 'delete',
      resourcePath: '/nginx/proxy-hosts',
      targetId: 2,
      previewSnapshot: { id: 2, domain_names: ['b.example.com'] },
    });
    expect(plan.expiresAtMs - plan.createdAtMs).toBe(300_000);
    expect(planDefaultTtl.expiresAtMs - planDefaultTtl.createdAtMs).toBe(300_000);
    expect(plan.snapshotSha256).not.toBe(planDefaultTtl.snapshotSha256);
    expect(plan.approvalCode).toMatch(/^[0-9A-F]{8}$/);
    expect(planner.getPlan(plan.planId)?.planId).toBe(plan.planId);
    expect(planner.getActivePlanCount()).toBe(2);

    // Tampered signature or field rejected with INVALID_PLAN_SIGNATURE
    try {
      planner.verifyAndConsume(
        { ...plan, targetId: 999 },
        { approvalMode: 'code-only', approvalCode: plan.approvalCode }
      );
      expect.unreachable();
    } catch (err) {
      expect((err as NpmSecurityError).code).toBe('INVALID_PLAN_SIGNATURE');
      expect((err as NpmSecurityError).message).toContain('HMAC');
    }

    // REQ-036: Live snapshot drift between plan and apply rejected with PLAN_SNAPSHOT_DRIFT
    try {
      planner.verifyAndConsume(plan, {
        approvalMode: 'code-only',
        approvalCode: plan.approvalCode,
        liveSnapshotSha256: computeSnapshotSha256({ id: 1, domain_names: ['drifted.example.com'] }),
      });
      expect.unreachable();
    } catch (err) {
      expect((err as NpmSecurityError).code).toBe('PLAN_SNAPSHOT_DRIFT');
    }

    // Wrong approval code / missing elicitation / auto missing both rejected with APPROVAL_REQUIRED
    try {
      planner.verifyAndConsume(plan, { approvalMode: 'code-only', approvalCode: 'WRONG' });
      expect.unreachable();
    } catch (err) {
      expect((err as NpmSecurityError).code).toBe('APPROVAL_REQUIRED');
      expect((err as NpmSecurityError).message).toContain('code-only');
    }
    expect(() =>
      planner.verifyAndConsume(plan, {
        approvalMode: 'elicitation-required',
        explicitApproved: false,
      })
    ).toThrow(NpmSecurityError);
    expect(() => planner.verifyAndConsume(plan, { approvalMode: 'auto' })).toThrow(
      NpmSecurityError
    );

    // Expired plan rejected with PLAN_EXPIRED
    try {
      planner.verifyAndConsume(plan, {
        approvalMode: 'code-only',
        approvalCode: plan.approvalCode,
        nowMs: clock + 300_001,
      });
      expect.unreachable();
    } catch (err) {
      expect((err as NpmSecurityError).code).toBe('PLAN_EXPIRED');
      expect((err as NpmSecurityError).message).toContain('expired');
    }

    // Valid consume with matching liveSnapshotSha256 at exact expiry boundary succeeds once; replay throws PLAN_REPLAY
    planner.verifyAndConsume(plan, {
      approvalMode: 'auto',
      approvalCode: ` ${plan.approvalCode} `,
      liveSnapshotSha256: computeSnapshotSha256({ domain_names: ['a.example.com'], id: 1 }),
      nowMs: plan.expiresAtMs,
    });
    expect(planner.getConsumedNonceCount()).toBe(1);
    try {
      planner.verifyAndConsume(plan, { approvalMode: 'auto', approvalCode: plan.approvalCode });
      expect.unreachable();
    } catch (err) {
      expect((err as NpmSecurityError).code).toBe('PLAN_REPLAY');
      expect((err as NpmSecurityError).message).toContain('consumed');
    }

    // REQ-032: TTL eviction prunes both expired plans and consumed nonces
    clock += 400_000;
    planner.pruneExpired(clock);
    expect(planner.getActivePlanCount()).toBe(0);
    expect(planner.getConsumedNonceCount()).toBe(0);
  });

  it('REQ-012 executes logical rollback on apply failure, verify failure, and handles rollback error', async () => {
    const ok = await executeWithRollback({
      takeSnapshot: async () => ({ id: 1 }),
      apply: async () => ({ updated: true }),
      verify: async () => true,
      rollback: async () => undefined,
    });
    expect(ok.applied).toBe(true);
    expect(ok.verified).toBe(true);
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
    expect(verifyFail.verified).toBe(false);
    expect(verifyFail.rolledBack).toBe(true);
    expect(verifyFail.failureReason).toContain('Post-mutation verification failed');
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
    expect(applyFailAndRbFail.verified).toBe(false);
    expect(applyFailAndRbFail.rolledBack).toBe(false);
    expect(applyFailAndRbFail.rollbackError).toContain('rollback also failed');
    expect(applyFailAndRbFail.failureReason).toContain('upstream 500');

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
