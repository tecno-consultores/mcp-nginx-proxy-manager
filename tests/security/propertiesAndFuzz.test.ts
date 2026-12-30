// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { describe, expect, it } from 'vitest';
import { InstanceCircuitBreaker, type CircuitState } from '../../src/client/circuitBreaker.js';
import {
  NpmSecurityError,
  NpmTransportError,
  NpmValidationError,
} from '../../src/security/errors.js';
import { matchedProtectedDomains } from '../../src/security/guardrails.js';
import {
  canonicalizeIpLiteral,
  isBlockedNonPublicIp,
  isIpInCidr,
  isLinkLocalOrMetadataIp,
  isLocalOrPrivateIp,
  isValidCidrOrIp,
} from '../../src/security/ipCidr.js';
import { REDACTED, redactOutbound } from '../../src/security/redactor.js';
import {
  validateForwardDomainName,
  validateHostOrIp,
  validateHostname,
  validateLocationPath,
  validateStrictUserId,
} from '../../src/security/validators.js';
import {
  HybridSafeModePlanner,
  computeSnapshotSha256,
  type SignedDestructivePlan,
} from '../../src/services/safeMode.js';

interface SeededRng {
  readonly nextUint32: () => number;
  readonly int: (min: number, maxInclusive: number) => number;
  readonly pick: <T>(items: readonly T[]) => T;
}

function createSeededRng(initialSeed: number): SeededRng {
  let state = initialSeed >>> 0;
  const nextUint32 = (): number => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return (t ^ (t >>> 14)) >>> 0;
  };
  const int = (min: number, maxInclusive: number): number =>
    min + (nextUint32() % (maxInclusive - min + 1));
  const pick = <T>(items: readonly T[]): T => items[nextUint32() % items.length]!;
  return { nextUint32, int, pick };
}

function randomIpv4(rng: SeededRng): string {
  return `${rng.int(0, 255)}.${rng.int(0, 255)}.${rng.int(0, 255)}.${rng.int(0, 255)}`;
}

function randomIpv6Groups(rng: SeededRng): number[] {
  return Array.from({ length: 8 }, () => rng.int(0, 0xffff));
}

function formatFullIpv6(groups: readonly number[]): string {
  return groups.map((g) => g.toString(16).padStart(4, '0')).join(':');
}

function formatShortIpv6(groups: readonly number[]): string {
  return groups.map((g) => g.toString(16)).join(':');
}

const FUZZ_CHARS = 'abcdefghijklmnopqrstuvwxyz0123456789.:/-_@$\'"\\;{}[]%?# \t\r\n\0~+=';

function randomFuzzString(rng: SeededRng, maxLen: number): string {
  const len = rng.int(0, maxLen);
  let out = '';
  for (let i = 0; i < len; i += 1) {
    out += FUZZ_CHARS[rng.int(0, FUZZ_CHARS.length - 1)]!;
  }
  return out;
}

const SAFE_LABEL_CHARS = 'abcdefghijklmnopqrstuvwxyz0123456789';

function randomDnsLabel(rng: SeededRng, minLen = 2, maxLen = 10): string {
  const len = rng.int(minLen, maxLen);
  let out = '';
  for (let i = 0; i < len; i += 1) {
    out += SAFE_LABEL_CHARS[rng.int(0, SAFE_LABEL_CHARS.length - 1)]!;
  }
  return out;
}

const SENSITIVE_SAMPLE_KEYS = [
  'password',
  'token',
  'secret',
  'authorization',
  'private_key',
  'dns_provider_credentials',
  'signing_secret',
  'api_key',
] as const;

function buildRandomNestedSecretTree(
  rng: SeededRng,
  depth: number,
  canaries: string[]
): Record<string, unknown> {
  const node: Record<string, unknown> = {};
  const fieldCount = rng.int(2, 5);
  for (let i = 0; i < fieldCount; i += 1) {
    const roll = rng.int(0, 5);
    const canary = `CANARY_${rng.nextUint32().toString(16)}_SECRET`;
    if (roll === 0) {
      canaries.push(canary);
      node[rng.pick(SENSITIVE_SAMPLE_KEYS)] = canary;
    } else if (roll === 1) {
      canaries.push(canary);
      node[`hdr_${i}`] = `prefix Bearer ${canary} suffix`;
    } else if (roll === 2) {
      canaries.push(canary);
      node[`pem_${i}`] = `-----BEGIN PRIVATE KEY-----\n${canary}\n-----END PRIVATE KEY-----`;
    } else if (roll === 3 && depth > 0) {
      node[`nested_${i}`] = buildRandomNestedSecretTree(rng, depth - 1, canaries);
    } else if (roll === 4 && depth > 0) {
      node[`arr_${i}`] = [buildRandomNestedSecretTree(rng, depth - 1, canaries), `ok-${i}`, i];
    } else {
      node[`safe_${i}`] = `public-value-${rng.int(1, 999)}`;
    }
  }
  return node;
}

function expectSecurityCode(fn: () => unknown, expectedCode: string): void {
  try {
    fn();
    expect.unreachable(`expected NpmSecurityError(${expectedCode})`);
  } catch (err) {
    expect(err).toBeInstanceOf(NpmSecurityError);
    expect((err as NpmSecurityError).code).toBe(expectedCode);
  }
}

interface ModelPlan {
  readonly plan: SignedDestructivePlan;
  readonly snapshotSha: string;
}

function pruneModelMaps(
  modelActive: Map<string, ModelPlan>,
  modelConsumed: Map<string, number>,
  clock: number
): void {
  for (const [id, entry] of modelActive.entries()) {
    if (clock > entry.plan.expiresAtMs) {
      modelActive.delete(id);
    }
  }
  for (const [nonce, exp] of modelConsumed.entries()) {
    if (clock > exp) {
      modelConsumed.delete(nonce);
    }
  }
}

function computeNextBreakerState(
  state: CircuitState,
  clock: number,
  openedAtMs: number,
  resetMs: number
): CircuitState {
  if (state === 'OPEN' && clock - openedAtMs >= resetMs) {
    return 'HALF_OPEN';
  }
  return state;
}

describe('L14 Enterprise Property-Based, Metamorphic, Bounded Fuzzing & Stateful MBT Suite', () => {
  it('L14-PBT-01 enforces ipCidr reflexivity, prefix monotonicity, IPv4-mapped parity, zero /0 trailing-slash bypasses, and fuzz crash-freedom', () => {
    const rng = createSeededRng(0x11a0001 ^ 0x51a7c0de);

    // 1. 120 random IPv4 CIDR property trials
    for (let i = 0; i < 120; i += 1) {
      const ip = randomIpv4(rng);
      const net = randomIpv4(rng);
      const p1 = rng.int(0, 32);
      const p2 = rng.int(p1, 32);

      // Reflexivity & canonical idempotence
      expect(canonicalizeIpLiteral(ip)).toBe(ip);
      expect(canonicalizeIpLiteral(`::ffff:${ip}`)).toBe(ip);
      expect(isIpInCidr(ip, `${ip}/32`)).toBe(true);
      expect(isIpInCidr(ip, `${ip}/${p1}`)).toBe(true);

      // Prefix monotonicity: narrower CIDR match implies broader CIDR match
      if (isIpInCidr(ip, `${net}/${p2}`)) {
        expect(isIpInCidr(ip, `${net}/${p1}`)).toBe(true);
      }

      // IPv4-mapped IPv6 parity & <96 rejection
      expect(isValidCidrOrIp(`${net}/${p1}`)).toBe(true);
      expect(isValidCidrOrIp(`::ffff:${net}/${96 + p1}`)).toBe(true);
      expect(isIpInCidr(`::ffff:${ip}`, `${net}/${p1}`)).toBe(isIpInCidr(ip, `${net}/${p1}`));
      expect(isIpInCidr(ip, `::ffff:${net}/${96 + p1}`)).toBe(isIpInCidr(ip, `${net}/${p1}`));
      const badMappedPrefix = rng.int(0, 95);
      expect(isValidCidrOrIp(`::ffff:${net}/${badMappedPrefix}`)).toBe(false);
      expect(isIpInCidr(ip, `::ffff:${net}/${badMappedPrefix}`)).toBe(false);

      // Zero trailing-slash or malformed prefix allow-all bypasses
      for (const badSuffix of ['', ' ', '-1', 'abc', '33', '999', '+8', '8.5']) {
        expect(isValidCidrOrIp(`${net}/${badSuffix}`)).toBe(false);
        expect(isIpInCidr(ip, `${net}/${badSuffix}`)).toBe(false);
      }
    }

    // 2. 60 random pure IPv6 canonicalization invariance & idempotence trials
    for (let i = 0; i < 60; i += 1) {
      const groups = randomIpv6Groups(rng);
      // Avoid accidental IPv4-mapped prefix 0:0:0:0:0:ffff:...
      if (groups[0] === 0 && groups[5] === 0xffff) {
        groups[0] = 0x2001;
      }
      const full = formatFullIpv6(groups);
      const shortForm = formatShortIpv6(groups);
      const cFull = canonicalizeIpLiteral(full);
      const cShort = canonicalizeIpLiteral(shortForm.toUpperCase());
      const cBracket = canonicalizeIpLiteral(`[${shortForm}]`);
      expect(cFull).toBe(full);
      expect(cShort).toBe(cFull);
      expect(cBracket).toBe(cFull);
      expect(canonicalizeIpLiteral(cFull!)).toBe(cFull);
    }

    // 3. 60 random 169.254.x.y metadata encapsulation invariants across all transition prefixes
    for (let i = 0; i < 60; i += 1) {
      const hi = rng.int(0, 255);
      const lo = rng.int(0, 255);
      const v4 = `169.254.${hi}.${lo}`;
      const hexLo = ((hi << 8) | lo).toString(16).padStart(4, '0');
      for (const encoded of [
        v4,
        `::ffff:${v4}`,
        `::ffff:0:${v4}`,
        `64:ff9b::${v4}`,
        `64:ff9b:1::${v4}`,
        `2002:a9fe:${hexLo}::1`,
      ]) {
        expect(isLinkLocalOrMetadataIp(encoded)).toBe(true);
        expect(isBlockedNonPublicIp(encoded)).toBe(true);
      }
    }

    // 4. 200 bounded fuzz inputs: never crash and fail closed on invalid strings
    for (let i = 0; i < 200; i += 1) {
      const a = randomFuzzString(rng, 40);
      const b = randomFuzzString(rng, 40);
      const canon = canonicalizeIpLiteral(a);
      expect(typeof isIpInCidr(a, b)).toBe('boolean');
      expect(typeof isBlockedNonPublicIp(a)).toBe('boolean');
      expect(typeof isLinkLocalOrMetadataIp(a)).toBe('boolean');
      expect(typeof isLocalOrPrivateIp(a)).toBe('boolean');
      if (canon === null) {
        expect(isBlockedNonPublicIp(a)).toBe(true);
        expect(isLinkLocalOrMetadataIp(a)).toBe(true);
        expect(isLocalOrPrivateIp(a)).toBe(false);
      }
    }
  });

  it('L14-PBT-02 fuzzes validators for injection refusal and validates positive host/port/path/userId invariants', () => {
    const rng = createSeededRng(0x2026cafe);
    const forbiddenTokens = ['@', "'", '"', '$', ';', '{', '}', '\\', '\r', '\n', '\0', ' '];

    // 1. 120 positive & negative forward_domain_name + hostname + location + userId trials
    for (let i = 0; i < 120; i += 1) {
      const host = `${randomDnsLabel(rng)}.${randomDnsLabel(rng)}.example`;
      const port = rng.int(1, 65535);
      const pathSeg = `/${randomDnsLabel(rng)}/${randomDnsLabel(rng)}`;
      expect(validateHostname(host)).toBe(host);
      expect(validateLocationPath(pathSeg)).toBe(pathSeg);
      expect(validateForwardDomainName(`${host}:${port}${pathSeg}`)).toBe(
        `${host}:${port}${pathSeg}`
      );

      const badPort = rng.int(65536, 99999);
      expect(() => validateForwardDomainName(`${host}:${badPort}`)).toThrow(NpmValidationError);

      const badTok = rng.pick(forbiddenTokens);
      expect(() => validateForwardDomainName(`${host}:${port}/${badTok}x`)).toThrow(
        NpmValidationError
      );
      expect(() => validateHostname(`${host}${badTok}`)).toThrow(NpmValidationError);

      const uid = rng.int(1, 1_000_000);
      expect(validateStrictUserId(uid)).toBe(String(uid));
      expect(validateStrictUserId(String(uid))).toBe(String(uid));

      // Non-canonical inet_aton IPv4 literals (decimal int, hex, octal, mixed-radix) must always fail closed
      const a = rng.int(1, 223);
      const b = rng.int(0, 255);
      const c = rng.int(0, 255);
      const d = rng.int(1, 254);
      const intVal = ((a << 24) | (b << 16) | (c << 8) | d) >>> 0;
      for (const nonCanonical of [
        String(intVal),
        `0x${intVal.toString(16)}`,
        `0${intVal.toString(8)}`,
        `0x${a.toString(16)}.${b}.${c}.${d}`,
        `${a}.${b}.${c}.0x${d.toString(16)}`,
        `0${a.toString(8)}.${b}.${c}.${d}`,
      ]) {
        expect(() => validateHostname(nonCanonical)).toThrow(NpmValidationError);
        expect(() => validateHostOrIp(nonCanonical)).toThrow(NpmValidationError);
        expect(() => validateForwardDomainName(nonCanonical)).toThrow(NpmValidationError);
      }
    }

    // 2. 150 random fuzz strings across all 4 validators must either succeed safely or throw NpmValidationError only
    for (let i = 0; i < 150; i += 1) {
      const fuzz = randomFuzzString(rng, 48);
      for (const fn of [
        () => validateForwardDomainName(fuzz),
        () => validateHostname(fuzz, true),
        () => validateLocationPath(fuzz),
        () => validateStrictUserId(fuzz),
      ]) {
        try {
          const out = fn();
          expect(typeof out).toBe('string');
        } catch (err) {
          expect(err).toBeInstanceOf(NpmValidationError);
        }
      }
    }
  });

  it('L14-PBT-03 proves redactor metamorphic idempotence and zero canary leakage across 100 random nested trees', () => {
    const rng = createSeededRng(0xbeef11e0);
    for (let i = 0; i < 100; i += 1) {
      const canaries: string[] = [];
      const tree = buildRandomNestedSecretTree(rng, 3, canaries);
      const once = redactOutbound(tree);
      const twice = redactOutbound(once);
      expect(twice).toEqual(once);

      const serialized = JSON.stringify(once);
      for (const canary of canaries) {
        expect(serialized).not.toContain(canary);
      }
      if (canaries.length > 0) {
        expect(serialized).toContain(REDACTED);
      }
    }
  });

  it('L14-PBT-04 proves guardrails wildcard bidirectional symmetry and canonical IPv4/IPv6 matching', () => {
    const rng = createSeededRng(0x77aa55cc);
    for (let i = 0; i < 80; i += 1) {
      const sub = randomDnsLabel(rng);
      const base = `${randomDnsLabel(rng)}.net`;
      const fqdn = `${sub}.${base}`;
      const wild = `*.${base}`;

      // Bidirectional wildcard symmetry & apex exclusion
      expect(matchedProtectedDomains([fqdn], [wild])).toEqual([wild]);
      expect(matchedProtectedDomains([wild], [fqdn])).toEqual([fqdn]);
      expect(matchedProtectedDomains([base], [wild])).toEqual([]);

      // Canonical IPv4-mapped & IPv6 equivalence
      const ip4 = randomIpv4(rng);
      expect(matchedProtectedDomains([`::ffff:${ip4}`], [ip4])).toEqual([ip4]);
      const groups = randomIpv6Groups(rng);
      if (groups[0] === 0 && groups[5] === 0xffff) {
        groups[0] = 0x2001;
      }
      const full = formatFullIpv6(groups);
      const bracketed = `[${formatShortIpv6(groups).toUpperCase()}]`;
      expect(matchedProtectedDomains([bracketed], [full])).toEqual([full]);
    }
  });

  it('L14-MBT-05 validates HybridSafeModePlanner state machine against a reference model over 250 seeded steps', () => {
    const rng = createSeededRng(0x900df00d);
    let clock = 1_700_000_000_000;
    const planner = new HybridSafeModePlanner({
      signingSecret: 'seeded-mbt-signing-secret-32-bytes!',
      now: () => clock,
    });

    const modelActive = new Map<string, ModelPlan>();
    const modelConsumed = new Map<string, number>();
    const history: ModelPlan[] = [];

    for (let step = 0; step < 250; step += 1) {
      const action = rng.int(0, 7);
      let synced = true;
      if (action <= 1 || history.length === 0) {
        const ttl = rng.int(1, 600);
        const snap = { id: step + 1, rev: rng.int(1, 100) };
        const plan = planner.createPlan({
          instanceId: 'default',
          action: 'delete',
          resourcePath: '/nginx/proxy-hosts',
          targetId: step + 1,
          previewSnapshot: snap,
          ttlSeconds: ttl,
        });
        pruneModelMaps(modelActive, modelConsumed, clock);
        const clampedTtl = Math.min(Math.max(10, ttl), 300);
        expect(plan.expiresAtMs - plan.createdAtMs).toBe(clampedTtl * 1000);
        const record: ModelPlan = { plan, snapshotSha: computeSnapshotSha256(snap) };
        modelActive.set(plan.planId, record);
        history.push(record);
      } else if (action === 2) {
        clock += rng.int(0, 120_000);
        synced = false;
      } else if (action === 3) {
        const entry = rng.pick(history);
        const expired = clock > entry.plan.expiresAtMs;
        const alreadyConsumed = modelConsumed.has(entry.plan.nonce) && !expired;
        pruneModelMaps(modelActive, modelConsumed, clock);
        if (expired) {
          expectSecurityCode(
            () =>
              planner.verifyAndConsume(entry.plan, {
                approvalMode: 'code-only',
                approvalCode: entry.plan.approvalCode,
              }),
            'PLAN_EXPIRED'
          );
        } else if (alreadyConsumed) {
          expectSecurityCode(
            () =>
              planner.verifyAndConsume(entry.plan, {
                approvalMode: 'code-only',
                approvalCode: entry.plan.approvalCode,
              }),
            'PLAN_REPLAY'
          );
        } else {
          planner.verifyAndConsume(entry.plan, {
            approvalMode: 'auto',
            approvalCode: entry.plan.approvalCode,
            liveSnapshotSha256: entry.snapshotSha,
          });
          modelActive.delete(entry.plan.planId);
          modelConsumed.set(entry.plan.nonce, entry.plan.expiresAtMs);
        }
      } else if (action === 4) {
        const entry = rng.pick(history);
        pruneModelMaps(modelActive, modelConsumed, clock);
        expectSecurityCode(
          () =>
            planner.verifyAndConsume(
              { ...entry.plan, targetId: entry.plan.targetId + 1 },
              { approvalMode: 'code-only', approvalCode: entry.plan.approvalCode }
            ),
          'INVALID_PLAN_SIGNATURE'
        );
      } else if (action === 5) {
        const entry = rng.pick(history);
        const expired = clock > entry.plan.expiresAtMs;
        const replayed = modelConsumed.has(entry.plan.nonce) && !expired;
        if (!expired && !replayed) {
          pruneModelMaps(modelActive, modelConsumed, clock);
          expectSecurityCode(
            () =>
              planner.verifyAndConsume(entry.plan, {
                approvalMode: 'code-only',
                approvalCode: entry.plan.approvalCode,
                liveSnapshotSha256: computeSnapshotSha256({ drifted: step }),
              }),
            'PLAN_SNAPSHOT_DRIFT'
          );
        } else {
          synced = false;
        }
      } else if (action === 6) {
        const entry = rng.pick(history);
        const expired = clock > entry.plan.expiresAtMs;
        const replayed = modelConsumed.has(entry.plan.nonce) && !expired;
        if (!expired && !replayed) {
          const wrongCode = entry.plan.approvalCode === '00000000' ? '11111111' : '00000000';
          pruneModelMaps(modelActive, modelConsumed, clock);
          expectSecurityCode(
            () =>
              planner.verifyAndConsume(entry.plan, {
                approvalMode: 'code-only',
                approvalCode: wrongCode,
              }),
            'APPROVAL_REQUIRED'
          );
        } else {
          synced = false;
        }
      } else {
        planner.pruneExpired(clock);
        pruneModelMaps(modelActive, modelConsumed, clock);
      }

      if (synced) {
        expect(planner.getActivePlanCount()).toBe(modelActive.size);
        expect(planner.getConsumedNonceCount()).toBe(modelConsumed.size);
      }
    }
  });

  it('L14-MBT-06 validates InstanceCircuitBreaker state machine invariants over 250 seeded steps', () => {
    const rng = createSeededRng(0xc14c017b);
    for (let trial = 0; trial < 5; trial += 1) {
      let clock = 50_000;
      const threshold = rng.int(1, 5);
      const resetMs = rng.int(1_000, 10_000);
      const breaker = new InstanceCircuitBreaker({
        failureThreshold: threshold,
        resetTimeoutMs: resetMs,
        now: () => clock,
      });

      let state: CircuitState = 'CLOSED';
      let consecutiveFailures = 0;
      let openedAtMs = 0;

      for (let step = 0; step < 50; step += 1) {
        const op = rng.int(0, 3);
        if (op === 0) {
          breaker.recordSuccess();
          consecutiveFailures = 0;
          state = 'CLOSED';
        } else if (op === 1) {
          // InstanceCircuitBreaker.recordFailure checks `this.state === 'HALF_OPEN'`
          // using current internal state (transition only runs in getState / assertCanRequest)
          breaker.recordFailure();
          consecutiveFailures += 1;
          if (state === 'HALF_OPEN' || consecutiveFailures >= threshold) {
            state = 'OPEN';
            openedAtMs = clock;
          }
        } else if (op === 2) {
          clock += rng.int(0, resetMs * 2);
        } else {
          state = computeNextBreakerState(state, clock, openedAtMs, resetMs);
          if (state === 'OPEN') {
            expect(() => breaker.assertCanRequest('edge')).toThrow(NpmTransportError);
          } else {
            expect(() => breaker.assertCanRequest('edge')).not.toThrow();
          }
        }

        state = computeNextBreakerState(state, clock, openedAtMs, resetMs);
        expect(breaker.getState()).toBe(state);
        expect(breaker.getConsecutiveFailures()).toBe(consecutiveFailures);
      }
    }
  });
});
