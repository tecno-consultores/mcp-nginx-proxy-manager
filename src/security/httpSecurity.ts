// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as path from 'node:path';
import { NpmSecurityError } from './errors.js';
import { assertNoSymlinkPathComponent } from './fileGuard.js';
import { redactErrorMessage, redactOutbound } from './redactor.js';

export interface RateLimitOptions {
  readonly maxReadsPerMinute?: number;
  readonly maxMutationsPerMinute?: number;
  readonly windowMs?: number;
  readonly maxTrackedKeys?: number;
  readonly nowMs?: () => number;
}

const RATE_LIMIT_DEFAULTS = {
  maxReadsPerMinute: 60,
  maxMutationsPerMinute: 15,
  windowMs: 60_000,
  maxTrackedKeys: 10_000,
  nowMs: Date.now,
};

function pruneExpiredKeys(map: Map<string, number[]>, cutoff: number): void {
  for (const [key, timestamps] of map.entries()) {
    const active = timestamps.filter((ts) => ts > cutoff);
    if (active.length === 0) {
      map.delete(key);
    } else {
      map.set(key, active);
    }
  }
}

function peekOldestTimestamp(map: Map<string, number[]>): number {
  const step = map.values().next();
  if (step.done) {
    return Number.POSITIVE_INFINITY;
  }
  return step.value[0] ?? Number.POSITIVE_INFINITY;
}

function evictFirstEntry(map: Map<string, number[]>): void {
  const step = map.keys().next();
  if (!step.done) {
    map.delete(step.value);
  }
}

function refreshBucketEntry(map: Map<string, number[]>, key: string, recent: number[]): void {
  map.delete(key);
  map.set(key, recent);
}

function trimExistingBucket(
  map: Map<string, number[]>,
  key: string,
  existing: readonly number[],
  cutoff: number
): number[] {
  const active = existing.filter((ts) => ts > cutoff);
  if (active.length === 0) {
    map.delete(key);
  } else if (active.length < existing.length) {
    map.set(key, active);
  }
  return active;
}

function needsNewKey(map: Map<string, number[]>, key: string, slots: number): number {
  return slots > 0 && !map.has(key) ? 1 : 0;
}

interface DualPlan {
  readonly clientKey: string;
  readonly now: number;
  readonly rSlots: number;
  readonly mSlots: number;
  readonly recentReads: number[];
  readonly recentMuts: number[];
}

export class HttpSlidingWindowRateLimiter {
  private readonly maxReads: number;
  private readonly maxMutations: number;
  private readonly windowMs: number;
  private readonly maxTrackedKeys: number;
  private readonly nowMs: () => number;
  private readonly readBuckets = new Map<string, number[]>();
  private readonly mutationBuckets = new Map<string, number[]>();
  private lastSweepMs = 0;

  constructor(options: RateLimitOptions = {}) {
    const cfg = { ...RATE_LIMIT_DEFAULTS, ...options };
    this.maxReads = Math.max(1, cfg.maxReadsPerMinute);
    this.maxMutations = Math.max(1, cfg.maxMutationsPerMinute);
    this.windowMs = Math.max(1_000, cfg.windowMs);
    this.maxTrackedKeys = Math.max(16, cfg.maxTrackedKeys);
    this.nowMs = cfg.nowMs;
  }

  private maybeSweep(now: number, cutoff: number): void {
    if (now - this.lastSweepMs < this.windowMs) {
      return;
    }
    this.lastSweepMs = now;
    pruneExpiredKeys(this.readBuckets, cutoff);
    pruneExpiredKeys(this.mutationBuckets, cutoff);
  }

  private evictForCapacity(incomingNewKeys: number): void {
    while (this.getTrackedKeyCount() + incomingNewKeys > this.maxTrackedKeys) {
      const readTs = peekOldestTimestamp(this.readBuckets);
      const mutTs = peekOldestTimestamp(this.mutationBuckets);
      evictFirstEntry(readTs <= mutTs ? this.readBuckets : this.mutationBuckets);
    }
  }

  private getActiveTimestamps(
    map: Map<string, number[]>,
    clientKey: string,
    cutoff: number
  ): number[] {
    const existing = map.get(clientKey);
    return existing ? trimExistingBucket(map, clientKey, existing, cutoff) : [];
  }

  private readRecentIfNeeded(
    map: Map<string, number[]>,
    clientKey: string,
    slots: number,
    cutoff: number
  ): number[] {
    return slots > 0 ? this.getActiveTimestamps(map, clientKey, cutoff) : [];
  }

  private fitsCapacity(plan: DualPlan): boolean {
    return (
      plan.recentReads.length + plan.rSlots <= this.maxReads &&
      plan.recentMuts.length + plan.mSlots <= this.maxMutations
    );
  }

  private commitDualPlan(plan: DualPlan): void {
    const needed =
      needsNewKey(this.readBuckets, plan.clientKey, plan.rSlots) +
      needsNewKey(this.mutationBuckets, plan.clientKey, plan.mSlots);
    this.evictForCapacity(needed);
    if (plan.rSlots > 0) {
      appendSlots(plan.recentReads, plan.now, plan.rSlots);
      refreshBucketEntry(this.readBuckets, plan.clientKey, plan.recentReads);
    }
    if (plan.mSlots > 0) {
      appendSlots(plan.recentMuts, plan.now, plan.mSlots);
      refreshBucketEntry(this.mutationBuckets, plan.clientKey, plan.recentMuts);
    }
  }

  getTrackedKeyCount(): number {
    return this.readBuckets.size + this.mutationBuckets.size;
  }

  allowDual(clientKey: string, readCost: number, mutationCost: number): boolean {
    const rSlots = Math.max(0, Math.floor(readCost));
    const mSlots = Math.max(0, Math.floor(mutationCost));
    if (rSlots === 0 && mSlots === 0) {
      return true;
    }
    const now = this.nowMs();
    const cutoff = now - this.windowMs;
    this.maybeSweep(now, cutoff);
    const plan: DualPlan = {
      clientKey,
      now,
      rSlots,
      mSlots,
      recentReads: this.readRecentIfNeeded(this.readBuckets, clientKey, rSlots, cutoff),
      recentMuts: this.readRecentIfNeeded(this.mutationBuckets, clientKey, mSlots, cutoff),
    };
    if (!this.fitsCapacity(plan)) {
      return false;
    }
    this.commitDualPlan(plan);
    return true;
  }

  allow(clientKey: string, isMutation = false, cost = 1): boolean {
    const slots = Math.max(1, Math.floor(cost));
    return isMutation ? this.allowDual(clientKey, 0, slots) : this.allowDual(clientKey, slots, 0);
  }
}

function appendSlots(bucket: number[], now: number, slots: number): void {
  for (let i = 0; i < slots; i += 1) {
    bucket.push(now);
  }
}

export interface HttpAuditRecord {
  readonly ts: string;
  readonly method: string;
  readonly path: string;
  readonly status: number;
  readonly clientIp: string;
  readonly principalId: string;
  readonly tool?: string;
  readonly resource?: string;
  readonly targetId?: string | number;
  readonly durationMs: number;
  readonly error?: string;
}

export interface AuditSinkFn {
  (record: HttpAuditRecord): void;
  readonly flush?: () => Promise<void>;
}

const AUDIT_APPEND_FLAGS =
  fs.constants.O_WRONLY |
  fs.constants.O_CREAT |
  fs.constants.O_APPEND |
  fs.constants.O_NOFOLLOW |
  fs.constants.O_NONBLOCK;

async function appendNdjsonLine0600(resolved: string, dir: string, line: string): Promise<void> {
  assertNoSymlinkPathComponent(dir);
  const fh = await fs.promises.open(resolved, AUDIT_APPEND_FLAGS, 0o600);
  try {
    const st = await fh.stat();
    if (!st.isFile()) {
      throw new NpmSecurityError(
        `Audit log target is not a regular file: ${resolved}`,
        'NOT_A_FILE'
      );
    }
    await fh.chmod(0o600);
    await fh.writeFile(line, 'utf8');
  } finally {
    await fh.close();
  }
}

export function createNdjsonAuditSink(
  filePath: string,
  onError?: (err: unknown) => void
): AuditSinkFn {
  const resolved = path.resolve(filePath);
  const dir = path.dirname(resolved);
  assertNoSymlinkPathComponent(dir);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  let queue: Promise<void> = Promise.resolve();
  const emit = (record: HttpAuditRecord): void => {
    const line = `${JSON.stringify(redactOutbound(record))}\n`;
    queue = queue
      .then(() => appendNdjsonLine0600(resolved, dir, line))
      .catch((err: unknown) => {
        onError?.(err);
      });
  };
  return Object.assign(emit, { flush: () => queue });
}

export function formatRedactedErrorLog(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  return redactErrorMessage(raw).slice(0, 300);
}
