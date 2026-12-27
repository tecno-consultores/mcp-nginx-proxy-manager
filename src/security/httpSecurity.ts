// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as path from 'node:path';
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

  private selectBucket(isMutation: boolean): {
    readonly map: Map<string, number[]>;
    readonly limit: number;
  } {
    return isMutation
      ? { map: this.mutationBuckets, limit: this.maxMutations }
      : { map: this.readBuckets, limit: this.maxReads };
  }

  private maybeSweep(now: number, cutoff: number): void {
    const totalKeys = this.readBuckets.size + this.mutationBuckets.size;
    if (now - this.lastSweepMs < this.windowMs && totalKeys < this.maxTrackedKeys) {
      return;
    }
    this.lastSweepMs = now;
    pruneExpiredKeys(this.readBuckets, cutoff);
    pruneExpiredKeys(this.mutationBuckets, cutoff);
  }

  getTrackedKeyCount(): number {
    return this.readBuckets.size + this.mutationBuckets.size;
  }

  allow(clientKey: string, isMutation = false, cost = 1): boolean {
    const { map, limit } = this.selectBucket(isMutation);
    const now = this.nowMs();
    const cutoff = now - this.windowMs;
    this.maybeSweep(now, cutoff);
    const recent = (map.get(clientKey) ?? []).filter((ts) => ts > cutoff);
    const slots = Math.max(1, Math.floor(cost));
    if (recent.length + slots > limit) {
      map.set(clientKey, recent);
      return false;
    }
    appendSlots(recent, now, slots);
    map.set(clientKey, recent);
    return true;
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

export type AuditSinkFn = (record: HttpAuditRecord) => void;

function openAppend0600NoFollow(filePath: string): number {
  const flags =
    fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_APPEND | fs.constants.O_NOFOLLOW;
  const fd = fs.openSync(filePath, flags, 0o600);
  fs.fchmodSync(fd, 0o600);
  return fd;
}

export function createNdjsonAuditSink(filePath: string): AuditSinkFn {
  const resolved = path.resolve(filePath);
  const dir = path.dirname(resolved);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  return (record: HttpAuditRecord) => {
    const safe = redactOutbound(record);
    const line = `${JSON.stringify(safe)}\n`;
    const fd = openAppend0600NoFollow(resolved);
    try {
      fs.writeFileSync(fd, line, 'utf8');
    } finally {
      fs.closeSync(fd);
    }
  };
}

export function formatRedactedErrorLog(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  return redactErrorMessage(raw).slice(0, 300);
}
