// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as path from 'node:path';
import { redactErrorMessage, redactOutbound } from './redactor.js';

export interface RateLimitOptions {
  readonly maxReadsPerMinute?: number;
  readonly maxMutationsPerMinute?: number;
  readonly windowMs?: number;
  readonly nowMs?: () => number;
}

const RATE_LIMIT_DEFAULTS = {
  maxReadsPerMinute: 60,
  maxMutationsPerMinute: 15,
  windowMs: 60_000,
  nowMs: Date.now,
};

export class HttpSlidingWindowRateLimiter {
  private readonly maxReads: number;
  private readonly maxMutations: number;
  private readonly windowMs: number;
  private readonly nowMs: () => number;
  private readonly readBuckets = new Map<string, number[]>();
  private readonly mutationBuckets = new Map<string, number[]>();

  constructor(options: RateLimitOptions = {}) {
    const cfg = { ...RATE_LIMIT_DEFAULTS, ...options };
    this.maxReads = Math.max(1, cfg.maxReadsPerMinute);
    this.maxMutations = Math.max(1, cfg.maxMutationsPerMinute);
    this.windowMs = Math.max(1_000, cfg.windowMs);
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

  allow(clientKey: string, isMutation = false): boolean {
    const { map, limit } = this.selectBucket(isMutation);
    const now = this.nowMs();
    const cutoff = now - this.windowMs;
    const recent = (map.get(clientKey) ?? []).filter((ts) => ts > cutoff);
    if (recent.length >= limit) {
      map.set(clientKey, recent);
      return false;
    }
    recent.push(now);
    map.set(clientKey, recent);
    return true;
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
  readonly durationMs: number;
  readonly error?: string;
}

export type AuditSinkFn = (record: HttpAuditRecord) => void;

function openAppend0600NoFollow(filePath: string): number {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const flags =
    fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_APPEND | fs.constants.O_NOFOLLOW;
  const fd = fs.openSync(filePath, flags, 0o600);
  fs.fchmodSync(fd, 0o600);
  return fd;
}

export function createNdjsonAuditSink(filePath: string): AuditSinkFn {
  const resolved = path.resolve(filePath);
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
