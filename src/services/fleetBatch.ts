// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { NpmClient } from '../client/npmClient.js';
import { NpmConfigError } from '../security/errors.js';
import { redactErrorMessage } from '../security/redactor.js';
import { runNpmSecurityAudit, type SecurityAuditReport } from './securityAudit.js';

export type FleetBatchMode = 'health' | 'audit' | 'both';
export type FleetInstanceOutcomeStatus = 'OK' | 'TIMEOUT' | 'ERROR';

export interface FleetBatchOptions {
  readonly mode?: FleetBatchMode;
  readonly instances?: readonly string[];
  readonly concurrency?: number;
  readonly perInstanceTimeoutMs?: number;
  readonly nowMs?: () => number;
}

export interface FleetBatchInstanceResult {
  readonly instanceId: string;
  readonly status: FleetInstanceOutcomeStatus;
  readonly latencyMs: number;
  readonly withinBudget: boolean;
  readonly npmVersion?: string;
  readonly circuitState?: string;
  readonly auditSummary?: {
    readonly totalChecks: number;
    readonly passedChecks: number;
    readonly failedChecks: number;
    readonly summary: Readonly<Record<string, number>>;
  };
  readonly error?: string;
}

export interface FleetBatchReport {
  readonly mode: FleetBatchMode;
  readonly concurrency: number;
  readonly perInstanceTimeoutMs: number;
  readonly total: number;
  readonly succeeded: number;
  readonly failed: number;
  readonly timedOut: number;
  readonly budgetBreached: number;
  readonly maxLatencyMs: number;
  readonly p95LatencyMs: number;
  readonly totalDurationMs: number;
  readonly results: readonly FleetBatchInstanceResult[];
}

const DEFAULT_CONCURRENCY = 4;
const MAX_CONCURRENCY = 10;
const MIN_BUDGET_MS = 500;
const DEFAULT_BUDGET_MS = 10_000;
const MAX_BUDGET_MS = 60_000;

class InstanceBudgetTimeoutError extends Error {
  constructor(instanceId: string, timeoutMs: number) {
    super(`Instance '${instanceId}' exceeded latency budget of ${timeoutMs}ms.`);
    this.name = 'InstanceBudgetTimeoutError';
  }
}

function clampConcurrency(raw?: number): number {
  const val = raw ?? DEFAULT_CONCURRENCY;
  return Math.min(Math.max(1, Math.trunc(val)), MAX_CONCURRENCY);
}

function clampBudgetMs(raw?: number): number {
  const val = raw ?? DEFAULT_BUDGET_MS;
  return Math.min(Math.max(MIN_BUDGET_MS, Math.trunc(val)), MAX_BUDGET_MS);
}

function selectTargetClients(
  clients: readonly NpmClient[],
  requestedIds?: readonly string[]
): readonly NpmClient[] {
  const byId = new Map(clients.map((c) => [c.config.id, c]));
  if (requestedIds === undefined || requestedIds.length === 0) {
    return [...clients].toSorted((a, b) => a.config.id.localeCompare(b.config.id));
  }
  const unique = [...new Set(requestedIds)];
  const selected: NpmClient[] = [];
  for (const id of unique) {
    const client = byId.get(id);
    if (!client) {
      throw new NpmConfigError(`Unknown NPM instance "${id}" in batch fleet request.`);
    }
    selected.push(client);
  }
  return selected.toSorted((a, b) => a.config.id.localeCompare(b.config.id));
}

async function runWithBudget<T>(
  instanceId: string,
  timeoutMs: number,
  work: () => Promise<T>
): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeoutPromise = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(
      () => reject(new InstanceBudgetTimeoutError(instanceId, timeoutMs)),
      timeoutMs
    );
  });
  const guardedWork = work().catch((err: unknown) => {
    throw err;
  });
  try {
    return await Promise.race([guardedWork, timeoutPromise]);
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
    void guardedWork.catch(() => undefined);
  }
}

function formatAuditSummary(report: SecurityAuditReport) {
  return {
    totalChecks: report.totalChecks,
    passedChecks: report.passedChecks,
    failedChecks: report.failedChecks,
    summary: report.summary,
  };
}

async function executeInstanceProbe(
  client: NpmClient,
  mode: FleetBatchMode,
  nowMs: () => number
): Promise<Pick<FleetBatchInstanceResult, 'npmVersion' | 'auditSummary'>> {
  if (mode === 'health') {
    const ver = await client.getVersion();
    return { npmVersion: `${ver.major}.${ver.minor}.${ver.revision}` };
  }
  const audit = await runNpmSecurityAudit(client, nowMs());
  return { npmVersion: audit.npmVersion, auditSummary: formatAuditSummary(audit) };
}

function formatProbeError(
  client: NpmClient,
  err: unknown,
  latencyMs: number,
  timeoutMs: number
): FleetBatchInstanceResult {
  const isTimeout = err instanceof InstanceBudgetTimeoutError;
  return {
    instanceId: client.config.id,
    status: isTimeout ? 'TIMEOUT' : 'ERROR',
    latencyMs,
    withinBudget: !isTimeout && latencyMs <= timeoutMs,
    circuitState: client.circuitBreaker.getState(),
    error: redactErrorMessage(err instanceof Error ? err.message : String(err)),
  };
}

async function probeSingleInstance(
  client: NpmClient,
  mode: FleetBatchMode,
  timeoutMs: number,
  nowMs: () => number
): Promise<FleetBatchInstanceResult> {
  const started = performance.now();
  try {
    const payload = await runWithBudget(client.config.id, timeoutMs, () =>
      executeInstanceProbe(client, mode, nowMs)
    );
    const latencyMs = Number((performance.now() - started).toFixed(2));
    return {
      instanceId: client.config.id,
      status: 'OK',
      latencyMs,
      withinBudget: latencyMs <= timeoutMs,
      circuitState: client.circuitBreaker.getState(),
      ...payload,
    };
  } catch (err) {
    const latencyMs = Number((performance.now() - started).toFixed(2));
    return formatProbeError(client, err, latencyMs, timeoutMs);
  }
}

async function runBoundedPool<TItem, TOut>(
  items: readonly TItem[],
  concurrency: number,
  worker: (item: TItem) => Promise<TOut>
): Promise<TOut[]> {
  const results = new Array<TOut>(items.length);
  let nextIdx = 0;

  async function runWorker(): Promise<void> {
    while (nextIdx < items.length) {
      const idx = nextIdx;
      nextIdx += 1;
      results[idx] = await worker(items[idx]!);
    }
  }

  const count = Math.min(concurrency, items.length);
  await Promise.all(Array.from({ length: count }, () => runWorker()));
  return results;
}

function computeP95(latencies: readonly number[]): number {
  if (latencies.length === 0) {
    return 0;
  }
  const sorted = [...latencies].toSorted((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.ceil(sorted.length * 0.95) - 1);
  return sorted[idx] ?? 0;
}

export async function runFleetBatchAudit(
  clients: readonly NpmClient[],
  options: FleetBatchOptions = {}
): Promise<FleetBatchReport> {
  const mode: FleetBatchMode = options.mode ?? 'health';
  const concurrency = clampConcurrency(options.concurrency);
  const perInstanceTimeoutMs = clampBudgetMs(options.perInstanceTimeoutMs);
  const nowMs = options.nowMs ?? Date.now;
  const targets = selectTargetClients(clients, options.instances);

  const started = performance.now();
  const results = await runBoundedPool(targets, concurrency, (client) =>
    probeSingleInstance(client, mode, perInstanceTimeoutMs, nowMs)
  );
  const totalDurationMs = Number((performance.now() - started).toFixed(2));
  const latencies = results.map((r) => r.latencyMs);

  return {
    mode,
    concurrency,
    perInstanceTimeoutMs,
    total: results.length,
    succeeded: results.filter((r) => r.status === 'OK').length,
    failed: results.filter((r) => r.status === 'ERROR').length,
    timedOut: results.filter((r) => r.status === 'TIMEOUT').length,
    budgetBreached: results.filter((r) => !r.withinBudget).length,
    maxLatencyMs: latencies.length > 0 ? Math.max(...latencies) : 0,
    p95LatencyMs: computeP95(latencies),
    totalDurationMs,
    results,
  };
}
