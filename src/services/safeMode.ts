// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import type { ApprovalMode } from '../config/inventory.js';
import { NpmSecurityError } from '../security/errors.js';

export const MAX_PLAN_TTL_SECONDS = 300;

export interface DestructivePlanInput {
  readonly instanceId: string;
  readonly action: string;
  readonly resourcePath: string;
  readonly targetId: number;
  readonly previewSnapshot: Readonly<Record<string, unknown>>;
  readonly ttlSeconds?: number;
}

export interface SignedDestructivePlan {
  readonly planId: string;
  readonly nonce: string;
  readonly instanceId: string;
  readonly action: string;
  readonly resourcePath: string;
  readonly targetId: number;
  readonly snapshotSha256: string;
  readonly createdAtMs: number;
  readonly expiresAtMs: number;
  readonly approvalCode: string;
  readonly signatureHex: string;
}

export interface PlanApprovalInput {
  readonly approvalMode: ApprovalMode;
  readonly approvalCode?: string;
  readonly explicitApproved?: boolean;
  readonly nowMs?: number;
}

export interface SafeRollbackCallbacks<TResult> {
  readonly takeSnapshot: () => Promise<Record<string, unknown>>;
  readonly apply: () => Promise<TResult>;
  readonly verify?: (result: TResult) => Promise<boolean>;
  readonly rollback: (snapshot: Record<string, unknown>) => Promise<void>;
}

export interface SafeRollbackReceipt<TResult> {
  readonly applied: boolean;
  readonly verified: boolean;
  readonly rolledBack: boolean;
  readonly rollbackError?: string;
  readonly result?: TResult;
  readonly failureReason?: string;
}

function sha256Hex(payload: string): string {
  return crypto.createHash('sha256').update(payload, 'utf8').digest('hex');
}

function canonicalSignatureInput(plan: Omit<SignedDestructivePlan, 'signatureHex'>): string {
  return JSON.stringify({
    planId: plan.planId,
    nonce: plan.nonce,
    instanceId: plan.instanceId,
    action: plan.action,
    resourcePath: plan.resourcePath,
    targetId: plan.targetId,
    snapshotSha256: plan.snapshotSha256,
    createdAtMs: plan.createdAtMs,
    expiresAtMs: plan.expiresAtMs,
    approvalCode: plan.approvalCode,
  });
}

function safeEqualStrings(expected: string, actual: string): boolean {
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(actual, 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function isApprovalCodeValid(plan: SignedDestructivePlan, input: PlanApprovalInput): boolean {
  return (
    typeof input.approvalCode === 'string' &&
    safeEqualStrings(plan.approvalCode, input.approvalCode.trim())
  );
}

function assertApprovalSatisfied(plan: SignedDestructivePlan, input: PlanApprovalInput): void {
  const codeOk = isApprovalCodeValid(plan, input);
  const explicitOk = input.explicitApproved === true;
  const approvedByMode: Readonly<Record<ApprovalMode, boolean>> = {
    'code-only': codeOk,
    'elicitation-required': explicitOk,
    auto: codeOk || explicitOk,
  };
  if (!approvedByMode[input.approvalMode]) {
    throw new NpmSecurityError(
      `Approval requirement not satisfied for mode "${input.approvalMode}".`,
      'APPROVAL_REQUIRED'
    );
  }
}

export class HybridSafeModePlanner {
  private readonly signingSecret: Buffer;
  private readonly now: () => number;
  private readonly plans = new Map<string, SignedDestructivePlan>();
  private readonly consumedNonces = new Set<string>();

  constructor(options: { readonly signingSecret?: string; readonly now?: () => number } = {}) {
    this.signingSecret = options.signingSecret
      ? Buffer.from(options.signingSecret, 'utf8')
      : crypto.randomBytes(32);
    this.now = options.now ?? Date.now;
  }

  createPlan(input: DestructivePlanInput): SignedDestructivePlan {
    const ttl = Math.min(
      Math.max(10, input.ttlSeconds ?? MAX_PLAN_TTL_SECONDS),
      MAX_PLAN_TTL_SECONDS
    );
    const createdAtMs = this.now();
    const unsigned: Omit<SignedDestructivePlan, 'signatureHex'> = {
      planId: `plan_${crypto.randomBytes(8).toString('hex')}`,
      nonce: crypto.randomBytes(16).toString('hex'),
      instanceId: input.instanceId,
      action: input.action,
      resourcePath: input.resourcePath,
      targetId: input.targetId,
      snapshotSha256: sha256Hex(JSON.stringify(input.previewSnapshot)),
      createdAtMs,
      expiresAtMs: createdAtMs + ttl * 1000,
      approvalCode: crypto.randomBytes(4).toString('hex').toUpperCase(),
    };
    const signatureHex = this.sign(unsigned);
    const signed: SignedDestructivePlan = { ...unsigned, signatureHex };
    this.plans.set(signed.planId, signed);
    return signed;
  }

  getPlan(planId: string): SignedDestructivePlan | undefined {
    return this.plans.get(planId);
  }

  verifyAndConsume(plan: SignedDestructivePlan, input: PlanApprovalInput): void {
    const nowMs = input.nowMs ?? this.now();
    const expectedSig = this.sign(plan);
    if (!safeEqualStrings(expectedSig, plan.signatureHex)) {
      throw new NpmSecurityError(
        'Invalid HMAC signature on destructive plan.',
        'INVALID_PLAN_SIGNATURE'
      );
    }
    if (nowMs > plan.expiresAtMs) {
      throw new NpmSecurityError('Destructive plan has expired (TTL <= 300s).', 'PLAN_EXPIRED');
    }
    if (this.consumedNonces.has(plan.nonce)) {
      throw new NpmSecurityError('Destructive plan nonce was already consumed.', 'PLAN_REPLAY');
    }
    assertApprovalSatisfied(plan, input);
    this.consumedNonces.add(plan.nonce);
    this.plans.delete(plan.planId);
  }

  private sign(plan: Omit<SignedDestructivePlan, 'signatureHex'>): string {
    return crypto
      .createHmac('sha256', this.signingSecret)
      .update(canonicalSignatureInput(plan), 'utf8')
      .digest('hex');
  }
}

async function attemptRollback(
  rollback: (snapshot: Record<string, unknown>) => Promise<void>,
  snapshot: Record<string, unknown>
): Promise<{ readonly rolledBack: boolean; readonly rollbackError?: string }> {
  try {
    await rollback(snapshot);
    return { rolledBack: true };
  } catch (err) {
    return {
      rolledBack: false,
      rollbackError: err instanceof Error ? err.message : String(err),
    };
  }
}

export async function executeWithRollback<TResult>(
  callbacks: SafeRollbackCallbacks<TResult>
): Promise<SafeRollbackReceipt<TResult>> {
  const snapshot = await callbacks.takeSnapshot();
  try {
    const result = await callbacks.apply();
    const verified = callbacks.verify ? await callbacks.verify(result) : true;
    if (verified) {
      return { applied: true, verified: true, rolledBack: false, result };
    }
    const rb = await attemptRollback(callbacks.rollback, snapshot);
    return {
      applied: false,
      verified: false,
      ...rb,
      failureReason: 'Post-mutation verification failed; rollback triggered.',
    };
  } catch (err) {
    const rb = await attemptRollback(callbacks.rollback, snapshot);
    return {
      applied: false,
      verified: false,
      ...rb,
      failureReason: err instanceof Error ? err.message : String(err),
    };
  }
}
