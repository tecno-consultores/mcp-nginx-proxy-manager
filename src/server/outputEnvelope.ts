// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { z } from 'zod';
import { GuardrailRefusalError } from '../security/guardrails.js';
import { redactErrorMessage, redactOutbound } from '../security/redactor.js';

export const ToolStatusSchema = z.enum(['OK', 'REFUSED', 'DRY_RUN', 'ERROR']);
export type ToolStatus = z.infer<typeof ToolStatusSchema>;

export const ToolOutputEnvelopeSchema = z.object({
  ok: z.boolean(),
  tool: z.string().min(1),
  status: ToolStatusSchema,
  summary: z.string().min(1),
  data: z.record(z.string(), z.unknown()),
  warnings: z.array(z.string()),
});

export type ToolOutputEnvelope = z.infer<typeof ToolOutputEnvelopeSchema>;

export interface McpDualToolResult {
  readonly [key: string]: unknown;
  readonly isError?: boolean;
  readonly content: Array<{ readonly type: 'text'; readonly text: string }>;
  readonly structuredContent: ToolOutputEnvelope;
}

export function buildDualToolResult(envelope: ToolOutputEnvelope): McpDualToolResult {
  const scrubbed = redactOutbound(envelope);
  const validated = ToolOutputEnvelopeSchema.parse(scrubbed);
  return {
    ...(validated.status === 'ERROR' ? { isError: true } : {}),
    content: [{ type: 'text', text: JSON.stringify(validated) }],
    structuredContent: validated,
  };
}

function fallbackErrorLabel(error: unknown): string {
  const name = error instanceof Error ? error.name.trim() : '';
  return name.length > 0 ? name : 'Unexpected error';
}

function formatSafeExceptionMessage(error: unknown): string {
  const raw = error instanceof Error ? error.message : String(error);
  const redacted = redactErrorMessage(raw);
  return redacted.trim().length > 0 ? redacted : fallbackErrorLabel(error);
}

export function buildExceptionToolResult(tool: string, error: unknown): McpDualToolResult {
  if (error instanceof GuardrailRefusalError) {
    return buildDualToolResult({
      ok: false,
      tool,
      status: 'REFUSED',
      summary: error.message,
      data: { control: error.control, remedy: error.remedy },
      warnings: [],
    });
  }
  const msg = formatSafeExceptionMessage(error);
  return buildDualToolResult({
    ok: false,
    tool,
    status: 'ERROR',
    summary: msg,
    data: { error: msg },
    warnings: [],
  });
}
