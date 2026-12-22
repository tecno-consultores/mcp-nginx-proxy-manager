// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { ToolsetProfile } from '../config/inventory.js';

export interface McpToolAnnotations {
  readonly readOnlyHint: boolean;
  readonly destructiveHint: boolean;
  readonly idempotentHint: boolean;
  readonly openWorldHint: boolean;
}

export const RO_LOCAL: Readonly<McpToolAnnotations> = Object.freeze({
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
});

export const RO_OPEN_WORLD: Readonly<McpToolAnnotations> = Object.freeze({
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: true,
});

export const WRITE_SAFE: Readonly<McpToolAnnotations> = Object.freeze({
  readOnlyHint: false,
  destructiveHint: false,
  idempotentHint: false,
  openWorldHint: false,
});

export const WRITE_DESTRUCTIVE: Readonly<McpToolAnnotations> = Object.freeze({
  readOnlyHint: false,
  destructiveHint: true,
  idempotentHint: false,
  openWorldHint: false,
});

export type ToolProfileGroup = 'sre-ro' | 'proxy-ops' | 'tls-ops' | 'full';

const PROFILE_ALLOWED_GROUPS: Readonly<Record<ToolsetProfile, ReadonlySet<ToolProfileGroup>>> = {
  'sre-ro': new Set(['sre-ro']),
  'proxy-ops': new Set(['sre-ro', 'proxy-ops']),
  'tls-ops': new Set(['sre-ro', 'tls-ops']),
  full: new Set(['sre-ro', 'proxy-ops', 'tls-ops', 'full']),
};

function matchesMiddleParts(name: string, parts: readonly string[]): boolean {
  let pos = 0;
  for (const part of parts) {
    const idx = name.indexOf(part, pos);
    if (idx === -1) {
      return false;
    }
    pos = idx + part.length;
  }
  return true;
}

function matchesBoundaryAnchors(name: string, parts: readonly string[]): boolean {
  const first = parts[0]!;
  const last = parts[parts.length - 1]!;
  return name.startsWith(first) && name.endsWith(last);
}

function matchesWildcardPattern(name: string, pattern: string): boolean {
  const parts = pattern.split('*');
  if (parts.length === 1) {
    return name === pattern;
  }
  return matchesBoundaryAnchors(name, parts) && matchesMiddleParts(name, parts);
}

export function matchesAnyGlob(name: string, patterns: readonly string[]): boolean {
  return patterns.some((pattern) => matchesWildcardPattern(name, pattern));
}

export function isToolVisible(options: {
  readonly name: string;
  readonly group: ToolProfileGroup;
  readonly profile: ToolsetProfile;
  readonly allow: readonly string[];
  readonly deny: readonly string[];
}): boolean {
  const allowedGroups = PROFILE_ALLOWED_GROUPS[options.profile];
  if (!allowedGroups.has(options.group)) {
    return false;
  }
  if (options.allow.length > 0 && !matchesAnyGlob(options.name, options.allow)) {
    return false;
  }
  return !matchesAnyGlob(options.name, options.deny);
}
