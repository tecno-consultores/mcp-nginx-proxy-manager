// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

export interface CollectionFilterOptions {
  readonly domain?: string;
  readonly enabled?: boolean;
  readonly compact?: boolean;
  readonly limit?: number;
  readonly offset?: number;
  readonly compactKeys?: readonly string[];
}

function matchesDomainFilter(item: Record<string, unknown>, domainNeedle: string): boolean {
  const names = item.domain_names;
  if (!Array.isArray(names)) {
    return false;
  }
  return names.some((d) => typeof d === 'string' && d.toLowerCase().includes(domainNeedle));
}

function matchesEnabledFilter(item: Record<string, unknown>, enabled: boolean): boolean {
  const raw = item.enabled;
  const isEnabled = raw === true || raw === 1;
  return isEnabled === enabled;
}

function projectCompact(
  item: Record<string, unknown>,
  keys: readonly string[]
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const key of keys) {
    if (key in item) {
      out[key] = item[key];
    }
  }
  return out;
}

function itemPassesFilters(
  item: Record<string, unknown>,
  domainNeedle: string | undefined,
  enabled: boolean | undefined
): boolean {
  if (domainNeedle && !matchesDomainFilter(item, domainNeedle)) {
    return false;
  }
  return enabled === undefined || matchesEnabledFilter(item, enabled);
}

function applyCompactProjection(
  sliced: Record<string, unknown>[],
  options: CollectionFilterOptions
): Record<string, unknown>[] {
  if (options.compact !== true || !options.compactKeys) {
    return sliced;
  }
  return sliced.map((item) => projectCompact(item, options.compactKeys!));
}

export function filterClientCollection(
  items: readonly Record<string, unknown>[],
  options: CollectionFilterOptions
): {
  readonly total: number;
  readonly returned: number;
  readonly items: Record<string, unknown>[];
} {
  const domainNeedle = options.domain?.trim().toLowerCase();
  const filtered = items.filter((item) => itemPassesFilters(item, domainNeedle, options.enabled));
  const offset = Math.max(0, options.offset ?? 0);
  const limit = Math.min(Math.max(1, options.limit ?? 100), 500);
  const projected = applyCompactProjection(filtered.slice(offset, offset + limit), options);
  return { total: filtered.length, returned: projected.length, items: projected };
}
