// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import {
  NVD_CVE_API_URL,
  assertAllowedNvdUrl,
  safeExternalFetch,
  type DnsLookupAllFn,
} from '../security/ssrfGuard.js';

export type CveSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export interface NpmCveAdvisory {
  readonly cveId: string;
  readonly fixedVersion: string;
  readonly severity: CveSeverity;
  readonly summary: string;
  readonly source: 'offline_catalog' | 'nvd_v2';
}

export interface CveCheckOptions {
  readonly offlineMode?: boolean;
  readonly queryNvd?: boolean;
  readonly fetchFn?: typeof fetch;
  readonly dnsLookupFn?: DnsLookupAllFn;
}

export interface CveCheckReport {
  readonly detectedVersion: string;
  readonly offlineMode: boolean;
  readonly nvdQueried: boolean;
  readonly matches: readonly NpmCveAdvisory[];
}

export const OFFLINE_NPM_CVE_CATALOG: readonly NpmCveAdvisory[] = Object.freeze([
  {
    cveId: 'CVE-2024-46256',
    fixedVersion: '2.11.4',
    severity: 'HIGH',
    summary:
      'Nginx Proxy Manager arbitrary command injection via certificate custom configuration.',
    source: 'offline_catalog',
  },
  {
    cveId: 'CVE-2024-46257',
    fixedVersion: '2.11.4',
    severity: 'HIGH',
    summary:
      'Nginx Proxy Manager improper authorization validation on API administrative operations.',
    source: 'offline_catalog',
  },
  {
    cveId: 'CVE-2025-24801',
    fixedVersion: '2.12.4',
    severity: 'MEDIUM',
    summary: 'Nginx Proxy Manager session/JWT invalidation hardening in pre-2.12.4 builds.',
    source: 'offline_catalog',
  },
]);

const VALID_SEVERITIES = new Set<CveSeverity>(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']);
const CVSS_METRIC_KEYS = [
  'cvssMetricV40',
  'cvssMetricV31',
  'cvssMetricV30',
  'cvssMetricV2',
] as const;

const LEADING_DIGITS_RE = /^\d+/;
const WILDCARD_CPE_VERSIONS = new Set(['', '*', '-']);

function parseSemverSegment(segment: string | undefined): number {
  const match = LEADING_DIGITS_RE.exec(segment ?? '');
  return match ? Number(match[0]) : 0;
}

function parseSemver(version: string): readonly [number, number, number] {
  const trimmed = version.trim();
  const body = trimmed.startsWith('v') || trimmed.startsWith('V') ? trimmed.slice(1) : trimmed;
  const parts = body.split('.');
  if (!LEADING_DIGITS_RE.test(parts[0] ?? '')) {
    return [0, 0, 0];
  }
  return [parseSemverSegment(parts[0]), parseSemverSegment(parts[1]), parseSemverSegment(parts[2])];
}

function compareSemver(a: string, b: string): number {
  const [aMaj, aMin, aPat] = parseSemver(a);
  const [bMaj, bMin, bPat] = parseSemver(b);
  if (aMaj !== bMaj) {
    return aMaj - bMaj;
  }
  return aMin !== bMin ? aMin - bMin : aPat - bPat;
}

export function isVersionLessThan(detected: string, fixed: string): boolean {
  return compareSemver(detected, fixed) < 0;
}

function normalizeSeverity(raw: unknown): CveSeverity | null {
  if (typeof raw !== 'string') {
    return null;
  }
  const upper = raw.toUpperCase();
  return VALID_SEVERITIES.has(upper as CveSeverity) ? (upper as CveSeverity) : null;
}

function extractSeverityFromMetricEntry(entry: unknown): CveSeverity | null {
  if (!entry || typeof entry !== 'object') {
    return null;
  }
  const obj = entry as { cvssData?: { baseSeverity?: unknown }; baseSeverity?: unknown };
  return normalizeSeverity(obj.cvssData?.baseSeverity) ?? normalizeSeverity(obj.baseSeverity);
}

function lookupMetricKeySeverity(
  metricsObj: Record<string, unknown>,
  key: string
): CveSeverity | null {
  const list = metricsObj[key];
  return Array.isArray(list) ? extractSeverityFromMetricEntry(list[0]) : null;
}

function extractNvdSeverity(cve: Record<string, unknown>): CveSeverity {
  const metrics = cve.metrics;
  if (!metrics || typeof metrics !== 'object') {
    return 'MEDIUM';
  }
  const metricsObj = metrics as Record<string, unknown>;
  const severities = CVSS_METRIC_KEYS.map((key) => lookupMetricKeySeverity(metricsObj, key));
  return severities.find((s): s is CveSeverity => s !== null) ?? 'MEDIUM';
}

function isEnglishDescription(entry: { lang?: string; value?: string }): boolean {
  return entry.lang === 'en' && typeof entry.value === 'string';
}

function extractDescription(cve: Record<string, unknown>, id: string): string {
  if (!Array.isArray(cve.descriptions)) {
    return `NVD advisory ${id}`;
  }
  const descArr = cve.descriptions as { lang?: string; value?: string }[];
  const picked = descArr.find(isEnglishDescription) ?? descArr[0];
  return picked?.value ?? `NVD advisory ${id}`;
}

interface CpeMatchRange {
  readonly vulnerable?: boolean;
  readonly criteria?: string;
  readonly versionStartIncluding?: string;
  readonly versionStartExcluding?: string;
  readonly versionEndExcluding?: string;
  readonly versionEndIncluding?: string;
}

const NPM_CPE_TOKENS = ['nginx_proxy_manager', 'nginx-proxy-manager', 'jc21'] as const;

function isNpmCpeCriteria(criteria: string | undefined): boolean {
  const trimmed = criteria?.trim() ?? '';
  if (trimmed.length === 0) {
    return true;
  }
  const segments = trimmed.toLowerCase().split(':').slice(3, 5);
  return segments.some((seg) => NPM_CPE_TOKENS.some((token) => seg.includes(token)));
}

function collectCpeMatches(cve: Record<string, unknown>): CpeMatchRange[] {
  if (!Array.isArray(cve.configurations)) {
    return [];
  }
  const configs = cve.configurations as { nodes?: { cpeMatch?: CpeMatchRange[] }[] }[];
  return configs
    .flatMap((cfg) => cfg.nodes ?? [])
    .flatMap((node) => node.cpeMatch ?? [])
    .filter((match) => match.vulnerable !== false && isNpmCpeCriteria(match.criteria));
}

function checkEndExcluding(detected: string, upper: string): string | null {
  return isVersionLessThan(detected, upper) ? upper : null;
}

function checkEndIncluding(detected: string, upper: string): string | null {
  return compareSemver(detected, upper) <= 0 ? `>${upper}` : null;
}

function failsStartIncluding(detected: string, start: string | undefined): boolean {
  return Boolean(start && compareSemver(detected, start) < 0);
}

function failsStartExcluding(detected: string, start: string | undefined): boolean {
  return Boolean(start && compareSemver(detected, start) <= 0);
}

function matchesLowerBound(detected: string, range: CpeMatchRange): boolean {
  return (
    !failsStartIncluding(detected, range.versionStartIncluding) &&
    !failsStartExcluding(detected, range.versionStartExcluding)
  );
}

function hasLowerBound(range: CpeMatchRange): boolean {
  return Boolean(range.versionStartIncluding || range.versionStartExcluding);
}

function hasUpperBound(range: CpeMatchRange): boolean {
  return Boolean(range.versionEndExcluding || range.versionEndIncluding);
}

function matchesUpperBound(detected: string, range: CpeMatchRange): string | null {
  if (range.versionEndExcluding) {
    return checkEndExcluding(detected, range.versionEndExcluding);
  }
  return checkEndIncluding(detected, range.versionEndIncluding!);
}

function extractExactCpeVersion(criteria: string | undefined): string | null {
  const field = criteria?.split(':')[5]?.trim() ?? '';
  return WILDCARD_CPE_VERSIONS.has(field) ? null : field;
}

function matchesExactCpeOrUnbounded(detected: string, range: CpeMatchRange): string | null {
  if (hasLowerBound(range)) {
    return 'unverified';
  }
  const exactVer = extractExactCpeVersion(range.criteria);
  if (exactVer === null) {
    return 'unverified';
  }
  return compareSemver(detected, exactVer) === 0 ? `>${exactVer}` : null;
}

function matchesCpeRange(detected: string, range: CpeMatchRange): string | null {
  if (!matchesLowerBound(detected, range)) {
    return null;
  }
  if (hasUpperBound(range)) {
    return matchesUpperBound(detected, range);
  }
  return matchesExactCpeOrUnbounded(detected, range);
}

function findFirstMatchingRange(
  ranges: readonly CpeMatchRange[],
  detectedVersion: string
): string | null {
  for (const range of ranges) {
    const fixed = matchesCpeRange(detectedVersion, range);
    if (fixed !== null) {
      return fixed;
    }
  }
  return null;
}

function resolveMatchedFixedVersion(
  cve: Record<string, unknown>,
  detectedVersion: string
): string | null {
  const hasConfigurations = Array.isArray(cve.configurations) && cve.configurations.length > 0;
  const ranges = collectCpeMatches(cve);
  if (ranges.length === 0) {
    return hasConfigurations ? null : 'unverified';
  }
  return findFirstMatchingRange(ranges, detectedVersion);
}

function isActiveCveRecord(
  cve: Record<string, unknown> | undefined
): cve is Record<string, unknown> & { readonly id: string } {
  return Boolean(cve && typeof cve.id === 'string' && cve.vulnStatus !== 'Rejected');
}

function toNvdAdvisory(item: unknown, detectedVersion: string): NpmCveAdvisory | null {
  const cve = (item as { cve?: Record<string, unknown> } | null)?.cve;
  if (!isActiveCveRecord(cve)) {
    return null;
  }
  const fixedVersion = resolveMatchedFixedVersion(cve, detectedVersion);
  if (fixedVersion === null) {
    return null;
  }
  return {
    cveId: cve.id,
    fixedVersion,
    severity: extractNvdSeverity(cve),
    summary: extractDescription(cve, cve.id),
    source: 'nvd_v2',
  };
}

function parseNvdVulnerabilities(rawJson: string, detectedVersion: string): NpmCveAdvisory[] {
  let parsed: { vulnerabilities?: unknown };
  try {
    parsed = JSON.parse(rawJson) as { vulnerabilities?: unknown };
  } catch {
    return [];
  }
  if (!parsed || !Array.isArray(parsed.vulnerabilities)) {
    return [];
  }
  return parsed.vulnerabilities
    .map((item) => toNvdAdvisory(item, detectedVersion))
    .filter((entry): entry is NpmCveAdvisory => entry !== null);
}

async function fetchNvdAdvisories(
  detectedVersion: string,
  options: CveCheckOptions
): Promise<NpmCveAdvisory[]> {
  const url = assertAllowedNvdUrl(`${NVD_CVE_API_URL}?keywordSearch=nginx+proxy+manager`);
  const res = await safeExternalFetch(url, {
    timeoutMs: 10_000,
    maxBytes: 1024 * 1024,
    offline: options.offlineMode === true,
    fetchFn: options.fetchFn,
    dnsLookupFn: options.dnsLookupFn,
  });
  return res.status === 200 ? parseNvdVulnerabilities(res.body, detectedVersion) : [];
}

function mergeAdvisories(
  offlineMatches: readonly NpmCveAdvisory[],
  nvdItems: readonly NpmCveAdvisory[]
): NpmCveAdvisory[] {
  const byId = new Map<string, NpmCveAdvisory>();
  for (const adv of [...offlineMatches, ...nvdItems]) {
    if (!byId.has(adv.cveId)) {
      byId.set(adv.cveId, adv);
    }
  }
  return [...byId.values()];
}

export async function checkNpmCves(
  detectedVersion: string,
  options: CveCheckOptions = {}
): Promise<CveCheckReport> {
  const offlineMatches = OFFLINE_NPM_CVE_CATALOG.filter((adv) =>
    isVersionLessThan(detectedVersion, adv.fixedVersion)
  );
  const offlineMode = options.offlineMode === true;
  const shouldQueryNvd = options.queryNvd === true && !offlineMode;
  const nvdItems = shouldQueryNvd ? await fetchNvdAdvisories(detectedVersion, options) : [];
  return {
    detectedVersion,
    offlineMode,
    nvdQueried: shouldQueryNvd,
    matches: mergeAdvisories(offlineMatches, nvdItems),
  };
}
