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

function parseSemver(version: string): readonly [number, number, number] {
  const parts = version.replace(/^v/i, '').split('.').map(Number);
  return [parts[0] || 0, parts[1] || 0, parts[2] || 0];
}

export function isVersionLessThan(detected: string, fixed: string): boolean {
  const [aMaj, aMin, aPat] = parseSemver(detected);
  const [bMaj, bMin, bPat] = parseSemver(fixed);
  if (aMaj !== bMaj) {
    return aMaj < bMaj;
  }
  return aMin !== bMin ? aMin < bMin : aPat < bPat;
}

function parseNvdSeverity(raw: unknown): CveSeverity {
  const val = typeof raw === 'string' ? raw.toUpperCase() : 'MEDIUM';
  return VALID_SEVERITIES.has(val as CveSeverity) ? (val as CveSeverity) : 'MEDIUM';
}

function extractDescription(cve: Record<string, unknown>, id: string): string {
  const descArr = Array.isArray(cve.descriptions) ? (cve.descriptions as { value?: string }[]) : [];
  return descArr[0]?.value ?? `NVD advisory ${id}`;
}

function toNvdAdvisory(item: unknown): NpmCveAdvisory | null {
  const cve = (item as { cve?: Record<string, unknown> } | null)?.cve;
  if (!cve || typeof cve.id !== 'string') {
    return null;
  }
  return {
    cveId: cve.id,
    fixedVersion: '999.0.0',
    severity: parseNvdSeverity(cve.severity),
    summary: extractDescription(cve, cve.id),
    source: 'nvd_v2',
  };
}

function parseNvdVulnerabilities(rawJson: string): NpmCveAdvisory[] {
  const parsed = JSON.parse(rawJson) as { vulnerabilities?: unknown };
  if (!Array.isArray(parsed.vulnerabilities)) {
    return [];
  }
  return parsed.vulnerabilities
    .map(toNvdAdvisory)
    .filter((entry): entry is NpmCveAdvisory => entry !== null);
}

async function fetchNvdAdvisories(options: CveCheckOptions): Promise<NpmCveAdvisory[]> {
  const url = assertAllowedNvdUrl(`${NVD_CVE_API_URL}?keywordSearch=nginx+proxy+manager`);
  const res = await safeExternalFetch(url, {
    timeoutMs: 10_000,
    maxBytes: 1024 * 1024,
    offline: options.offlineMode === true,
    fetchFn: options.fetchFn,
    dnsLookupFn: options.dnsLookupFn,
  });
  return res.status === 200 ? parseNvdVulnerabilities(res.body) : [];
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
  const nvdItems = shouldQueryNvd ? await fetchNvdAdvisories(options) : [];
  return {
    detectedVersion,
    offlineMode,
    nvdQueried: shouldQueryNvd,
    matches: mergeAdvisories(offlineMatches, nvdItems),
  };
}
