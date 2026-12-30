// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { NpmClient } from '../client/npmClient.js';
import { isVersionAtLeast, type NpmVersionTuple } from '../client/versionCompat.js';
import { NpmValidationError } from '../security/errors.js';
import { canonicalizeIpLiteral } from '../security/ipCidr.js';

export type AuditSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
export type AuditStatus = 'PASS' | 'FAIL';

export interface SecurityCheckResult {
  readonly id: string;
  readonly domain: string;
  readonly title: string;
  readonly severity: AuditSeverity;
  readonly status: AuditStatus;
  readonly affectedIds: readonly (number | string)[];
  readonly reason: string;
}

export interface SecurityAuditReport {
  readonly instanceId: string;
  readonly npmVersion: string;
  readonly totalChecks: number;
  readonly passedChecks: number;
  readonly failedChecks: number;
  readonly summary: Readonly<Record<AuditSeverity, number>>;
  readonly results: readonly SecurityCheckResult[];
}

export interface AuditSnapshot {
  readonly instanceId: string;
  readonly version: NpmVersionTuple;
  readonly proxyHosts: readonly Record<string, unknown>[];
  readonly redirectionHosts: readonly Record<string, unknown>[];
  readonly deadHosts: readonly Record<string, unknown>[];
  readonly streams: readonly Record<string, unknown>[];
  readonly certificates: readonly Record<string, unknown>[];
  readonly accessLists: readonly Record<string, unknown>[];
  readonly settings: readonly Record<string, unknown>[];
  readonly nowMs: number;
}

function hasNonEmptyString(val: unknown): boolean {
  return typeof val === 'string' && val.trim().length > 0;
}

function locationHasAdvancedConfig(loc: unknown): boolean {
  return Boolean(
    loc &&
    typeof loc === 'object' &&
    hasNonEmptyString((loc as Record<string, unknown>).advanced_config)
  );
}

function hostHasAdvancedConfig(host: Record<string, unknown>): boolean {
  if (hasNonEmptyString(host.advanced_config)) {
    return true;
  }
  return Array.isArray(host.locations) && host.locations.some(locationHasAdvancedConfig);
}

function makeCheck(
  meta: {
    readonly id: string;
    readonly domain: string;
    readonly title: string;
    readonly severity: AuditSeverity;
  },
  affectedIds: readonly (number | string)[],
  failReason: string
): SecurityCheckResult {
  const passed = affectedIds.length === 0;
  return {
    ...meta,
    status: passed ? 'PASS' : 'FAIL',
    affectedIds,
    reason: passed ? 'Compliant' : failReason,
  };
}

function enabledHosts(items: readonly Record<string, unknown>[]): Record<string, unknown>[] {
  return items.filter((item) => item.enabled !== false && item.enabled !== 0);
}

function toPosInt(val: unknown): number {
  return typeof val === 'number' && val > 0 ? val : 0;
}

function idsOf(items: readonly Record<string, unknown>[]): number[] {
  return items.map((h) => toPosInt(h.id)).filter((id) => id > 0);
}

function evaluateProxyHostChecks(snap: AuditSnapshot): SecurityCheckResult[] {
  const active = enabledHosts(snap.proxyHosts);
  return [
    makeCheck(
      {
        id: 'NPM-SEC-001',
        domain: 'TLS',
        title: 'All active proxy hosts attach a TLS certificate',
        severity: 'HIGH',
      },
      idsOf(active.filter((h) => toPosInt(h.certificate_id) === 0)),
      'Active proxy host serves plain HTTP without a certificate.'
    ),
    makeCheck(
      {
        id: 'NPM-SEC-002',
        domain: 'TLS',
        title: 'Force SSL enabled on TLS proxy hosts',
        severity: 'HIGH',
      },
      idsOf(active.filter((h) => toPosInt(h.certificate_id) > 0 && !h.ssl_forced)),
      'TLS proxy host does not force HTTP->HTTPS redirect.'
    ),
    makeCheck(
      {
        id: 'NPM-SEC-003',
        domain: 'TLS',
        title: 'HSTS enabled on TLS proxy hosts',
        severity: 'MEDIUM',
      },
      idsOf(active.filter((h) => toPosInt(h.certificate_id) > 0 && !h.hsts_enabled)),
      'TLS proxy host is missing Strict-Transport-Security.'
    ),
    makeCheck(
      {
        id: 'NPM-SEC-004',
        domain: 'TLS',
        title: 'HTTP/2 enabled on TLS proxy hosts',
        severity: 'LOW',
      },
      idsOf(active.filter((h) => toPosInt(h.certificate_id) > 0 && !h.http2_support)),
      'TLS proxy host has HTTP/2 disabled.'
    ),
    makeCheck(
      {
        id: 'NPM-SEC-005',
        domain: 'WAF',
        title: 'Block Common Exploits enabled on proxy hosts',
        severity: 'MEDIUM',
      },
      idsOf(active.filter((h) => !h.block_exploits)),
      'Active proxy host has block_exploits disabled.'
    ),
    makeCheck(
      {
        id: 'NPM-SEC-006',
        domain: 'CONFIG',
        title: 'No unaudited advanced_config on proxy hosts',
        severity: 'MEDIUM',
      },
      idsOf(active.filter(hostHasAdvancedConfig)),
      'Proxy host embeds custom raw Nginx directives.'
    ),
    makeCheck(
      {
        id: 'NPM-SEC-007',
        domain: 'CACHE',
        title: 'Caching disabled on access-list protected hosts',
        severity: 'MEDIUM',
      },
      idsOf(active.filter((h) => toPosInt(h.access_list_id) > 0 && Boolean(h.caching_enabled))),
      'Proxy host combines asset caching with access-list authentication.'
    ),
    makeCheck(
      {
        id: 'NPM-SEC-008',
        domain: 'HYGIENE',
        title: 'No stale disabled proxy hosts left behind',
        severity: 'LOW',
      },
      idsOf(snap.proxyHosts.filter((h) => h.enabled === false || h.enabled === 0)),
      'Disabled proxy hosts remain in configuration.'
    ),
  ];
}

function collectUsedCertIds(snap: AuditSnapshot): Set<number> {
  const used = new Set<number>();
  const all = [...snap.proxyHosts, ...snap.redirectionHosts, ...snap.deadHosts, ...snap.streams];
  for (const h of all) {
    if (typeof h.certificate_id === 'number' && h.certificate_id > 0) {
      used.add(h.certificate_id);
    }
  }
  return used;
}

function parseCertExpiryMs(cert: Record<string, unknown>): number {
  return typeof cert.expires_on === 'string' ? Date.parse(cert.expires_on) : Number.NaN;
}

function evaluateCertificateChecks(snap: AuditSnapshot): SecurityCheckResult[] {
  const usedCertIds = collectUsedCertIds(snap);
  const expired = snap.certificates.filter((c) => parseCertExpiryMs(c) <= snap.nowMs);
  const soonMs = snap.nowMs + 14 * 86_400_000;
  const expiring = snap.certificates.filter((c) => {
    const exp = parseCertExpiryMs(c);
    return exp > snap.nowMs && exp <= soonMs;
  });
  const orphan = snap.certificates.filter((c) => !usedCertIds.has(toPosInt(c.id)));
  return [
    makeCheck(
      {
        id: 'NPM-SEC-009',
        domain: 'CERT',
        title: 'Zero expired TLS certificates',
        severity: 'CRITICAL',
      },
      idsOf(expired),
      'One or more certificates are already expired.'
    ),
    makeCheck(
      {
        id: 'NPM-SEC-010',
        domain: 'CERT',
        title: 'No TLS certificates expiring within 14 days',
        severity: 'HIGH',
      },
      idsOf(expiring),
      'Certificates expiring within 14 days require renewal check.'
    ),
    makeCheck(
      {
        id: 'NPM-SEC-011',
        domain: 'CERT',
        title: 'No orphan unused TLS certificates',
        severity: 'LOW',
      },
      idsOf(orphan),
      'Unused certificates increase attack surface and renewal noise.'
    ),
  ];
}

function hasAnyRuleEntries(al: Record<string, unknown>): boolean {
  const itemsLen = Array.isArray(al.items) ? al.items.length : toPosInt(al.item_count);
  const clientsLen = Array.isArray(al.clients) ? al.clients.length : toPosInt(al.client_count);
  return itemsLen > 0 || clientsLen > 0;
}

function trimLowerString(val: unknown): string {
  return typeof val === 'string' ? val.trim().toLowerCase() : '';
}

function isZeroPrefixCidr(address: string): boolean {
  const slash = address.indexOf('/');
  if (slash === -1) {
    return false;
  }
  const ipPart = address.slice(0, slash);
  const prefixPart = address.slice(slash + 1).trim();
  return prefixPart === '0' && canonicalizeIpLiteral(ipPart) !== null;
}

function isOpenWildcardAddress(address: string): boolean {
  return address === 'all' || isZeroPrefixCidr(address);
}

function isWildcardAllowClient(raw: unknown): boolean {
  if (!raw || typeof raw !== 'object') {
    return false;
  }
  const c = raw as { directive?: unknown; address?: unknown };
  const address = trimLowerString(c.address);
  return trimLowerString(c.directive) === 'allow' && isOpenWildcardAddress(address);
}

function hasOpenWildcardAllowRule(al: Record<string, unknown>): boolean {
  return Array.isArray(al.clients) && al.clients.some(isWildcardAllowClient);
}

function evaluateAccessAndStreamChecks(snap: AuditSnapshot): SecurityCheckResult[] {
  const usedLists = new Set(
    snap.proxyHosts.map((h) => toPosInt(h.access_list_id)).filter((x) => x > 0)
  );
  const emptyLists = snap.accessLists.filter((al) => !hasAnyRuleEntries(al));
  const openAllowLists = snap.accessLists.filter(hasOpenWildcardAllowRule);
  const passAuthLists = snap.accessLists.filter((al) => Boolean(al.pass_auth));
  const orphanLists = snap.accessLists.filter((al) => !usedLists.has(toPosInt(al.id)));
  const activeStreams = enabledHosts(snap.streams);
  const activeRedirects = enabledHosts(snap.redirectionHosts);
  return [
    makeCheck(
      {
        id: 'NPM-SEC-012',
        domain: 'ACCESS',
        title: 'No empty access lists with zero rules',
        severity: 'HIGH',
      },
      idsOf(emptyLists),
      'Access list contains neither Basic Auth users nor IP rules.'
    ),
    makeCheck(
      {
        id: 'NPM-SEC-013',
        domain: 'ACCESS',
        title: 'Avoid forwarding Basic Auth headers (pass_auth)',
        severity: 'MEDIUM',
      },
      idsOf(passAuthLists),
      'Access list forwards Authorization headers to upstream services.'
    ),
    makeCheck(
      {
        id: 'NPM-SEC-014',
        domain: 'ACCESS',
        title: 'No unused orphan access lists',
        severity: 'LOW',
      },
      idsOf(orphanLists),
      'Orphan access lists are not bound to any proxy host.'
    ),
    makeCheck(
      {
        id: 'NPM-SEC-015',
        domain: 'STREAM',
        title: 'Audit active L4 TCP/UDP stream exposure',
        severity: 'MEDIUM',
      },
      idsOf(activeStreams.filter((s) => toPosInt(s.certificate_id) === 0)),
      'Active stream forwards raw TCP/UDP without TLS termination.'
    ),
    makeCheck(
      {
        id: 'NPM-SEC-016',
        domain: 'REDIRECT',
        title: 'Redirection hosts force HTTPS when TLS attached',
        severity: 'MEDIUM',
      },
      idsOf(activeRedirects.filter((r) => toPosInt(r.certificate_id) > 0 && !r.ssl_forced)),
      'Redirection host with certificate does not force SSL.'
    ),
    makeCheck(
      {
        id: 'NPM-SEC-017',
        domain: 'REDIRECT',
        title: 'Redirection hosts enable block_exploits',
        severity: 'LOW',
      },
      idsOf(activeRedirects.filter((r) => !r.block_exploits)),
      'Redirection host has block_exploits disabled.'
    ),
    makeCheck(
      {
        id: 'NPM-SEC-021',
        domain: 'ACCESS',
        title: 'No wildcard allow-all IP rules in access lists',
        severity: 'HIGH',
      },
      idsOf(openAllowLists),
      'Access list permits unrestricted wildcard IP access (allow all / 0.0.0.0/0 / ::/0).'
    ),
  ];
}

function evaluatePlatformChecks(snap: AuditSnapshot): SecurityCheckResult[] {
  const defaultSite = snap.settings.find((s) => s.id === 'default-site');
  const defaultSiteValue =
    typeof defaultSite?.value === 'string' ? defaultSite.value : 'congratulations';
  const unsafeDefault = defaultSiteValue === 'congratulations' ? ['default-site'] : [];
  const outdatedVersion = isVersionAtLeast(snap.version, 2, 17) ? [] : ['npm-version'];
  const deadNoTls = idsOf(
    enabledHosts(snap.deadHosts).filter((d) => toPosInt(d.certificate_id) === 0)
  );
  return [
    makeCheck(
      {
        id: 'NPM-SEC-018',
        domain: 'PLATFORM',
        title: 'Default site does not expose stock congratulations page',
        severity: 'MEDIUM',
      },
      unsafeDefault,
      'default-site is set to "congratulations"; prefer "404" or "444".'
    ),
    makeCheck(
      {
        id: 'NPM-SEC-019',
        domain: 'PLATFORM',
        title: 'Nginx Proxy Manager runs current >= 2.17 release',
        severity: 'MEDIUM',
      },
      outdatedVersion,
      `Detected NPM v${snap.version.major}.${snap.version.minor}.${snap.version.revision}; upgrade to >= 2.17.`
    ),
    makeCheck(
      {
        id: 'NPM-SEC-020',
        domain: 'DEAD_HOST',
        title: 'Active 404 dead hosts attach TLS when serving HTTPS domains',
        severity: 'LOW',
      },
      deadNoTls,
      'Active 404 dead host has no TLS certificate attached.'
    ),
  ];
}

export function evaluateAuditSnapshot(snap: AuditSnapshot): SecurityAuditReport {
  const results = [
    ...evaluateProxyHostChecks(snap),
    ...evaluateCertificateChecks(snap),
    ...evaluateAccessAndStreamChecks(snap),
    ...evaluatePlatformChecks(snap),
  ].toSorted((a, b) => a.id.localeCompare(b.id));
  const summary: Record<AuditSeverity, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  let failedChecks = 0;
  for (const item of results) {
    if (item.status === 'FAIL') {
      failedChecks += 1;
      summary[item.severity] += 1;
    }
  }
  return {
    instanceId: snap.instanceId,
    npmVersion: `${snap.version.major}.${snap.version.minor}.${snap.version.revision}`,
    totalChecks: results.length,
    passedChecks: results.length - failedChecks,
    failedChecks,
    summary,
    results,
  };
}

function asRecordArray(value: unknown, field: string): readonly Record<string, unknown>[] {
  if (value === undefined) {
    return [];
  }
  if (!Array.isArray(value)) {
    throw new NpmValidationError(`Snapshot field "${field}" must be an array.`);
  }
  return value.filter((item): item is Record<string, unknown> =>
    Boolean(item && typeof item === 'object' && !Array.isArray(item))
  );
}

function numOr(val: unknown, fallback: number): number {
  return typeof val === 'number' ? val : fallback;
}

function parseSnapshotVersion(raw: unknown): NpmVersionTuple {
  if (!raw || typeof raw !== 'object') {
    return { major: 2, minor: 17, revision: 1 };
  }
  const v = raw as Record<string, unknown>;
  return {
    major: numOr(v.major, 2),
    minor: numOr(v.minor, 17),
    revision: numOr(v.revision, 0),
  };
}

export function parseAuditSnapshotFromJson(
  raw: unknown,
  instanceId: string,
  nowMs: number = Date.now()
): AuditSnapshot {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new NpmValidationError('Offline audit snapshot must be a JSON object.');
  }
  const obj = raw as Record<string, unknown>;
  return {
    instanceId,
    version: parseSnapshotVersion(obj.version),
    proxyHosts: asRecordArray(obj.proxyHosts, 'proxyHosts'),
    redirectionHosts: asRecordArray(obj.redirectionHosts, 'redirectionHosts'),
    deadHosts: asRecordArray(obj.deadHosts, 'deadHosts'),
    streams: asRecordArray(obj.streams, 'streams'),
    certificates: asRecordArray(obj.certificates, 'certificates'),
    accessLists: asRecordArray(obj.accessLists, 'accessLists'),
    settings: asRecordArray(obj.settings, 'settings'),
    nowMs,
  };
}

export async function runNpmSecurityAudit(
  client: NpmClient,
  nowMs: number = Date.now()
): Promise<SecurityAuditReport> {
  const [
    version,
    proxyHosts,
    redirectionHosts,
    deadHosts,
    streams,
    certificates,
    accessLists,
    settings,
  ] = await Promise.all([
    client.getVersion(),
    client.get<Record<string, unknown>[]>('/nginx/proxy-hosts'),
    client.get<Record<string, unknown>[]>('/nginx/redirection-hosts'),
    client.get<Record<string, unknown>[]>('/nginx/dead-hosts'),
    client.get<Record<string, unknown>[]>('/nginx/streams'),
    client.get<Record<string, unknown>[]>('/nginx/certificates'),
    client.get<Record<string, unknown>[]>('/nginx/access-lists', { expand: 'items,clients' }),
    client.get<Record<string, unknown>[]>('/settings'),
  ]);
  return evaluateAuditSnapshot({
    instanceId: client.config.id,
    version,
    proxyHosts,
    redirectionHosts,
    deadHosts,
    streams,
    certificates,
    accessLists,
    settings,
    nowMs,
  });
}
