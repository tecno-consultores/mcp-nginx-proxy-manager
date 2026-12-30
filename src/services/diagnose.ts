// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as dns from 'node:dns';
import * as net from 'node:net';
import * as tls from 'node:tls';
import type { NpmClient } from '../client/npmClient.js';
import { buildLetsEncryptPayload } from '../client/versionCompat.js';
import type { RuntimeConfig } from '../config/inventory.js';
import { NpmSecurityError, NpmTransportError, NpmValidationError } from '../security/errors.js';
import { assertIncomingProtectedDomainsClear, assertWriteGates } from '../security/guardrails.js';
import { isLinkLocalOrMetadataIp } from '../security/ipCidr.js';
import { redactErrorMessage, redactOutbound } from '../security/redactor.js';
import {
  createPinnedLookup,
  type DnsAddressRecord,
  type DnsLookupAllFn,
} from '../security/ssrfGuard.js';
import {
  validateDomainNames,
  validateForwardScheme,
  validateHostOrIp,
  validatePort,
  validatePositiveId,
} from '../security/validators.js';

export interface TlsProbeResult {
  readonly validTo?: string;
  readonly authorized: boolean;
  readonly error?: string;
}

export type TlsProbeFn = (
  targetHost: string,
  sniDomain: string,
  port: number,
  timeoutMs?: number
) => Promise<TlsProbeResult>;

const EXPIRY_TOLERANCE_MS = 1000;

function normalize(domain: string): string {
  return domain.trim().toLowerCase().replace(/\.$/, '');
}

function matchesWildcardEntry(target: string, entry: string, routeMode: boolean): boolean {
  if (!entry.startsWith('*.')) {
    return false;
  }
  const suffix = entry.slice(1);
  if (!target.endsWith(suffix)) {
    return false;
  }
  const prefix = target.slice(0, target.length - suffix.length);
  return routeMode || !prefix.includes('.');
}

export function domainMatchesList(
  domain: string,
  names: readonly string[],
  routeMode = false
): boolean {
  const target = normalize(domain);
  return names.some((raw) => {
    const entry = normalize(raw);
    return target === entry || matchesWildcardEntry(target, entry, routeMode);
  });
}

function summarizeHost(
  host: Record<string, unknown>,
  certById: ReadonlyMap<number, Record<string, unknown>>
): Record<string, unknown> {
  const certId = typeof host.certificate_id === 'number' ? host.certificate_id : 0;
  const cert = certById.get(certId);
  return {
    id: host.id,
    domain_names: host.domain_names,
    enabled: host.enabled,
    forward_scheme: host.forward_scheme,
    forward_host: host.forward_host,
    forward_port: host.forward_port,
    forward_domain_name: host.forward_domain_name,
    certificate_id: certId,
    certificate: cert
      ? { id: cert.id, provider: cert.provider, expires_on: cert.expires_on }
      : null,
  };
}

function filterMatchingHosts(
  hosts: readonly Record<string, unknown>[],
  domain: string,
  certById: ReadonlyMap<number, Record<string, unknown>>
): Record<string, unknown>[] {
  return hosts
    .filter((host) =>
      Array.isArray(host.domain_names)
        ? domainMatchesList(domain, host.domain_names as string[], true)
        : false
    )
    .map((host) => summarizeHost(host, certById));
}

export async function findHostByDomain(
  client: NpmClient,
  domain: string
): Promise<Record<string, unknown>> {
  validateDomainNames([domain]);
  const [proxyHosts, redirectionHosts, deadHosts, certificates] = await Promise.all([
    client.get<Record<string, unknown>[]>('/nginx/proxy-hosts'),
    client.get<Record<string, unknown>[]>('/nginx/redirection-hosts'),
    client.get<Record<string, unknown>[]>('/nginx/dead-hosts'),
    client.get<Record<string, unknown>[]>('/nginx/certificates'),
  ]);
  const certById = new Map<number, Record<string, unknown>>();
  for (const cert of certificates) {
    if (typeof cert.id === 'number') {
      certById.set(cert.id, cert);
    }
  }
  return {
    domain,
    proxy_hosts: filterMatchingHosts(proxyHosts, domain, certById),
    redirection_hosts: filterMatchingHosts(redirectionHosts, domain, certById),
    dead_hosts: filterMatchingHosts(deadHosts, domain, certById),
    certificates: certificates.filter((c) =>
      Array.isArray(c.domain_names) ? domainMatchesList(domain, c.domain_names as string[]) : false
    ),
  };
}

type CertUsageMap = Map<number, Array<{ readonly type: string; readonly id: unknown }>>;

function appendGroupUsage(
  usedBy: CertUsageMap,
  hostType: string,
  items: readonly Record<string, unknown>[]
): void {
  for (const host of items) {
    const certId = typeof host.certificate_id === 'number' ? host.certificate_id : 0;
    if (certId > 0) {
      const list = usedBy.get(certId) ?? [];
      list.push({ type: hostType, id: host.id });
      usedBy.set(certId, list);
    }
  }
}

function indexCertUsage(
  groups: readonly (readonly [string, readonly Record<string, unknown>[]])[]
): CertUsageMap {
  const usedBy: CertUsageMap = new Map();
  for (const [hostType, items] of groups) {
    appendGroupUsage(usedBy, hostType, items);
  }
  return usedBy;
}

function assertValidDaysWindow(days: number): void {
  if (!Number.isInteger(days) || days < 1 || days > 3650) {
    throw new NpmValidationError('days must be an integer between 1 and 3650');
  }
}

export async function auditExpiringCertificates(
  client: NpmClient,
  days = 30,
  nowMs: number = Date.now()
): Promise<Record<string, unknown>[]> {
  assertValidDaysWindow(days);
  const [proxyHosts, redirectionHosts, deadHosts, streams, certificates] = await Promise.all([
    client.get<Record<string, unknown>[]>('/nginx/proxy-hosts'),
    client.get<Record<string, unknown>[]>('/nginx/redirection-hosts'),
    client.get<Record<string, unknown>[]>('/nginx/dead-hosts'),
    client.get<Record<string, unknown>[]>('/nginx/streams'),
    client.get<Record<string, unknown>[]>('/nginx/certificates'),
  ]);
  const usedBy = indexCertUsage([
    ['proxy_host', proxyHosts],
    ['redirection_host', redirectionHosts],
    ['dead_host', deadHosts],
    ['stream', streams],
  ]);
  return collectExpiringSummaries(certificates, usedBy, nowMs, nowMs + days * 86_400_000);
}

function parseExpiryMs(cert: Record<string, unknown>): number {
  return typeof cert.expires_on === 'string' ? Date.parse(cert.expires_on) : Number.NaN;
}

function toExpiringEntry(
  cert: Record<string, unknown>,
  usedBy: CertUsageMap,
  nowMs: number,
  cutoffMs: number
): { readonly expiresMs: number; readonly summary: Record<string, unknown> } | null {
  const expiresMs = parseExpiryMs(cert);
  if (Number.isNaN(expiresMs) || expiresMs > cutoffMs) {
    return null;
  }
  const certId = typeof cert.id === 'number' ? cert.id : 0;
  return {
    expiresMs,
    summary: {
      id: cert.id,
      domain_names: cert.domain_names,
      provider: cert.provider,
      expires_on: cert.expires_on,
      days_left: Math.floor((expiresMs - nowMs) / 86_400_000),
      used_by: usedBy.get(certId) ?? [],
    },
  };
}

function collectExpiringSummaries(
  certificates: readonly Record<string, unknown>[],
  usedBy: CertUsageMap,
  nowMs: number,
  cutoffMs: number
): Record<string, unknown>[] {
  return certificates
    .map((cert) => toExpiringEntry(cert, usedBy, nowMs, cutoffMs))
    .filter((e): e is NonNullable<typeof e> => e !== null)
    .toSorted((a, b) => a.expiresMs - b.expiresMs)
    .map((e) => e.summary);
}

export interface DefaultTlsProbeOptions {
  readonly timeoutMs?: number | undefined;
  readonly pinnedRecords?: readonly DnsAddressRecord[] | undefined;
}

function optionalPinnedLookup(records: readonly DnsAddressRecord[] | undefined): {
  readonly lookup?: net.LookupFunction;
} {
  return records && records.length > 0 ? { lookup: createPinnedLookup(records) } : {};
}

function resolveTlsProbeOpts(timeoutOrOpts: number | DefaultTlsProbeOptions): {
  readonly timeoutMs: number;
  readonly lookup?: net.LookupFunction;
} {
  if (typeof timeoutOrOpts === 'number') {
    return { timeoutMs: timeoutOrOpts };
  }
  return {
    timeoutMs: timeoutOrOpts.timeoutMs ?? 5000,
    ...optionalPinnedLookup(timeoutOrOpts.pinnedRecords),
  };
}

function buildTlsConnectOptions(opts: {
  readonly targetHost: string;
  readonly sniDomain: string;
  readonly port: number;
  readonly timeoutMs: number;
  readonly lookup?: net.LookupFunction;
}): tls.ConnectionOptions {
  return {
    host: opts.targetHost,
    port: opts.port,
    servername: opts.sniDomain,
    rejectUnauthorized: true,
    timeout: opts.timeoutMs,
    ...(opts.lookup ? { lookup: opts.lookup } : {}),
  };
}

export async function defaultTlsProbe(
  targetHost: string,
  sniDomain: string,
  port: number,
  timeoutOrOpts: number | DefaultTlsProbeOptions = 5000
): Promise<TlsProbeResult> {
  const { timeoutMs, lookup } = resolveTlsProbeOpts(timeoutOrOpts);
  const connectOpts = buildTlsConnectOptions({
    targetHost,
    sniDomain,
    port,
    timeoutMs,
    ...(lookup ? { lookup } : {}),
  });
  return new Promise((resolve) => {
    let settled = false;
    const finish = (result: TlsProbeResult): void => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        resolve(result);
      }
    };
    const socket = tls.connect(connectOpts, () => {
      const cert = socket.getPeerCertificate();
      socket.end();
      finish({
        authorized: socket.authorized,
        ...(cert.valid_to ? { validTo: cert.valid_to } : {}),
      });
    });
    const onTimeout = (): void => {
      socket.destroy();
      finish({ authorized: false, error: `TLS probe timed out after ${timeoutMs}ms` });
    };
    const timer = setTimeout(onTimeout, timeoutMs);
    timer.unref();
    socket.setTimeout(timeoutMs);
    socket.on('timeout', onTimeout);
    socket.once('close', () => {
      finish({ authorized: false, error: 'TLS connection closed before handshake' });
    });
    socket.on('error', (err: Error) => {
      socket.destroy();
      finish({ authorized: false, error: redactErrorMessage(err.message) });
    });
  });
}

function compareExpiryDates(configuredMs: number, servedMs: number): string {
  if (Math.abs(servedMs - configuredMs) <= EXPIRY_TOLERANCE_MS) {
    return 'expiry_matches';
  }
  return servedMs < configuredMs ? 'served_expires_earlier' : 'served_expires_later';
}

function assertConcreteTlsInputs(options: {
  readonly certificateId: number;
  readonly domain: string;
  readonly probeHost: string;
  readonly port?: number | undefined;
}): number {
  validatePositiveId(options.certificateId, 'certificate_id');
  validateHostOrIp(options.probeHost, 'probe_host');
  validateDomainNames([options.domain]);
  if (options.domain.startsWith('*.')) {
    throw new NpmValidationError('Use a concrete TLS hostname, not a wildcard');
  }
  return validatePort(options.port ?? 443, 'port');
}

function hasUnsafeProbeRecords(records: readonly { readonly address: string }[]): boolean {
  return records.length === 0 || records.some((r) => isLinkLocalOrMetadataIp(r.address));
}

function assertIpLiteralNotMetadata(
  probeHost: string,
  family: number
): readonly DnsAddressRecord[] {
  if (isLinkLocalOrMetadataIp(probeHost)) {
    throw new NpmSecurityError(
      `Refusing TLS probe against link-local or cloud metadata IP "${probeHost}".`,
      'TLS_PROBE_BLOCKED'
    );
  }
  return [{ address: probeHost, family }];
}

async function assertProbeHostNotMetadata(
  probeHost: string,
  lookupFn?: DnsLookupAllFn
): Promise<readonly DnsAddressRecord[]> {
  const ipFamily = net.isIP(probeHost);
  if (ipFamily !== 0) {
    return assertIpLiteralNotMetadata(probeHost, ipFamily);
  }
  const resolver = lookupFn ?? ((h: string) => dns.promises.lookup(h, { all: true }));
  const records = await resolver(probeHost);
  if (hasUnsafeProbeRecords(records)) {
    throw new NpmSecurityError(
      `Refusing TLS probe: host "${probeHost}" resolved to no public/LAN IP or link-local/metadata IP.`,
      'TLS_PROBE_BLOCKED'
    );
  }
  return records;
}

function resolveCertConfiguredExpiry(
  cert: Record<string, unknown>,
  domain: string
): { readonly expiryMs?: number; readonly earlyReturn?: Record<string, unknown> } {
  const domains = Array.isArray(cert.domain_names) ? (cert.domain_names as string[]) : [];
  if (!domainMatchesList(domain, domains)) {
    return { earlyReturn: { status: 'domain_not_covered', domain } };
  }
  const configuredMs = parseExpiryMs(cert);
  if (Number.isNaN(configuredMs)) {
    return { earlyReturn: { status: 'configured_expiry_unavailable' } };
  }
  return { expiryMs: configuredMs };
}

function shouldCheckMetadataHost(options: {
  readonly probeHost: string;
  readonly probeFn?: TlsProbeFn | undefined;
  readonly dnsLookupFn?: DnsLookupAllFn | undefined;
}): boolean {
  return net.isIP(options.probeHost) !== 0 || !options.probeFn || Boolean(options.dnsLookupFn);
}

export async function verifyTlsDeployment(
  client: NpmClient,
  options: {
    readonly certificateId: number;
    readonly domain: string;
    readonly probeHost: string;
    readonly port?: number | undefined;
    readonly timeoutMs?: number | undefined;
    readonly probeFn?: TlsProbeFn | undefined;
    readonly dnsLookupFn?: DnsLookupAllFn | undefined;
  }
): Promise<Record<string, unknown>> {
  const port = assertConcreteTlsInputs(options);
  const pinnedRecords = shouldCheckMetadataHost(options)
    ? await assertProbeHostNotMetadata(options.probeHost, options.dnsLookupFn)
    : undefined;
  const cert = await client.get<Record<string, unknown>>(
    `/nginx/certificates/${options.certificateId}`
  );
  const check = resolveCertConfiguredExpiry(cert, options.domain);
  if (check.earlyReturn) {
    return check.earlyReturn;
  }
  const probe = options.probeFn
    ? await options.probeFn(options.probeHost, options.domain, port, options.timeoutMs)
    : await defaultTlsProbe(options.probeHost, options.domain, port, {
        timeoutMs: options.timeoutMs,
        pinnedRecords,
      });
  return evaluateProbeOutcome(check.expiryMs!, probe);
}

function buildProbeFailure(
  configuredIso: string,
  probe: { readonly authorized: boolean; readonly error?: string }
): Record<string, unknown> {
  return {
    status: probe.error ? 'tls_connection_failed' : 'certificate_unverified',
    configured_expires_on: configuredIso,
    ...(probe.error ? { detail: probe.error } : {}),
  };
}

function evaluateProbeOutcome(
  configuredMs: number,
  probe: { readonly validTo?: string; readonly authorized: boolean; readonly error?: string }
): Record<string, unknown> {
  const configuredIso = new Date(configuredMs).toISOString();
  if (!probe.authorized || probe.error) {
    return buildProbeFailure(configuredIso, probe);
  }
  const servedMs = probe.validTo ? Date.parse(probe.validTo) : Number.NaN;
  if (Number.isNaN(servedMs)) {
    return { status: 'served_expiry_unavailable', configured_expires_on: configuredIso };
  }
  return {
    status: compareExpiryDates(configuredMs, servedMs),
    configured_expires_on: configuredIso,
    served_expires_on: new Date(servedMs).toISOString(),
  };
}

export interface CreateProxyWithLeInput {
  readonly domainNames: readonly string[];
  readonly forwardScheme: 'http' | 'https';
  readonly forwardHost: string;
  readonly forwardPort: number;
  readonly email?: string;
  readonly dnsChallenge?: boolean;
  readonly dnsProvider?: string;
  readonly dnsProviderCredentials?: string;
  readonly propagationSeconds?: number;
  readonly accessListId?: number;
  readonly dryRun?: boolean;
  readonly principalHasMutate?: boolean;
}

function buildOneShotProxyPayload(
  client: NpmClient,
  input: CreateProxyWithLeInput,
  certId: number | string
): Record<string, unknown> {
  return {
    ...client.config.proxyDefaults,
    domain_names: input.domainNames,
    forward_scheme: input.forwardScheme,
    forward_host: input.forwardHost,
    forward_port: input.forwardPort,
    certificate_id: certId,
    ssl_forced: true,
    access_list_id: input.accessListId ?? client.config.proxyDefaults.access_list_id,
    advanced_config: '',
    meta: {},
    locations: [],
  };
}

async function recoverTimedOutCert(
  client: NpmClient,
  domainNames: readonly string[]
): Promise<Record<string, unknown> | null> {
  try {
    const requested = new Set(domainNames.map(normalize));
    const certs = await client.get<Record<string, unknown>[]>('/nginx/certificates');
    const matches = certs.filter((c) => isSameDomainSet(c, requested));
    return matches.length === 1 ? matches[0]! : null;
  } catch {
    return null;
  }
}

function isSameDomainSet(cert: Record<string, unknown>, requested: ReadonlySet<string>): boolean {
  if (cert.provider !== 'letsencrypt' || !Array.isArray(cert.domain_names)) {
    return false;
  }
  const names = (cert.domain_names as string[]).map(normalize);
  return names.length === requested.size && names.every((n) => requested.has(n));
}

export async function createProxyHostWithLetsEncrypt(
  client: NpmClient,
  runtime: RuntimeConfig,
  input: CreateProxyWithLeInput
): Promise<Record<string, unknown>> {
  validateDomainNames(input.domainNames);
  validateForwardScheme(input.forwardScheme);
  validateHostOrIp(input.forwardHost, 'forward_host');
  validatePort(input.forwardPort, 'forward_port');
  assertIncomingProtectedDomainsClear(
    runtime,
    client.config,
    input.domainNames,
    'POST /nginx/proxy-hosts'
  );
  const version = await client.getVersion();
  const certPayload = buildLetsEncryptPayload(version, input);
  const previewProxy = buildOneShotProxyPayload(client, input, '<created_certificate_id>');
  if (input.dryRun === true) {
    return {
      dry_run: true,
      steps: [
        { method: 'POST', path: '/nginx/certificates', body: redactOutbound(certPayload) },
        { method: 'POST', path: '/nginx/proxy-hosts', body: previewProxy },
      ],
    };
  }
  assertWriteGates({
    runtime,
    instance: client.config,
    ...(input.principalHasMutate !== undefined
      ? { principalHasMutate: input.principalHasMutate }
      : {}),
  });
  return executeOneShotCertAndHost(client, certPayload, input);
}

function errorText(err: unknown): string {
  return redactErrorMessage(err instanceof Error ? err.message : String(err));
}

async function buildCertStepFailure(
  client: NpmClient,
  domainNames: readonly string[],
  err: unknown
): Promise<Record<string, unknown>> {
  const isTimeout = err instanceof NpmTransportError && err.code === 'TIMEOUT';
  const recovered = isTimeout ? await recoverTimedOutCert(client, domainNames) : null;
  return {
    ok: false,
    failed_step: 'create_certificate',
    error: errorText(err),
    created_certificate: recovered,
    created_proxy_host: null,
  };
}

async function requestCertStep(
  client: NpmClient,
  certPayload: Record<string, unknown>,
  domainNames: readonly string[]
): Promise<{
  readonly cert?: Record<string, unknown>;
  readonly errorResult?: Record<string, unknown>;
}> {
  try {
    const cert = await client.post<Record<string, unknown>>('/nginx/certificates', certPayload);
    return { cert };
  } catch (err) {
    return { errorResult: await buildCertStepFailure(client, domainNames, err) };
  }
}

function isPositiveCertId(id: unknown): id is number {
  return typeof id === 'number' && Number.isInteger(id) && id > 0;
}

async function createProxyHostStep(
  client: NpmClient,
  cert: Record<string, unknown>,
  input: CreateProxyWithLeInput
): Promise<Record<string, unknown>> {
  if (!isPositiveCertId(cert.id)) {
    return {
      ok: false,
      failed_step: 'create_proxy_host',
      error: 'Certificate creation returned no valid positive id',
      created_certificate: cert,
      created_proxy_host: null,
    };
  }
  try {
    const host = await client.post<Record<string, unknown>>(
      '/nginx/proxy-hosts',
      buildOneShotProxyPayload(client, input, cert.id)
    );
    return { ok: true, certificate: cert, proxy_host: host };
  } catch (err) {
    return {
      ok: false,
      failed_step: 'create_proxy_host',
      error: errorText(err),
      created_certificate: cert,
      created_proxy_host: null,
    };
  }
}

async function executeOneShotCertAndHost(
  client: NpmClient,
  certPayload: Record<string, unknown>,
  input: CreateProxyWithLeInput
): Promise<Record<string, unknown>> {
  const step1 = await requestCertStep(client, certPayload, input.domainNames);
  if (!step1.cert) {
    return step1.errorResult!;
  }
  return createProxyHostStep(client, step1.cert, input);
}
