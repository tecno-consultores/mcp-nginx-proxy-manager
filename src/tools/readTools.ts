// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as path from 'node:path';
import { z } from 'zod';
import type { NpmClient, QueryParams } from '../client/npmClient.js';
import type { RuntimeConfig } from '../config/inventory.js';
import { fetchAdaptiveLogSources, fetchAdaptiveLogTail } from '../logs/nginxLogReader.js';
import { NpmSecurityError } from '../security/errors.js';
import { resolveConfinedOutputPath } from '../security/fileGuard.js';
import { assertAuditScopeAllowed } from '../security/guardrails.js';
import { validatePositiveId } from '../security/validators.js';
import type { McpToolAnnotations, ToolProfileGroup } from '../server/toolProfiles.js';
import { RO_LOCAL, RO_OPEN_WORLD } from '../server/toolProfiles.js';
import { diffNpmConfig, saveGoldenSnapshot0600 } from '../services/configDiff.js';
import { checkNpmCves, type CveCheckOptions } from '../services/cveMatcher.js';
import {
  auditExpiringCertificates,
  findHostByDomain,
  verifyTlsDeployment,
  type TlsProbeFn,
} from '../services/diagnose.js';
import {
  getNpmDocTopic,
  searchNpmDocs,
  type DocsGroundingDeps,
  type DocsIndexCache,
} from '../services/docsGrounding.js';
import { exportComplianceSarif0600 } from '../services/sarifExport.js';
import { runFleetBatchAudit, type FleetBatchMode } from '../services/fleetBatch.js';
import { runNpmSecurityAudit } from '../services/securityAudit.js';
import { filterClientCollection } from './collectionFilter.js';

export interface ToolRuntimeContext {
  readonly runtime: RuntimeConfig;
  readonly getClient: (instanceId?: string) => NpmClient;
  readonly listClients: () => readonly NpmClient[];
  readonly docsCache: DocsIndexCache;
  readonly docsDeps: DocsGroundingDeps;
  readonly tlsProbeFn?: TlsProbeFn;
  readonly cveOptions?: CveCheckOptions;
  readonly principalHasMutate?: boolean;
  readonly principalHasAudit?: boolean;
  readonly elicitApproval?: (message: string) => Promise<boolean | null>;
  readonly nowMs: () => number;
}

export interface ToolExecutionOutput {
  readonly ok?: boolean;
  readonly status?: 'OK' | 'DRY_RUN' | 'ERROR';
  readonly summary: string;
  readonly data: Record<string, unknown>;
  readonly warnings?: string[];
}

export interface ToolSpec {
  readonly name: string;
  readonly title: string;
  readonly description: string;
  readonly group: ToolProfileGroup;
  readonly annotations: Readonly<McpToolAnnotations>;
  readonly inputSchema: Record<string, z.ZodType>;
  readonly execute: (
    ctx: ToolRuntimeContext,
    args: Record<string, unknown>
  ) => Promise<ToolExecutionOutput>;
}

const instanceOpt = {
  instance: z
    .string()
    .min(1)
    .optional()
    .describe('Target NPM instance ID (defaults to default_instance).'),
};

const basePagingArgs = {
  ...instanceOpt,
  compact: z.boolean().optional().describe('Return summary fields only (default false).'),
  limit: z
    .number()
    .int()
    .min(1)
    .max(500)
    .optional()
    .describe('Client-side page size (1..500; NPM has no server-side paging).'),
  offset: z.number().int().min(0).optional().describe('Client-side page offset (default 0).'),
};

const domainFilterArg = {
  domain: z
    .string()
    .optional()
    .describe('Case-insensitive substring filter on domain_names (client-side).'),
};

const enabledFilterArg = {
  enabled: z.boolean().optional().describe('Filter by enabled state (client-side).'),
};

const domainAndEnabledArgs = { ...basePagingArgs, ...domainFilterArg, ...enabledFilterArg };
const enabledOnlyArgs = { ...basePagingArgs, ...enabledFilterArg };
const domainOnlyArgs = { ...basePagingArgs, ...domainFilterArg };

function extractCollectionOpts(args: Record<string, unknown>, compactKeys: readonly string[]) {
  const out: Record<string, unknown> = { compactKeys };
  for (const k of ['domain', 'enabled', 'compact', 'limit', 'offset']) {
    if (args[k] !== undefined) {
      out[k] = args[k];
    }
  }
  return out;
}

function makeCollectionTool(opts: {
  readonly name: string;
  readonly title: string;
  readonly apiPath: string;
  readonly compactKeys: readonly string[];
  readonly inputSchema?: Record<string, z.ZodType>;
  readonly query?: QueryParams;
}): ToolSpec {
  return {
    name: opts.name,
    title: opts.title,
    description: `List ${opts.title.toLowerCase()} from NPM (${opts.apiPath}). NPM has no server-side paging; limit/offset/compact filter client-side.`,
    group: 'sre-ro',
    annotations: RO_LOCAL,
    inputSchema: opts.inputSchema ?? domainAndEnabledArgs,
    execute: async (ctx, args) => {
      const client = ctx.getClient(args.instance as string | undefined);
      const raw = await client.get<Record<string, unknown>[]>(opts.apiPath, opts.query);
      const page = filterClientCollection(raw, extractCollectionOpts(args, opts.compactKeys));
      return {
        summary: `Returned ${page.returned}/${page.total} items from ${opts.apiPath}`,
        data: page,
      };
    },
  };
}

async function captureDeclarativeSnapshot(client: NpmClient): Promise<Record<string, unknown>> {
  const [version, proxyHosts, redirectionHosts, deadHosts, streams, accessLists, settings] =
    await Promise.all([
      client.getVersion(),
      client.get<unknown[]>('/nginx/proxy-hosts'),
      client.get<unknown[]>('/nginx/redirection-hosts'),
      client.get<unknown[]>('/nginx/dead-hosts'),
      client.get<unknown[]>('/nginx/streams'),
      client.get<unknown[]>('/nginx/access-lists', { expand: 'items,clients' }),
      client.get<unknown[]>('/settings'),
    ]);
  return { version, proxyHosts, redirectionHosts, deadHosts, streams, accessLists, settings };
}

function buildCoreInventoryTools(): ToolSpec[] {
  return [
    {
      name: 'npm_list_instances',
      title: 'List NPM Instances',
      description:
        'List configured Nginx Proxy Manager instances, write-gate posture, and circuit breaker state (0 secrets).',
      group: 'sre-ro',
      annotations: RO_LOCAL,
      inputSchema: {},
      execute: (ctx) => {
        const items = ctx.listClients().map((c) => ({
          id: c.config.id,
          url: c.config.url,
          allow_writes: ctx.runtime.allowWrites && c.config.allowWrites,
          circuit_state: c.circuitBreaker.getState(),
          protected_domains_count: c.config.protectedDomains.length,
        }));
        return Promise.resolve({
          summary: `Found ${items.length} configured NPM instance(s).`,
          data: { instances: items },
        });
      },
    },
    {
      name: 'npm_get_instance_health',
      title: 'Get NPM Instance Health',
      description: 'Probe NPM root /api health, detected version tuple, and host counts.',
      group: 'sre-ro',
      annotations: RO_LOCAL,
      inputSchema: instanceOpt,
      execute: async (ctx, args) => {
        const client = ctx.getClient(args.instance as string | undefined);
        const [version, report] = await Promise.all([
          client.getVersion(),
          client.get<Record<string, unknown>>('/reports/hosts'),
        ]);
        return {
          summary: `NPM instance ${client.config.id} healthy (v${version.major}.${version.minor}.${version.revision}).`,
          data: { instance: client.config.id, version, hosts_report: report },
        };
      },
    },
    makeCollectionTool({
      name: 'npm_list_proxy_hosts',
      title: 'List Proxy Hosts',
      apiPath: '/nginx/proxy-hosts',
      compactKeys: [
        'id',
        'domain_names',
        'forward_scheme',
        'forward_host',
        'forward_port',
        'certificate_id',
        'ssl_forced',
        'enabled',
      ],
    }),
    {
      name: 'npm_get_proxy_host',
      title: 'Get Proxy Host',
      description: 'Fetch a single NPM proxy host by positive integer ID.',
      group: 'sre-ro',
      annotations: RO_LOCAL,
      inputSchema: { ...instanceOpt, id: z.number().int().min(1) },
      execute: async (ctx, args) => {
        const id = validatePositiveId(args.id as number, 'id');
        const host = await ctx
          .getClient(args.instance as string | undefined)
          .get<Record<string, unknown>>(`/nginx/proxy-hosts/${id}`);
        return { summary: `Fetched proxy host ${id}.`, data: { proxy_host: host } };
      },
    },
    makeCollectionTool({
      name: 'npm_list_redirection_hosts',
      title: 'List Redirection Hosts',
      apiPath: '/nginx/redirection-hosts',
      compactKeys: [
        'id',
        'domain_names',
        'forward_http_code',
        'forward_scheme',
        'forward_domain_name',
        'certificate_id',
        'enabled',
      ],
    }),
    makeCollectionTool({
      name: 'npm_list_dead_hosts',
      title: 'List 404 Dead Hosts',
      apiPath: '/nginx/dead-hosts',
      compactKeys: ['id', 'domain_names', 'certificate_id', 'ssl_forced', 'enabled'],
    }),
    makeCollectionTool({
      name: 'npm_list_streams',
      title: 'List TCP/UDP Streams',
      apiPath: '/nginx/streams',
      inputSchema: enabledOnlyArgs,
      compactKeys: [
        'id',
        'incoming_port',
        'forwarding_host',
        'forwarding_port',
        'tcp_forwarding',
        'udp_forwarding',
        'certificate_id',
        'enabled',
      ],
    }),
    makeCollectionTool({
      name: 'npm_list_certificates',
      title: 'List SSL Certificates',
      apiPath: '/nginx/certificates',
      inputSchema: domainOnlyArgs,
      compactKeys: ['id', 'provider', 'nice_name', 'domain_names', 'expires_on'],
    }),
  ];
}

function buildAuxiliaryReadTools(): ToolSpec[] {
  return [
    {
      name: 'npm_list_dns_providers',
      title: 'List Certbot DNS Providers',
      description: 'List supported Certbot DNS-01 providers and their credential format templates.',
      group: 'sre-ro',
      annotations: RO_LOCAL,
      inputSchema: instanceOpt,
      execute: async (ctx, args) => {
        const providers = await ctx
          .getClient(args.instance as string | undefined)
          .get<unknown[]>('/nginx/certificates/dns-providers');
        return { summary: `Listed ${providers.length} DNS providers.`, data: { providers } };
      },
    },
    makeCollectionTool({
      name: 'npm_list_access_lists',
      title: 'List Access Lists',
      apiPath: '/nginx/access-lists',
      inputSchema: basePagingArgs,
      query: { expand: 'items,clients' },
      compactKeys: ['id', 'name', 'satisfy_any', 'pass_auth'],
    }),
    {
      name: 'npm_list_settings',
      title: 'List NPM Settings',
      description: 'Read global Nginx Proxy Manager settings (/settings).',
      group: 'sre-ro',
      annotations: RO_LOCAL,
      inputSchema: instanceOpt,
      execute: async (ctx, args) => {
        const settings = await ctx
          .getClient(args.instance as string | undefined)
          .get<unknown[]>('/settings');
        return { summary: `Listed ${settings.length} settings.`, data: { settings } };
      },
    },
    {
      name: 'npm_list_audit_log',
      title: 'List NPM Audit Log',
      description: 'Read recent administrative audit log entries from NPM (/audit-log).',
      group: 'sre-ro',
      annotations: RO_LOCAL,
      inputSchema: { ...instanceOpt, limit: z.number().int().min(1).max(200).optional() },
      execute: async (ctx, args) => {
        assertAuditScopeAllowed(ctx.principalHasAudit);
        const entries = await ctx
          .getClient(args.instance as string | undefined)
          .get<unknown[]>('/audit-log');
        const max = (args.limit as number | undefined) ?? 50;
        const sliced = entries.slice(0, max);
        return {
          summary: `Returned ${sliced.length}/${entries.length} audit log entries.`,
          data: { entries: sliced },
        };
      },
    },
    {
      name: 'npm_get_hosts_report',
      title: 'Get Hosts Report',
      description: 'Fetch NPM host counts summary (/reports/hosts).',
      group: 'sre-ro',
      annotations: RO_LOCAL,
      inputSchema: instanceOpt,
      execute: async (ctx, args) => {
        const report = await ctx
          .getClient(args.instance as string | undefined)
          .get<Record<string, unknown>>('/reports/hosts');
        return { summary: 'Fetched NPM hosts report.', data: { report } };
      },
    },
    {
      name: 'npm_list_log_sources',
      title: 'List Log Sources',
      description:
        'List available NPM log sources via native v2.17+ REST (/api/logs/sources) or local log_dir fallback on <2.17.',
      group: 'sre-ro',
      annotations: RO_LOCAL,
      inputSchema: instanceOpt,
      execute: async (ctx, args) => {
        const data = (await fetchAdaptiveLogSources(
          ctx.getClient(args.instance as string | undefined)
        )) as Record<string, unknown>;
        return { summary: 'Listed NPM log sources.', data };
      },
    },
    {
      name: 'npm_get_logs_tail',
      title: 'Tail NPM Logs',
      description:
        'Read bounded log tail via native v2.17+ REST (/api/logs/tail) or local log_dir fallback on <2.17.',
      group: 'sre-ro',
      annotations: RO_LOCAL,
      inputSchema: {
        ...instanceOpt,
        type: z.enum(['system', 'letsencrypt', 'host']),
        host_type: z.enum(['proxy', 'redirection', 'dead', 'stream']).optional(),
        host_id: z.number().int().min(1).optional(),
        channel: z.enum(['access', 'error']).optional(),
        lines: z.number().int().min(1).max(1000).optional(),
        level: z.string().optional(),
        search: z.string().max(200).optional(),
      },
      execute: async (ctx, args) => {
        const data = (await fetchAdaptiveLogTail(
          ctx.getClient(args.instance as string | undefined),
          args as unknown as Parameters<typeof fetchAdaptiveLogTail>[1]
        )) as Record<string, unknown>;
        return { summary: 'Fetched NPM log tail.', data };
      },
    },
  ];
}

function resolveOptionalConfinedFile(
  outputDir: string | undefined,
  raw: unknown
): string | undefined {
  if (typeof raw !== 'string') {
    return undefined;
  }
  return resolveConfinedOutputPath({ outputDir, requestedPath: raw });
}

function resolveDiffPublicKey(ctx: ToolRuntimeContext, rawArg: unknown): string | undefined {
  const pinned = ctx.runtime.baselinePubkeyPath;
  if (pinned === undefined) {
    return resolveOptionalConfinedFile(ctx.runtime.outputDir, rawArg);
  }
  if (typeof rawArg === 'string' && path.resolve(rawArg) !== path.resolve(pinned)) {
    throw new NpmSecurityError(
      'Cannot override administrator-pinned NPM_BASELINE_PUBKEY_PATH.',
      'PUBKEY_OVERRIDE_FORBIDDEN'
    );
  }
  return pinned;
}

function extractDiffOpts(ctx: ToolRuntimeContext, args: Record<string, unknown>) {
  const pubKey = resolveDiffPublicKey(ctx, args.ed25519_public_key_path);
  const sigPath = resolveOptionalConfinedFile(ctx.runtime.outputDir, args.signature_file_path);
  return {
    ...(typeof args.expected_sha256 === 'string' ? { expectedSha256: args.expected_sha256 } : {}),
    ...(sigPath !== undefined ? { signatureFilePath: sigPath } : {}),
    ...(pubKey !== undefined ? { ed25519PublicKeyPath: pubKey } : {}),
  };
}

async function executeDiffConfigTool(ctx: ToolRuntimeContext, args: Record<string, unknown>) {
  assertAuditScopeAllowed(ctx.principalHasAudit);
  const isSave = args.mode === 'save_golden';
  const baselinePath = resolveConfinedOutputPath({
    outputDir: ctx.runtime.outputDir,
    requestedPath: args.baseline_path as string,
    createBase: isSave,
  });
  const live = await captureDeclarativeSnapshot(ctx.getClient(args.instance as string | undefined));
  if (isSave) {
    const saved = saveGoldenSnapshot0600(baselinePath, live);
    return {
      summary: `Saved 0600 golden snapshot to ${saved.filePath}.`,
      data: saved as unknown as Record<string, unknown>,
    };
  }
  const diff = diffNpmConfig(baselinePath, live, extractDiffOpts(ctx, args));
  return {
    summary: diff.drifted
      ? `Detected ${diff.changes.length} config drift change(s).`
      : 'Zero configuration drift detected.',
    data: diff as unknown as Record<string, unknown>,
  };
}

function buildDiagnosticsAndSecOpsTools(): ToolSpec[] {
  return [
    {
      name: 'npm_find_host_by_domain',
      title: 'Find Host by Domain',
      description:
        'Cross-resource reverse lookup (proxy/redirection/dead hosts + certificates) for an exact or wildcard domain.',
      group: 'sre-ro',
      annotations: RO_LOCAL,
      inputSchema: { ...instanceOpt, domain: z.string().min(1) },
      execute: async (ctx, args) => {
        const res = await findHostByDomain(
          ctx.getClient(args.instance as string | undefined),
          args.domain as string
        );
        return { summary: `Completed domain lookup for ${String(args.domain)}.`, data: res };
      },
    },
    {
      name: 'npm_audit_expiring_certificates',
      title: 'Audit Expiring Certificates',
      description:
        'List expired and soon-to-expire TLS certificates with reverse used_by host/stream references.',
      group: 'sre-ro',
      annotations: RO_LOCAL,
      inputSchema: { ...instanceOpt, days: z.number().int().min(1).max(3650).optional() },
      execute: async (ctx, args) => {
        const certs = await auditExpiringCertificates(
          ctx.getClient(args.instance as string | undefined),
          (args.days as number | undefined) ?? 30,
          ctx.nowMs()
        );
        return {
          summary: `Found ${certs.length} expired/expiring certificate(s).`,
          data: { certificates: certs },
        };
      },
    },
    {
      name: 'npm_verify_tls_deployment',
      title: 'Verify Live TLS Deployment',
      description:
        'Compare NPM configured certificate expiry against the live TLS leaf certificate served on port 443.',
      group: 'sre-ro',
      annotations: RO_OPEN_WORLD,
      inputSchema: {
        ...instanceOpt,
        certificate_id: z.number().int().min(1),
        domain: z.string().min(1),
        probe_host: z.string().min(1),
        port: z.number().int().min(1).max(65535).optional(),
      },
      execute: async (ctx, args) => {
        const res = await verifyTlsDeployment(ctx.getClient(args.instance as string | undefined), {
          certificateId: args.certificate_id as number,
          domain: args.domain as string,
          probeHost: args.probe_host as string,
          port: args.port as number | undefined,
          probeFn: ctx.tlsProbeFn,
        });
        return { summary: `TLS probe status: ${String(res.status)}.`, data: res };
      },
    },
    {
      name: 'npm_audit_security',
      title: 'Run NPM Security Posture Audit',
      description:
        'Evaluate 21 deterministic Nginx Proxy Manager hardening checks across hosts, certs, access lists, streams, and settings.',
      group: 'sre-ro',
      annotations: RO_LOCAL,
      inputSchema: instanceOpt,
      execute: async (ctx, args) => {
        assertAuditScopeAllowed(ctx.principalHasAudit);
        const report = await runNpmSecurityAudit(
          ctx.getClient(args.instance as string | undefined),
          ctx.nowMs()
        );
        return {
          summary: `Security audit: ${report.passedChecks}/${report.totalChecks} passed (${report.failedChecks} failed).`,
          data: report as unknown as Record<string, unknown>,
        };
      },
    },
    {
      name: 'npm_check_cves',
      title: 'Check NPM Fleet CVEs',
      description:
        'Match detected NPM version against offline curated advisories and opt-in NIST NVD v2.0 (disabled in NPM_OFFLINE=true).',
      group: 'sre-ro',
      annotations: RO_OPEN_WORLD,
      inputSchema: { ...instanceOpt, query_nvd: z.boolean().optional() },
      execute: async (ctx, args) => {
        assertAuditScopeAllowed(ctx.principalHasAudit);
        const v = await ctx.getClient(args.instance as string | undefined).getVersion();
        const verStr = `${v.major}.${v.minor}.${v.revision}`;
        const report = await checkNpmCves(verStr, {
          ...ctx.cveOptions,
          offlineMode: ctx.runtime.offline,
          queryNvd: args.query_nvd === true,
        });
        return {
          summary: `CVE check for NPM v${verStr}: ${report.matches.length} advisory match(es).`,
          data: report as unknown as Record<string, unknown>,
        };
      },
    },
    {
      name: 'npm_diff_config',
      title: 'Diff Signed Declarative Config',
      description:
        'Save or compare canonicalized volatile-stripped NPM fleet snapshots confined inside NPM_OUTPUT_DIR with SHA-256 and optional Ed25519 signature verification.',
      group: 'sre-ro',
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: false,
      },
      inputSchema: {
        ...instanceOpt,
        mode: z.enum(['diff', 'save_golden']),
        baseline_path: z.string().min(1),
        expected_sha256: z.string().optional(),
        signature_file_path: z.string().optional(),
        ed25519_public_key_path: z.string().optional(),
      },
      execute: async (ctx, args) => executeDiffConfigTool(ctx, args),
    },
    {
      name: 'npm_export_compliance_sarif',
      title: 'Export Compliance SARIF 2.1.0',
      description:
        'Run the 21-check security posture audit and write local 0600 SARIF 2.1.0 + .sha256 sidecar confined inside NPM_OUTPUT_DIR.',
      group: 'sre-ro',
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: false,
      },
      inputSchema: { ...instanceOpt, output_dir: z.string().min(1).optional() },
      execute: async (ctx, args) => {
        assertAuditScopeAllowed(ctx.principalHasAudit);
        const requested =
          typeof args.output_dir === 'string' ? args.output_dir : (ctx.runtime.outputDir ?? '');
        const confinedDir = resolveConfinedOutputPath({
          outputDir: ctx.runtime.outputDir,
          requestedPath: requested,
          allowBaseItself: true,
          createBase: true,
        });
        const report = await runNpmSecurityAudit(
          ctx.getClient(args.instance as string | undefined),
          ctx.nowMs()
        );
        const exported = exportComplianceSarif0600(confinedDir, report);
        return {
          summary: `Exported SARIF 2.1.0 (${exported.findingCount} finding(s)) to ${exported.sarifPath}.`,
          data: exported as unknown as Record<string, unknown>,
        };
      },
    },
    {
      name: 'npm_batch_fleet_audit',
      title: 'Multi-Instance Concurrent Health & Audit Batch',
      description:
        'Execute bounded-concurrency health checks and/or 21-control security posture audits across multiple NPM instances with per-instance latency budgets and fail-soft fault isolation.',
      group: 'sre-ro',
      annotations: RO_LOCAL,
      inputSchema: {
        mode: z.enum(['health', 'audit', 'both']).optional(),
        instances: z.array(z.string().min(1)).min(1).max(64).optional(),
        concurrency: z.number().int().min(1).max(10).optional(),
        per_instance_timeout_ms: z.number().int().min(500).max(60_000).optional(),
      },
      execute: async (ctx, args) => {
        const mode = (args.mode as FleetBatchMode | undefined) ?? 'health';
        if (mode !== 'health') {
          assertAuditScopeAllowed(ctx.principalHasAudit);
        }
        const report = await runFleetBatchAudit(
          ctx.listClients(),
          buildFleetBatchOptions(args, mode, ctx.nowMs)
        );
        return {
          summary: `Batch ${report.mode} completed across ${report.total} instance(s): ${report.succeeded} OK, ${report.timedOut} timeout, ${report.failed} error (p95=${report.p95LatencyMs}ms).`,
          data: report as unknown as Record<string, unknown>,
        };
      },
    },
  ];
}

function buildFleetBatchOptions(
  args: Record<string, unknown>,
  mode: FleetBatchMode,
  nowMs: () => number
): Parameters<typeof runFleetBatchAudit>[1] {
  return {
    mode,
    nowMs,
    ...(Array.isArray(args.instances) ? { instances: args.instances as string[] } : {}),
    ...(typeof args.concurrency === 'number' ? { concurrency: args.concurrency } : {}),
    ...(typeof args.per_instance_timeout_ms === 'number'
      ? { perInstanceTimeoutMs: args.per_instance_timeout_ms }
      : {}),
  };
}

function buildDocsGroundingTools(): ToolSpec[] {
  return [
    {
      name: 'npm_search_docs',
      title: 'Search Official NPM Docs & OpenAPI',
      description:
        'Search official https://nginxproxymanager.com/ documentation (24h cache + offline fallback) and NPM REST OpenAPI schema (/api/schema or pinned v2.17.1).',
      group: 'sre-ro',
      annotations: RO_OPEN_WORLD,
      inputSchema: {
        ...instanceOpt,
        query: z.string().min(1),
        category: z.string().optional(),
        kind: z.enum(['all', 'guide', 'api']).optional(),
        max_results: z.number().int().min(1).max(10).optional(),
      },
      execute: async (ctx, args) => {
        const res = await searchNpmDocs(
          ctx.docsCache,
          {
            query: args.query as string,
            offline: ctx.runtime.offline,
            ...(typeof args.instance === 'string' ? { instance: args.instance } : {}),
            ...(typeof args.category === 'string' ? { category: args.category } : {}),
            ...(args.kind ? { kind: args.kind as 'all' | 'guide' | 'api' } : {}),
            ...(typeof args.max_results === 'number' ? { max_results: args.max_results } : {}),
          },
          ctx.docsDeps
        );
        return {
          summary: `Found ${String(res.total_returned)} doc result(s) (${String(res.source)}).`,
          data: res,
        };
      },
    },
    {
      name: 'npm_get_doc_topic',
      title: 'Get Official NPM Doc Topic',
      description:
        'Fetch clean plain-text documentation from https://nginxproxymanager.com/* (SSRF/DNS-guarded) or resolve local api:<path> OpenAPI contracts.',
      group: 'sre-ro',
      annotations: RO_OPEN_WORLD,
      inputSchema: {
        doc_path_or_url: z.string().min(1),
        max_characters: z.number().int().min(256).max(32_000).optional(),
      },
      execute: async (ctx, args) => {
        const res = await getNpmDocTopic(
          {
            doc_path_or_url: args.doc_path_or_url as string,
            offline: ctx.runtime.offline,
            ...(typeof args.max_characters === 'number'
              ? { max_characters: args.max_characters }
              : {}),
          },
          ctx.docsDeps
        );
        return {
          summary: `Loaded doc topic ${String(res.url)} (${String(res.character_count)} chars).`,
          data: res,
        };
      },
    },
  ];
}

export function buildAllReadTools(): ToolSpec[] {
  return [
    ...buildCoreInventoryTools(),
    ...buildAuxiliaryReadTools(),
    ...buildDiagnosticsAndSecOpsTools(),
    ...buildDocsGroundingTools(),
  ];
}
