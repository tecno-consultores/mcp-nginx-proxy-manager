// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { z } from 'zod';
import { buildLetsEncryptPayload, type MutableResourceKind } from '../client/versionCompat.js';
import {
  assertAccountMutationAllowed,
  assertAdvancedConfigAllowed,
  assertCertExportAllowed,
  assertNotSelfAccount,
  assertNotTokenOracle,
  assertProtectedDependentsClear,
  assertProtectedDomainsClear,
  assertWriteGates,
  GuardrailRefusalError,
  type DependencyKind,
  type HostFamily,
} from '../security/guardrails.js';
import {
  validateDomainNames,
  validateForwardScheme,
  validateHostOrIp,
  validateIpOrCidr,
  validateLocationPath,
  validatePort,
  validatePositiveId,
  validateRedirectCode,
  validateSettingId,
} from '../security/validators.js';
import { WRITE_DESTRUCTIVE, WRITE_SAFE } from '../server/toolProfiles.js';
import { createProxyHostWithLetsEncrypt } from '../services/diagnose.js';
import { executeWithRollback, type HybridSafeModePlanner } from '../services/safeMode.js';
import type { ToolRuntimeContext, ToolSpec } from './readTools.js';

export interface MutationToolContext extends ToolRuntimeContext {
  readonly planner: HybridSafeModePlanner;
}

const instanceOpt = {
  instance: z.string().min(1).optional(),
};

const locationSchema = z.object({
  path: z.string().min(1),
  forward_scheme: z.enum(['http', 'https']),
  forward_host: z.string().min(1),
  forward_port: z.number().int().min(1).max(65535),
  advanced_config: z.string().optional(),
});

function validateLocationsList(
  locations: readonly z.infer<typeof locationSchema>[] | undefined
): void {
  for (const loc of locations ?? []) {
    validateLocationPath(loc.path);
    validateForwardScheme(loc.forward_scheme);
    validateHostOrIp(loc.forward_host, 'location.forward_host');
    validatePort(loc.forward_port, 'location.forward_port');
  }
}

function assertMutationAuthorized(ctx: ToolRuntimeContext, instanceId?: string) {
  const client = ctx.getClient(instanceId);
  assertWriteGates({
    runtime: ctx.runtime,
    instance: client.config,
    ...(ctx.principalHasMutate !== undefined ? { principalHasMutate: ctx.principalHasMutate } : {}),
  });
  return client;
}

const OPTIONAL_PROXY_FIELDS = [
  'certificate_id',
  'access_list_id',
  'ssl_forced',
  'hsts_enabled',
  'block_exploits',
  'caching_enabled',
  'allow_websocket_upgrade',
] as const;

function pickDefinedFields(
  args: Record<string, unknown>,
  keys: readonly string[]
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const key of keys) {
    if (args[key] !== undefined) {
      out[key] = args[key];
    }
  }
  return out;
}

function buildProxyCreatePayload(
  ctx: ToolRuntimeContext,
  args: Record<string, unknown>
): Record<string, unknown> {
  const client = ctx.getClient(args.instance as string | undefined);
  const domains = validateDomainNames(args.domain_names as string[]);
  const scheme = validateForwardScheme(args.forward_scheme as string);
  const host = validateHostOrIp(args.forward_host as string, 'forward_host');
  const port = validatePort(args.forward_port as number, 'forward_port');
  const locs = args.locations as z.infer<typeof locationSchema>[] | undefined;
  validateLocationsList(locs);
  assertAdvancedConfigAllowed(ctx.runtime, args.advanced_config as string | undefined, locs);
  return {
    ...client.config.proxyDefaults,
    domain_names: domains,
    forward_scheme: scheme,
    forward_host: host,
    forward_port: port,
    ...pickDefinedFields(args, OPTIONAL_PROXY_FIELDS),
    advanced_config: typeof args.advanced_config === 'string' ? args.advanced_config : '',
    locations: locs ?? [],
    meta: {},
  };
}

function buildProxyOpsTools(planner: HybridSafeModePlanner): ToolSpec[] {
  return [
    {
      name: 'npm_create_proxy_host',
      title: 'Create Proxy Host',
      description:
        'Create an NPM proxy host with secure instance defaults, dry_run preview, and advanced_config latch.',
      group: 'proxy-ops',
      annotations: WRITE_SAFE,
      inputSchema: {
        ...instanceOpt,
        domain_names: z.array(z.string().min(1)).min(1),
        forward_scheme: z.enum(['http', 'https']),
        forward_host: z.string().min(1),
        forward_port: z.number().int().min(1).max(65535),
        certificate_id: z.number().int().min(0).optional(),
        access_list_id: z.number().int().min(0).optional(),
        ssl_forced: z.boolean().optional(),
        hsts_enabled: z.boolean().optional(),
        block_exploits: z.boolean().optional(),
        caching_enabled: z.boolean().optional(),
        allow_websocket_upgrade: z.boolean().optional(),
        advanced_config: z.string().max(16_384).optional(),
        locations: z.array(locationSchema).optional(),
        dry_run: z.boolean().optional(),
      },
      execute: async (ctx, args) => {
        const payload = buildProxyCreatePayload(ctx, args);
        if (args.dry_run === true) {
          return {
            status: 'DRY_RUN',
            summary: 'Dry-run preview for POST /nginx/proxy-hosts.',
            data: { payload },
          };
        }
        const client = assertMutationAuthorized(ctx, args.instance as string | undefined);
        const created = await client.post<Record<string, unknown>>('/nginx/proxy-hosts', payload);
        return {
          summary: `Created proxy host ${String(created.id)}.`,
          data: { proxy_host: created },
        };
      },
    },
    {
      name: 'npm_update_proxy_host',
      title: 'Update Proxy Host',
      description:
        'Update an NPM proxy host using S1 live-state check, serialized PUT merge mutex, dry_run preview, and rollback on failure.',
      group: 'proxy-ops',
      annotations: WRITE_SAFE,
      inputSchema: {
        ...instanceOpt,
        id: z.number().int().min(1),
        updates: z.record(z.string(), z.unknown()),
        dry_run: z.boolean().optional(),
      },
      execute: async (ctx, args) => {
        const id = validatePositiveId(args.id as number, 'id');
        const updates = args.updates as Record<string, unknown>;
        assertAdvancedConfigAllowed(
          ctx.runtime,
          typeof updates.advanced_config === 'string' ? updates.advanced_config : undefined,
          Array.isArray(updates.locations)
            ? (updates.locations as { advanced_config?: string }[])
            : undefined
        );
        const client = ctx.getClient(args.instance as string | undefined);
        const live = await assertProtectedDomainsClear(client, ctx.runtime, 'proxy-hosts', id);
        if (args.dry_run === true) {
          return {
            status: 'DRY_RUN',
            summary: `Dry-run preview for PUT /nginx/proxy-hosts/${id}.`,
            data: { current: live, updates },
          };
        }
        assertMutationAuthorized(ctx, args.instance as string | undefined);
        const receipt = await executeWithRollback({
          takeSnapshot: () => Promise.resolve(live),
          apply: () =>
            client.updateResourceMerged<Record<string, unknown>>('proxy-hosts', id, updates),
          rollback: async (snap) => {
            await client.updateResourceMerged('proxy-hosts', id, snap);
          },
        });
        return {
          summary: `Updated proxy host ${id} (applied=${receipt.applied}).`,
          data: receipt as unknown as Record<string, unknown>,
        };
      },
    },
    {
      name: 'npm_create_proxy_host_with_letsencrypt',
      title: "Create HTTPS Proxy Host with Let's Encrypt",
      description:
        "One-shot Let's Encrypt certificate (HTTP-01 or DNS-01) + HTTPS-forced proxy host creation with dry_run and timeout recovery.",
      group: 'proxy-ops',
      annotations: WRITE_SAFE,
      inputSchema: {
        ...instanceOpt,
        domain_names: z.array(z.string().min(1)).min(1),
        forward_scheme: z.enum(['http', 'https']),
        forward_host: z.string().min(1),
        forward_port: z.number().int().min(1).max(65535),
        email: z.string().optional(),
        dns_challenge: z.boolean().optional(),
        dns_provider: z.string().optional(),
        dns_provider_credentials: z.string().optional(),
        propagation_seconds: z.number().int().min(0).optional(),
        access_list_id: z.number().int().min(0).optional(),
        dry_run: z.boolean().optional(),
      },
      execute: async (ctx, args) => executeCreateProxyWithLeTool(ctx, args),
    },
    {
      name: 'npm_enable_host',
      title: 'Enable NPM Host or Stream',
      description: 'Re-enable a disabled proxy, redirection, dead host, or stream.',
      group: 'proxy-ops',
      annotations: WRITE_SAFE,
      inputSchema: {
        ...instanceOpt,
        family: z.enum(['proxy-hosts', 'redirection-hosts', 'dead-hosts', 'streams']),
        id: z.number().int().min(1),
      },
      execute: async (ctx, args) => {
        const id = validatePositiveId(args.id as number, 'id');
        const family = args.family as HostFamily;
        const client = assertMutationAuthorized(ctx, args.instance as string | undefined);
        await client.post(`/nginx/${family}/${id}/enable`);
        return { summary: `Enabled ${family}/${id}.`, data: { family, id, enabled: true } };
      },
    },
    {
      name: 'npm_upsert_redirection_host',
      title: 'Create or Update Redirection Host',
      description:
        'Create (omit id) or update (provide id) an NPM redirection host with S1 protection and dry_run.',
      group: 'proxy-ops',
      annotations: WRITE_SAFE,
      inputSchema: {
        ...instanceOpt,
        id: z.number().int().min(1).optional(),
        domain_names: z.array(z.string().min(1)).min(1),
        forward_http_code: z.number().int(),
        forward_scheme: z.enum(['auto', 'http', 'https']),
        forward_domain_name: z.string().min(1),
        preserve_path: z.boolean().optional(),
        certificate_id: z.number().int().min(0).optional(),
        ssl_forced: z.boolean().optional(),
        block_exploits: z.boolean().optional(),
        advanced_config: z.string().optional(),
        dry_run: z.boolean().optional(),
      },
      execute: async (ctx, args) => executeRedirectionUpsert(ctx, args),
    },
    {
      name: 'npm_upsert_dead_host',
      title: 'Create or Update 404 Dead Host',
      description: 'Create or update an NPM 404 dead host with S1 protection and dry_run.',
      group: 'proxy-ops',
      annotations: WRITE_SAFE,
      inputSchema: {
        ...instanceOpt,
        id: z.number().int().min(1).optional(),
        domain_names: z.array(z.string().min(1)).min(1),
        certificate_id: z.number().int().min(0).optional(),
        ssl_forced: z.boolean().optional(),
        advanced_config: z.string().optional(),
        dry_run: z.boolean().optional(),
      },
      execute: async (ctx, args) => executeDeadHostUpsert(ctx, args),
    },
    {
      name: 'npm_upsert_stream',
      title: 'Create or Update TCP/UDP Stream',
      description:
        'Create or update an NPM L4 TCP/UDP stream with protocol validation and dry_run.',
      group: 'proxy-ops',
      annotations: WRITE_SAFE,
      inputSchema: {
        ...instanceOpt,
        id: z.number().int().min(1).optional(),
        incoming_port: z.number().int().min(1).max(65535),
        forwarding_host: z.string().min(1),
        forwarding_port: z.number().int().min(1).max(65535),
        tcp_forwarding: z.boolean(),
        udp_forwarding: z.boolean(),
        certificate_id: z.number().int().min(0).optional(),
        dry_run: z.boolean().optional(),
      },
      execute: async (ctx, args) => executeStreamUpsert(ctx, args),
    },
    {
      name: 'npm_upsert_access_list',
      title: 'Create or Update Access List',
      description:
        'Create or update an NPM access list with IP/CIDR validation, S1 protected dependent scan, and dry_run.',
      group: 'proxy-ops',
      annotations: WRITE_SAFE,
      inputSchema: {
        ...instanceOpt,
        id: z.number().int().min(1).optional(),
        name: z.string().min(1),
        satisfy_any: z.boolean().optional(),
        pass_auth: z.boolean().optional(),
        items: z.array(z.object({ username: z.string().min(1), password: z.string() })).optional(),
        clients: z
          .array(z.object({ address: z.string().min(1), directive: z.enum(['allow', 'deny']) }))
          .optional(),
        dry_run: z.boolean().optional(),
      },
      execute: async (ctx, args) => executeAccessListUpsert(ctx, args),
    },
    ...buildDestructivePlannerTools(planner),
  ];
}

async function executeRedirectionUpsert(ctx: ToolRuntimeContext, args: Record<string, unknown>) {
  validateDomainNames(args.domain_names as string[]);
  validateRedirectCode(args.forward_http_code as number);
  assertAdvancedConfigAllowed(ctx.runtime, args.advanced_config as string | undefined);
  const payload = {
    domain_names: args.domain_names,
    forward_http_code: args.forward_http_code,
    forward_scheme: args.forward_scheme,
    forward_domain_name: args.forward_domain_name,
    preserve_path: args.preserve_path !== false,
    certificate_id: (args.certificate_id as number | undefined) ?? 0,
    ssl_forced: args.ssl_forced === true,
    block_exploits: args.block_exploits !== false,
    advanced_config: typeof args.advanced_config === 'string' ? args.advanced_config : '',
    meta: {},
  };
  return finishResourceUpsert(ctx, 'redirection-hosts', args, payload);
}

async function executeDeadHostUpsert(ctx: ToolRuntimeContext, args: Record<string, unknown>) {
  validateDomainNames(args.domain_names as string[]);
  assertAdvancedConfigAllowed(ctx.runtime, args.advanced_config as string | undefined);
  const payload = {
    domain_names: args.domain_names,
    certificate_id: (args.certificate_id as number | undefined) ?? 0,
    ssl_forced: args.ssl_forced === true,
    advanced_config: typeof args.advanced_config === 'string' ? args.advanced_config : '',
    meta: {},
  };
  return finishResourceUpsert(ctx, 'dead-hosts', args, payload);
}

async function executeStreamUpsert(ctx: ToolRuntimeContext, args: Record<string, unknown>) {
  validatePort(args.incoming_port as number, 'incoming_port');
  validateHostOrIp(args.forwarding_host as string, 'forwarding_host');
  validatePort(args.forwarding_port as number, 'forwarding_port');
  if (args.tcp_forwarding !== true && args.udp_forwarding !== true) {
    throw new GuardrailRefusalError({
      control: 'STREAM_PROTOCOL',
      message: 'At least one of tcp_forwarding or udp_forwarding must be true.',
      remedy: 'Enable tcp_forwarding and/or udp_forwarding.',
    });
  }
  const payload = {
    incoming_port: args.incoming_port,
    forwarding_host: args.forwarding_host,
    forwarding_port: args.forwarding_port,
    tcp_forwarding: args.tcp_forwarding,
    udp_forwarding: args.udp_forwarding,
    certificate_id: (args.certificate_id as number | undefined) ?? 0,
    meta: {},
  };
  return finishResourceUpsert(ctx, 'streams', args, payload);
}

async function executeAccessListUpsert(ctx: ToolRuntimeContext, args: Record<string, unknown>) {
  const clients =
    (args.clients as { address: string; directive: 'allow' | 'deny' }[] | undefined) ?? [];
  for (const c of clients) {
    validateIpOrCidr(c.address);
  }
  const payload = {
    name: args.name,
    satisfy_any: args.satisfy_any === true,
    pass_auth: args.pass_auth === true,
    items: (args.items as unknown[] | undefined) ?? [],
    clients,
  };
  const id = args.id as number | undefined;
  const client = ctx.getClient(args.instance as string | undefined);
  if (id !== undefined) {
    await assertProtectedDependentsClear(client, ctx.runtime, 'access-lists', id);
  }
  return finishResourceUpsert(ctx, 'access-lists', args, payload);
}

function pickOptionalLeArgs(args: Record<string, unknown>) {
  const mapped: Record<string, unknown> = {};
  const pairs: readonly (readonly [string, string])[] = [
    ['email', 'email'],
    ['dns_challenge', 'dnsChallenge'],
    ['dns_provider', 'dnsProvider'],
    ['dns_provider_credentials', 'dnsProviderCredentials'],
    ['propagation_seconds', 'propagationSeconds'],
    ['access_list_id', 'accessListId'],
    ['dry_run', 'dryRun'],
  ];
  for (const [src, dst] of pairs) {
    if (args[src] !== undefined) {
      mapped[dst] = args[src];
    }
  }
  return mapped;
}

async function executeCreateProxyWithLeTool(
  ctx: ToolRuntimeContext,
  args: Record<string, unknown>
) {
  const res = await createProxyHostWithLetsEncrypt(
    ctx.getClient(args.instance as string | undefined),
    ctx.runtime,
    {
      domainNames: args.domain_names as string[],
      forwardScheme: args.forward_scheme as 'http' | 'https',
      forwardHost: args.forward_host as string,
      forwardPort: args.forward_port as number,
      ...pickOptionalLeArgs(args),
    }
  );
  const isDry = args.dry_run === true;
  return {
    status: isDry ? ('DRY_RUN' as const) : ('OK' as const),
    summary: isDry
      ? "Dry-run preview for Let's Encrypt + proxy host."
      : "Completed Let's Encrypt proxy host workflow.",
    data: res,
  };
}

async function applyUpsertWrite(
  client: ReturnType<ToolRuntimeContext['getClient']>,
  resource: MutableResourceKind,
  id: number | undefined,
  payload: Record<string, unknown>
) {
  const res =
    id !== undefined
      ? await client.updateResourceMerged<Record<string, unknown>>(resource, id, payload)
      : await client.post<Record<string, unknown>>(`/nginx/${resource}`, payload);
  return {
    summary: `${id !== undefined ? 'Updated' : 'Created'} ${resource}.`,
    data: { result: res },
  };
}

async function finishResourceUpsert(
  ctx: ToolRuntimeContext,
  resource: MutableResourceKind,
  args: Record<string, unknown>,
  payload: Record<string, unknown>
): Promise<{
  readonly status?: 'OK' | 'DRY_RUN';
  readonly summary: string;
  readonly data: Record<string, unknown>;
}> {
  const id = args.id as number | undefined;
  const client = ctx.getClient(args.instance as string | undefined);
  if (id !== undefined && resource !== 'access-lists') {
    await assertProtectedDomainsClear(client, ctx.runtime, resource, id);
  }
  if (args.dry_run === true) {
    return {
      status: 'DRY_RUN',
      summary: `Dry-run preview for ${resource}.`,
      data: { resource, id, payload },
    };
  }
  assertMutationAuthorized(ctx, args.instance as string | undefined);
  return applyUpsertWrite(client, resource, id, payload);
}

async function executeRequestCertTool(ctx: ToolRuntimeContext, args: Record<string, unknown>) {
  const client = ctx.getClient(args.instance as string | undefined);
  const version = await client.getVersion();
  const payload = buildLetsEncryptPayload(version, {
    domainNames: args.domain_names as string[],
    ...pickOptionalLeArgs(args),
  });
  if (args.dry_run === true) {
    return {
      status: 'DRY_RUN' as const,
      summary: 'Dry-run preview for POST /nginx/certificates.',
      data: { payload },
    };
  }
  assertMutationAuthorized(ctx, args.instance as string | undefined);
  const cert = await client.post<Record<string, unknown>>('/nginx/certificates', payload);
  return { summary: `Requested certificate ${String(cert.id)}.`, data: { certificate: cert } };
}

function buildTlsOpsTools(): ToolSpec[] {
  return [
    {
      name: 'npm_request_certificate',
      title: "Request Let's Encrypt Certificate",
      description:
        "Request a Let's Encrypt HTTP-01 or DNS-01 certificate with automatic NPM <2.13 / >=2.13 schema adaptation and dry_run.",
      group: 'tls-ops',
      annotations: WRITE_SAFE,
      inputSchema: {
        ...instanceOpt,
        domain_names: z.array(z.string().min(1)).min(1),
        email: z.string().optional(),
        dns_challenge: z.boolean().optional(),
        dns_provider: z.string().optional(),
        dns_provider_credentials: z.string().optional(),
        propagation_seconds: z.number().int().min(0).optional(),
        dry_run: z.boolean().optional(),
      },
      execute: async (ctx, args) => executeRequestCertTool(ctx, args),
    },
    {
      name: 'npm_renew_certificate',
      title: 'Renew Certificate',
      description: "Renew an existing Let's Encrypt certificate by ID.",
      group: 'tls-ops',
      annotations: WRITE_SAFE,
      inputSchema: { ...instanceOpt, id: z.number().int().min(1) },
      execute: async (ctx, args) => {
        const id = validatePositiveId(args.id as number, 'id');
        const client = assertMutationAuthorized(ctx, args.instance as string | undefined);
        const cert = await client.post<Record<string, unknown>>(`/nginx/certificates/${id}/renew`);
        return { summary: `Renewed certificate ${id}.`, data: { certificate: cert } };
      },
    },
    {
      name: 'npm_test_http_challenge',
      title: 'Test HTTP-01 Challenge Reachability',
      description:
        "Verify Let's Encrypt HTTP-01 reachability for one or more domains before requesting a certificate.",
      group: 'tls-ops',
      annotations: WRITE_SAFE,
      inputSchema: { ...instanceOpt, domains: z.array(z.string().min(1)).min(1) },
      execute: async (ctx, args) => {
        const domains = validateDomainNames(args.domains as string[]);
        const client = ctx.getClient(args.instance as string | undefined);
        const result = await client.post<Record<string, unknown>>('/nginx/certificates/test-http', {
          domains,
        });
        return {
          summary: `Tested HTTP-01 challenge for ${domains.length} domain(s).`,
          data: { result },
        };
      },
    },
    {
      name: 'npm_download_certificate',
      title: 'Download Certificate Bundle (Latched S8)',
      description:
        'Download certificate metadata/export. Latched off by default via S8 (NPM_ALLOW_CERT_EXPORT=false) because it exposes private keys.',
      group: 'tls-ops',
      annotations: WRITE_DESTRUCTIVE,
      inputSchema: { ...instanceOpt, id: z.number().int().min(1) },
      execute: async (ctx, args) => {
        assertCertExportAllowed(ctx.runtime);
        const id = validatePositiveId(args.id as number, 'id');
        const client = ctx.getClient(args.instance as string | undefined);
        const bundle = await client.get<unknown>(`/nginx/certificates/${id}/download`);
        return {
          summary: `Exported certificate bundle ${id}.`,
          data: { id, exported: Boolean(bundle) },
        };
      },
    },
  ];
}

const PLAN_RESOURCE_PATHS = new Set([
  '/nginx/proxy-hosts',
  '/nginx/redirection-hosts',
  '/nginx/dead-hosts',
  '/nginx/streams',
  '/nginx/certificates',
  '/nginx/access-lists',
]);

async function inspectDestructiveTarget(
  ctx: ToolRuntimeContext,
  instanceId: string | undefined,
  resourcePath: string,
  targetId: number
): Promise<Record<string, unknown>> {
  const client = ctx.getClient(instanceId);
  if (resourcePath === '/nginx/certificates' || resourcePath === '/nginx/access-lists') {
    const depKind = resourcePath.slice('/nginx/'.length) as DependencyKind;
    await assertProtectedDependentsClear(client, ctx.runtime, depKind, targetId);
    return client.get<Record<string, unknown>>(`${resourcePath}/${targetId}`);
  }
  const family = resourcePath.slice('/nginx/'.length) as HostFamily;
  return assertProtectedDomainsClear(client, ctx.runtime, family, targetId);
}

function buildDestructivePlannerTools(planner: HybridSafeModePlanner): ToolSpec[] {
  return [
    {
      name: 'npm_plan_destructive_change',
      title: 'Plan Destructive Change (Hybrid Safe Mode)',
      description:
        'Run S1 protected-domain and dependency checks, capture a live pre-mutation snapshot, and issue a single-use HMAC-SHA256 signed plan (TTL <= 300s) for delete or disable operations.',
      group: 'full',
      annotations: WRITE_SAFE,
      inputSchema: {
        ...instanceOpt,
        action: z.enum(['delete', 'disable']),
        resource_path: z.enum([
          '/nginx/proxy-hosts',
          '/nginx/redirection-hosts',
          '/nginx/dead-hosts',
          '/nginx/streams',
          '/nginx/certificates',
          '/nginx/access-lists',
        ]),
        target_id: z.number().int().min(1),
      },
      execute: async (ctx, args) => {
        const resourcePath = args.resource_path as string;
        assertNotTokenOracle(resourcePath);
        const targetId = validatePositiveId(args.target_id as number, 'target_id');
        const client = assertMutationAuthorized(ctx, args.instance as string | undefined);
        const snapshot = await inspectDestructiveTarget(
          ctx,
          args.instance as string | undefined,
          resourcePath,
          targetId
        );
        const plan = planner.createPlan({
          instanceId: client.config.id,
          action: args.action as string,
          resourcePath,
          targetId,
          previewSnapshot: snapshot,
        });
        return {
          summary: `Created signed destructive plan ${plan.planId} (TTL 300s) for ${plan.action} ${resourcePath}/${targetId}.`,
          data: { plan, preview: snapshot },
        };
      },
    },
    {
      name: 'npm_apply_planned_change',
      title: 'Apply Signed Destructive Plan (Hybrid Safe Mode)',
      description:
        'Verify HMAC signature, TTL <= 300s, single-use nonce, and adaptive approval before executing delete/disable with logical rollback on failure.',
      group: 'full',
      annotations: WRITE_DESTRUCTIVE,
      inputSchema: {
        plan_id: z.string().min(1),
        approval_code: z.string().optional(),
        explicit_approved: z.boolean().optional(),
      },
      execute: async (ctx, args) => executeApplyPlannedTool(planner, ctx, args),
    },
    {
      name: 'npm_manage_account_or_setting',
      title: 'Manage Account or Setting (Latched S6/S7)',
      description:
        'Update an NPM user or global setting. Protected by S6 (/users+/settings latch) and non-overridable S7 self-account protection.',
      group: 'full',
      annotations: WRITE_DESTRUCTIVE,
      inputSchema: {
        ...instanceOpt,
        target: z.enum(['setting', 'user']),
        id: z.union([z.number().int().min(1), z.string().min(1)]),
        body: z.record(z.string(), z.unknown()),
        dry_run: z.boolean().optional(),
      },
      execute: async (ctx, args) => executeAccountOrSettingUpdate(ctx, args),
    },
  ];
}

function buildPlanApprovalInput(ctx: ToolRuntimeContext, args: Record<string, unknown>) {
  return {
    approvalMode: ctx.runtime.approvalMode,
    nowMs: ctx.nowMs(),
    ...(typeof args.approval_code === 'string' ? { approvalCode: args.approval_code } : {}),
    ...(typeof args.explicit_approved === 'boolean'
      ? { explicitApproved: args.explicit_approved }
      : {}),
  };
}

async function executeApplyPlannedTool(
  planner: HybridSafeModePlanner,
  ctx: ToolRuntimeContext,
  args: Record<string, unknown>
) {
  const plan = planner.getPlan(args.plan_id as string);
  if (!plan || !PLAN_RESOURCE_PATHS.has(plan.resourcePath)) {
    throw new GuardrailRefusalError({
      control: 'PLAN_NOT_FOUND',
      message: `Signed plan "${String(args.plan_id)}" not found or already consumed.`,
      remedy: 'Create a fresh plan with npm_plan_destructive_change.',
    });
  }
  const client = assertMutationAuthorized(ctx, plan.instanceId);
  planner.verifyAndConsume(plan, buildPlanApprovalInput(ctx, args));
  const receipt = await executeDestructivePlan(
    client,
    plan.action,
    plan.resourcePath,
    plan.targetId
  );
  return {
    summary: `Executed plan ${plan.planId}: ${plan.action} ${plan.resourcePath}/${plan.targetId} (applied=${receipt.applied}).`,
    data: receipt as unknown as Record<string, unknown>,
  };
}

async function executeDestructivePlan(
  client: ReturnType<ToolRuntimeContext['getClient']>,
  action: string,
  resourcePath: string,
  targetId: number
) {
  const itemPath = `${resourcePath}/${targetId}`;
  return executeWithRollback({
    takeSnapshot: () => client.get<Record<string, unknown>>(itemPath),
    apply: async () =>
      action === 'disable' ? client.post(`${itemPath}/disable`) : client.delete(itemPath),
    rollback: async (snap) => {
      if (action === 'disable') {
        await client.post(`${itemPath}/enable`);
        return;
      }
      await client.post(resourcePath, snap);
    },
  });
}

async function executeAccountOrSettingUpdate(
  ctx: ToolRuntimeContext,
  args: Record<string, unknown>
) {
  const target = args.target as 'setting' | 'user';
  const apiPath =
    target === 'setting'
      ? `/settings/${validateSettingId(String(args.id))}`
      : `/users/${String(args.id)}`;
  assertNotTokenOracle(apiPath);
  assertAccountMutationAllowed(ctx.runtime, apiPath);
  const client = ctx.getClient(args.instance as string | undefined);
  if (target === 'user') {
    await assertNotSelfAccount(client, args.id as number | string);
  }
  if (args.dry_run === true) {
    return {
      status: 'DRY_RUN' as const,
      summary: `Dry-run preview for PUT ${apiPath}.`,
      data: { apiPath, body: args.body },
    };
  }
  assertMutationAuthorized(ctx, args.instance as string | undefined);
  const updated = await client.put<Record<string, unknown>>(apiPath, args.body);
  return { summary: `Updated ${apiPath}.`, data: { updated } };
}

export function buildAllMutationTools(planner: HybridSafeModePlanner): ToolSpec[] {
  return [...buildProxyOpsTools(planner), ...buildTlsOpsTools()];
}
