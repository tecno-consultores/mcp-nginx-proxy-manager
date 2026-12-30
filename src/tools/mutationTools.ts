// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as path from 'node:path';
import { z } from 'zod';
import {
  buildLetsEncryptPayload,
  sanitizeCreatePayload,
  type MutableResourceKind,
} from '../client/versionCompat.js';
import { NpmValidationError } from '../security/errors.js';
import { resolveConfinedOutputPath, writeAtomicFile0600 } from '../security/fileGuard.js';
import {
  assertAccountMutationAllowed,
  assertAdvancedConfigAllowed,
  assertCertExportAllowed,
  assertIncomingProtectedDomainsClear,
  assertNotSelfAccount,
  assertNotTokenOracle,
  assertProtectedDependentsClear,
  assertProtectedDomainsClear,
  assertStreamTargetClear,
  assertWriteGates,
  GuardrailRefusalError,
  type DependencyKind,
  type HostFamily,
} from '../security/guardrails.js';
import {
  validateDomainNames,
  validateForwardDomainName,
  validateForwardScheme,
  validateHostOrIp,
  validateIpOrCidr,
  validateLocationPath,
  validatePort,
  validatePositiveId,
  validateRedirectCode,
  validateSettingId,
  validateStrictUserId,
} from '../security/validators.js';
import { WRITE_DESTRUCTIVE, WRITE_SAFE } from '../server/toolProfiles.js';
import { createProxyHostWithLetsEncrypt } from '../services/diagnose.js';
import {
  computeSnapshotSha256,
  executeWithRollback,
  type HybridSafeModePlanner,
  type PlanApprovalInput,
  type SafeRollbackReceipt,
  type SignedDestructivePlan,
} from '../services/safeMode.js';
import type { ToolExecutionOutput, ToolRuntimeContext, ToolSpec } from './readTools.js';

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
  assertIncomingProtectedDomainsClear(
    ctx.runtime,
    client.config,
    domains,
    'POST /nginx/proxy-hosts'
  );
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

function formatRollbackResult<T>(
  summary: string,
  receipt: SafeRollbackReceipt<T>
): ToolExecutionOutput {
  const data = receipt as unknown as Record<string, unknown>;
  return receipt.applied ? { summary, data } : { ok: false, status: 'ERROR', summary, data };
}

function assertStringField(value: unknown, field: string): string {
  if (typeof value !== 'string') {
    throw new NpmValidationError(`${field} must be a string`);
  }
  return value;
}

function assertNumberField(value: unknown, field: string): number {
  if (typeof value !== 'number') {
    throw new NpmValidationError(`${field} must be a number`);
  }
  return value;
}

function isStringArray(raw: unknown): raw is string[] {
  return Array.isArray(raw) && raw.every((item): item is string => typeof item === 'string');
}

function validateUpdateDomainNames(
  ctx: ToolRuntimeContext,
  client: ReturnType<ToolRuntimeContext['getClient']>,
  id: number,
  raw: unknown
): void {
  if (!isStringArray(raw)) {
    throw new NpmValidationError('updates.domain_names must be a non-empty array of strings');
  }
  const domains = validateDomainNames(raw);
  assertIncomingProtectedDomainsClear(
    ctx.runtime,
    client.config,
    domains,
    `PUT /nginx/proxy-hosts/${id}`
  );
}

function validateUpdateLocations(raw: unknown): readonly z.infer<typeof locationSchema>[] {
  const parsed = z.array(locationSchema).safeParse(raw);
  if (!parsed.success) {
    throw new NpmValidationError('updates.locations must be an array of valid location objects');
  }
  validateLocationsList(parsed.data);
  return parsed.data;
}

function validateUpdateForwardFields(updates: Record<string, unknown>): void {
  if (Object.hasOwn(updates, 'forward_scheme')) {
    validateForwardScheme(assertStringField(updates.forward_scheme, 'updates.forward_scheme'));
  }
  if (Object.hasOwn(updates, 'forward_host')) {
    validateHostOrIp(
      assertStringField(updates.forward_host, 'updates.forward_host'),
      'forward_host'
    );
  }
  if (Object.hasOwn(updates, 'forward_port')) {
    validatePort(assertNumberField(updates.forward_port, 'updates.forward_port'), 'forward_port');
  }
}

function validateProxyUpdateFields(
  ctx: ToolRuntimeContext,
  client: ReturnType<ToolRuntimeContext['getClient']>,
  id: number,
  updates: Record<string, unknown>
): {
  readonly advancedConfig: string | undefined;
  readonly locations: readonly z.infer<typeof locationSchema>[] | undefined;
} {
  if (Object.hasOwn(updates, 'domain_names')) {
    validateUpdateDomainNames(ctx, client, id, updates.domain_names);
  }
  validateUpdateForwardFields(updates);
  const advancedConfig = Object.hasOwn(updates, 'advanced_config')
    ? assertStringField(updates.advanced_config, 'updates.advanced_config')
    : undefined;
  const locations = Object.hasOwn(updates, 'locations')
    ? validateUpdateLocations(updates.locations)
    : undefined;
  return { advancedConfig, locations };
}

function buildProxyOpsTools(planner: HybridSafeModePlanner): ToolSpec[] {
  return [
    {
      name: 'npm_create_proxy_host',
      title: 'Create Proxy Host',
      description:
        'Create an NPM proxy host with S1 protection, secure instance defaults, dry_run preview, and advanced_config latch.',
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
        'Update an NPM proxy host using S1 live+incoming domain checks, serialized PUT merge mutex, dry_run preview, and rollback on failure.',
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
        const client = ctx.getClient(args.instance as string | undefined);
        const { advancedConfig, locations } = validateProxyUpdateFields(ctx, client, id, updates);
        assertAdvancedConfigAllowed(ctx.runtime, advancedConfig, locations);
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
        return formatRollbackResult(
          `Updated proxy host ${id} (applied=${receipt.applied}).`,
          receipt
        );
      },
    },
    {
      name: 'npm_create_proxy_host_with_letsencrypt',
      title: "Create HTTPS Proxy Host with Let's Encrypt",
      description:
        "One-shot Let's Encrypt certificate (HTTP-01 or DNS-01) + HTTPS-forced proxy host creation with S1 protection, dry_run, and timeout recovery.",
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
      description:
        'Re-enable a disabled proxy, redirection, dead host, or stream with S1 protection, dry_run preview, and prior-state rollback.',
      group: 'proxy-ops',
      annotations: WRITE_SAFE,
      inputSchema: {
        ...instanceOpt,
        family: z.enum(['proxy-hosts', 'redirection-hosts', 'dead-hosts', 'streams']),
        id: z.number().int().min(1),
        dry_run: z.boolean().optional(),
      },
      execute: async (ctx, args) => executeEnableHostTool(ctx, args),
    },
    {
      name: 'npm_upsert_redirection_host',
      title: 'Create or Update Redirection Host',
      description:
        'Create (omit id) or partially update (provide id) an NPM redirection host with S1 protection and dry_run.',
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
      description:
        'Create or partially update an NPM 404 dead host with S1 protection and dry_run.',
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
        'Create or partially update an NPM L4 TCP/UDP stream with S1 and protocol validation and dry_run.',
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
        'Create or partially update an NPM access list with IP/CIDR validation, S1 protected dependent scan, and dry_run.',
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

const REDIR_OPTIONAL_FIELDS = [
  'preserve_path',
  'certificate_id',
  'ssl_forced',
  'block_exploits',
  'advanced_config',
] as const;

async function executeRedirectionUpsert(ctx: ToolRuntimeContext, args: Record<string, unknown>) {
  const domains = validateDomainNames(args.domain_names as string[]);
  validateRedirectCode(args.forward_http_code as number);
  const forwardDomain = validateForwardDomainName(args.forward_domain_name as string);
  assertAdvancedConfigAllowed(ctx.runtime, args.advanced_config as string | undefined);
  const client = ctx.getClient(args.instance as string | undefined);
  assertIncomingProtectedDomainsClear(ctx.runtime, client.config, domains, 'redirection-hosts');
  const isUpdate = args.id !== undefined;
  const base: Record<string, unknown> = {
    domain_names: domains,
    forward_http_code: args.forward_http_code,
    forward_scheme: args.forward_scheme,
    forward_domain_name: forwardDomain,
    ...pickDefinedFields(args, REDIR_OPTIONAL_FIELDS),
  };
  const payload = isUpdate
    ? base
    : {
        preserve_path: true,
        certificate_id: 0,
        ssl_forced: false,
        block_exploits: true,
        advanced_config: '',
        meta: {},
        ...base,
      };
  return finishResourceUpsert(ctx, 'redirection-hosts', args, payload);
}

const DEAD_OPTIONAL_FIELDS = ['certificate_id', 'ssl_forced', 'advanced_config'] as const;

async function executeDeadHostUpsert(ctx: ToolRuntimeContext, args: Record<string, unknown>) {
  const domains = validateDomainNames(args.domain_names as string[]);
  assertAdvancedConfigAllowed(ctx.runtime, args.advanced_config as string | undefined);
  const client = ctx.getClient(args.instance as string | undefined);
  assertIncomingProtectedDomainsClear(ctx.runtime, client.config, domains, 'dead-hosts');
  const isUpdate = args.id !== undefined;
  const base: Record<string, unknown> = {
    domain_names: domains,
    ...pickDefinedFields(args, DEAD_OPTIONAL_FIELDS),
  };
  const payload = isUpdate
    ? base
    : { certificate_id: 0, ssl_forced: false, advanced_config: '', meta: {}, ...base };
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
  const client = ctx.getClient(args.instance as string | undefined);
  assertStreamTargetClear(ctx.runtime, client.config, args.forwarding_host, 'streams');
  const isUpdate = args.id !== undefined;
  const base: Record<string, unknown> = {
    incoming_port: args.incoming_port,
    forwarding_host: args.forwarding_host,
    forwarding_port: args.forwarding_port,
    tcp_forwarding: args.tcp_forwarding,
    udp_forwarding: args.udp_forwarding,
    ...pickDefinedFields(args, ['certificate_id']),
  };
  const payload = isUpdate ? base : { certificate_id: 0, meta: {}, ...base };
  return finishResourceUpsert(ctx, 'streams', args, payload);
}

const ACCESS_LIST_OPTIONAL_FIELDS = ['satisfy_any', 'pass_auth', 'items', 'clients'] as const;

async function executeAccessListUpsert(ctx: ToolRuntimeContext, args: Record<string, unknown>) {
  const clients = args.clients as { address: string; directive: 'allow' | 'deny' }[] | undefined;
  for (const c of clients ?? []) {
    validateIpOrCidr(c.address);
  }
  const isUpdate = args.id !== undefined;
  const base: Record<string, unknown> = {
    name: args.name,
    ...pickDefinedFields(args, ACCESS_LIST_OPTIONAL_FIELDS),
  };
  const payload = isUpdate
    ? base
    : { satisfy_any: false, pass_auth: false, items: [], clients: [], ...base };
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
): Promise<ToolExecutionOutput> {
  const res = await createProxyHostWithLetsEncrypt(
    ctx.getClient(args.instance as string | undefined),
    ctx.runtime,
    {
      domainNames: args.domain_names as string[],
      forwardScheme: args.forward_scheme as 'http' | 'https',
      forwardHost: args.forward_host as string,
      forwardPort: args.forward_port as number,
      ...(ctx.principalHasMutate !== undefined
        ? { principalHasMutate: ctx.principalHasMutate }
        : {}),
      ...pickOptionalLeArgs(args),
    }
  );
  if (args.dry_run === true) {
    return {
      status: 'DRY_RUN',
      summary: "Dry-run preview for Let's Encrypt + proxy host.",
      data: res,
    };
  }
  if (res.ok === false) {
    return {
      ok: false,
      status: 'ERROR',
      summary: `Let's Encrypt proxy host workflow failed at ${String(res.failed_step)}.`,
      data: res,
    };
  }
  return {
    status: 'OK',
    summary: "Completed Let's Encrypt proxy host workflow.",
    data: res,
  };
}

async function executeEnableHostTool(
  ctx: ToolRuntimeContext,
  args: Record<string, unknown>
): Promise<ToolExecutionOutput> {
  const id = validatePositiveId(args.id as number, 'id');
  const family = args.family as HostFamily;
  const client = ctx.getClient(args.instance as string | undefined);
  const live = await assertProtectedDomainsClear(client, ctx.runtime, family, id);
  if (args.dry_run === true) {
    return {
      status: 'DRY_RUN',
      summary: `Dry-run preview for POST /nginx/${family}/${id}/enable.`,
      data: { family, id, current: live },
    };
  }
  assertMutationAuthorized(ctx, args.instance as string | undefined);
  const receipt = await executeWithRollback({
    takeSnapshot: () => Promise.resolve(live),
    apply: async () => {
      await client.post(`/nginx/${family}/${id}/enable`);
      return { family, id, enabled: true };
    },
    rollback: async (snap) => {
      if (!snap.enabled) {
        await client.post(`/nginx/${family}/${id}/disable`);
      }
    },
  });
  return formatRollbackResult(`Enabled ${family}/${id} (applied=${receipt.applied}).`, receipt);
}

async function fetchUpsertSnapshot(
  ctx: ToolRuntimeContext,
  client: ReturnType<ToolRuntimeContext['getClient']>,
  resource: MutableResourceKind,
  id: number
): Promise<Record<string, unknown>> {
  if (resource === 'access-lists') {
    return client.get<Record<string, unknown>>(`/nginx/access-lists/${id}`, {
      expand: 'items,clients',
    });
  }
  return assertProtectedDomainsClear(client, ctx.runtime, resource, id);
}

async function applyUpsertWrite(opts: {
  readonly client: ReturnType<ToolRuntimeContext['getClient']>;
  readonly resource: MutableResourceKind;
  readonly id: number | undefined;
  readonly payload: Record<string, unknown>;
  readonly snapshot: Record<string, unknown> | undefined;
}): Promise<ToolExecutionOutput> {
  if (opts.id === undefined) {
    const created = await opts.client.post<Record<string, unknown>>(
      `/nginx/${opts.resource}`,
      opts.payload
    );
    return { summary: `Created ${opts.resource}.`, data: { result: created } };
  }
  const targetId = opts.id;
  const receipt = await executeWithRollback({
    takeSnapshot: () => Promise.resolve(opts.snapshot!),
    apply: () =>
      opts.client.updateResourceMerged<Record<string, unknown>>(
        opts.resource,
        targetId,
        opts.payload
      ),
    rollback: async (snap) => {
      await opts.client.updateResourceMerged(opts.resource, targetId, snap);
    },
  });
  return formatRollbackResult(
    `Updated ${opts.resource} ${targetId} (applied=${receipt.applied}).`,
    receipt
  );
}

async function finishResourceUpsert(
  ctx: ToolRuntimeContext,
  resource: MutableResourceKind,
  args: Record<string, unknown>,
  payload: Record<string, unknown>
): Promise<ToolExecutionOutput> {
  const id = args.id as number | undefined;
  const client = ctx.getClient(args.instance as string | undefined);
  const snapshot =
    id !== undefined ? await fetchUpsertSnapshot(ctx, client, resource, id) : undefined;
  if (args.dry_run === true) {
    return {
      status: 'DRY_RUN',
      summary: `Dry-run preview for ${resource}.`,
      data: { resource, id, payload },
    };
  }
  assertMutationAuthorized(ctx, args.instance as string | undefined);
  return applyUpsertWrite({ client, resource, id, payload, snapshot });
}

async function executeRequestCertTool(ctx: ToolRuntimeContext, args: Record<string, unknown>) {
  const client = ctx.getClient(args.instance as string | undefined);
  const domains = validateDomainNames(args.domain_names as string[]);
  assertIncomingProtectedDomainsClear(
    ctx.runtime,
    client.config,
    domains,
    'POST /nginx/certificates'
  );
  const version = await client.getVersion();
  const payload = buildLetsEncryptPayload(version, {
    domainNames: domains,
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

async function assertLiveCertDomainsClear(
  client: ReturnType<ToolRuntimeContext['getClient']>,
  runtime: ToolRuntimeContext['runtime'],
  id: number
): Promise<Record<string, unknown>> {
  const liveCert = await client.get<Record<string, unknown>>(`/nginx/certificates/${id}`);
  if (runtime.allowProtectedDomainOverride) {
    return liveCert;
  }
  assertIncomingProtectedDomainsClear(
    runtime,
    client.config,
    liveCert.domain_names,
    `/nginx/certificates/${id}`
  );
  if (!Array.isArray(liveCert.domain_names)) {
    throw new GuardrailRefusalError({
      control: 'S1',
      message: `Live /nginx/certificates/${id} object lacks domain_names; refusing fail-closed under S1.`,
      remedy:
        'Inspect certificates with npm_list_certificates, or set NPM_ALLOW_PROTECTED_DOMAIN_OVERRIDE=true if safe.',
    });
  }
  return liveCert;
}

async function executeRenewCertTool(
  ctx: ToolRuntimeContext,
  args: Record<string, unknown>
): Promise<ToolExecutionOutput> {
  const id = validatePositiveId(args.id as number, 'id');
  const client = ctx.getClient(args.instance as string | undefined);
  await assertProtectedDependentsClear(client, ctx.runtime, 'certificates', id);
  const liveCert = await assertLiveCertDomainsClear(client, ctx.runtime, id);
  if (args.dry_run === true) {
    return {
      status: 'DRY_RUN',
      summary: `Dry-run preview for POST /nginx/certificates/${id}/renew.`,
      data: { id, certificate: liveCert },
    };
  }
  assertMutationAuthorized(ctx, args.instance as string | undefined);
  const cert = await client.post<Record<string, unknown>>(`/nginx/certificates/${id}/renew`);
  return { summary: `Renewed certificate ${id}.`, data: { certificate: cert } };
}

async function executeDownloadCertTool(
  ctx: ToolRuntimeContext,
  args: Record<string, unknown>
): Promise<ToolExecutionOutput> {
  assertCertExportAllowed(ctx.runtime);
  const client = assertMutationAuthorized(ctx, args.instance as string | undefined);
  const id = validatePositiveId(args.id as number, 'id');
  const requestedDir = typeof args.output_dir === 'string' ? args.output_dir : '.';
  const targetDir = resolveConfinedOutputPath({
    outputDir: ctx.runtime.outputDir,
    requestedPath: requestedDir,
    allowBaseItself: true,
    createBase: true,
  });
  const zipPath = resolveConfinedOutputPath({
    outputDir: ctx.runtime.outputDir,
    requestedPath: path.join(targetDir, `certificate-${id}.zip`),
    createBase: true,
  });
  const zipBytes = await client.getBinary(`/nginx/certificates/${id}/download`);
  writeAtomicFile0600(zipPath, zipBytes);
  const sha256 = crypto.createHash('sha256').update(zipBytes).digest('hex');
  return {
    summary: `Exported certificate bundle ${id} (0600) to ${zipPath}.`,
    data: { id, path: zipPath, sha256, bytes: zipBytes.byteLength },
  };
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
      description:
        "Renew an existing Let's Encrypt certificate by ID with S1 protected-domain and dependency checks plus dry_run preview.",
      group: 'tls-ops',
      annotations: WRITE_SAFE,
      inputSchema: {
        ...instanceOpt,
        id: z.number().int().min(1),
        dry_run: z.boolean().optional(),
      },
      execute: async (ctx, args) => executeRenewCertTool(ctx, args),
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
        'Download certificate ZIP bundle to 0600 file inside NPM_OUTPUT_DIR (returns path + SHA-256 only). Latched off by default via S8 (NPM_ALLOW_CERT_EXPORT=false).',
      group: 'tls-ops',
      annotations: WRITE_DESTRUCTIVE,
      inputSchema: {
        ...instanceOpt,
        id: z.number().int().min(1),
        output_dir: z.string().min(1).optional(),
      },
      execute: async (ctx, args) => executeDownloadCertTool(ctx, args),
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
const NON_DISABLEABLE_PATHS = new Set(['/nginx/certificates', '/nginx/access-lists']);
const ROLLBACK_RECREATABLE_MAP: Readonly<Record<string, MutableResourceKind>> = {
  '/nginx/proxy-hosts': 'proxy-hosts',
  '/nginx/redirection-hosts': 'redirection-hosts',
  '/nginx/dead-hosts': 'dead-hosts',
  '/nginx/streams': 'streams',
  '/nginx/access-lists': 'access-lists',
};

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
    const query = resourcePath === '/nginx/access-lists' ? { expand: 'items,clients' } : undefined;
    return client.get<Record<string, unknown>>(`${resourcePath}/${targetId}`, query);
  }
  const family = resourcePath.slice('/nginx/'.length) as HostFamily;
  return assertProtectedDomainsClear(client, ctx.runtime, family, targetId);
}

function assertPlanActionSupported(action: string, resourcePath: string): void {
  if (action === 'disable' && NON_DISABLEABLE_PATHS.has(resourcePath)) {
    throw new GuardrailRefusalError({
      control: 'UNSUPPORTED_DISABLE',
      message: `Nginx Proxy Manager does not support "disable" on ${resourcePath}; only "delete" is available.`,
      remedy: 'Use action="delete" or target a host/stream family for disable.',
    });
  }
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
        const action = args.action as string;
        assertNotTokenOracle(resourcePath);
        assertPlanActionSupported(action, resourcePath);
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
          action,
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
        'Verify HMAC signature, TTL <= 300s, single-use nonce, live snapshot drift, and adaptive approval (including MCP elicitation when supported) before executing delete/disable with sanitized rollback on failure.',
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
        'Update an NPM user (strict integer ID) or global setting. Protected by S6 (/users+/settings latch) and non-overridable S7 self-account protection.',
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

async function tryElicitApproval(
  ctx: ToolRuntimeContext,
  plan: SignedDestructivePlan
): Promise<boolean | null> {
  if (!ctx.elicitApproval) {
    return null;
  }
  const prompt = `Approve destructive NPM change: ${plan.action} ${plan.resourcePath}/${plan.targetId} on instance "${plan.instanceId}" (plan ${plan.planId})?`;
  return ctx.elicitApproval(prompt);
}

function hasNonEmptyApprovalCode(args: Record<string, unknown>): boolean {
  return typeof args.approval_code === 'string' && args.approval_code.trim().length > 0;
}

function shouldUseCodeOnlyPath(
  mode: ToolRuntimeContext['runtime']['approvalMode'],
  args: Record<string, unknown>
): boolean {
  return mode === 'code-only' || (mode === 'auto' && hasNonEmptyApprovalCode(args));
}

async function resolveExplicitApproval(
  ctx: ToolRuntimeContext,
  plan: SignedDestructivePlan,
  args: Record<string, unknown>
): Promise<boolean | undefined> {
  if (shouldUseCodeOnlyPath(ctx.runtime.approvalMode, args)) {
    return undefined;
  }
  const elicited = await tryElicitApproval(ctx, plan);
  return elicited ?? false;
}

async function buildPlanApprovalInput(
  ctx: ToolRuntimeContext,
  plan: SignedDestructivePlan,
  liveSnapshot: Record<string, unknown>,
  args: Record<string, unknown>
): Promise<PlanApprovalInput> {
  const explicitApproved = await resolveExplicitApproval(ctx, plan, args);
  return {
    approvalMode: ctx.runtime.approvalMode,
    nowMs: ctx.nowMs(),
    liveSnapshotSha256: computeSnapshotSha256(liveSnapshot),
    ...(typeof args.approval_code === 'string' ? { approvalCode: args.approval_code } : {}),
    ...(explicitApproved !== undefined ? { explicitApproved } : {}),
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
  const liveSnapshot = await inspectDestructiveTarget(
    ctx,
    plan.instanceId,
    plan.resourcePath,
    plan.targetId
  );
  const approvalInput = await buildPlanApprovalInput(ctx, plan, liveSnapshot, args);
  planner.verifyAndConsume(plan, approvalInput);
  const receipt = await executeDestructivePlan({
    client,
    action: plan.action,
    resourcePath: plan.resourcePath,
    targetId: plan.targetId,
    liveSnapshot,
  });
  return formatRollbackResult(
    `Executed plan ${plan.planId}: ${plan.action} ${plan.resourcePath}/${plan.targetId} (applied=${receipt.applied}).`,
    receipt
  );
}

async function rollbackDeletedResource(
  client: ReturnType<ToolRuntimeContext['getClient']>,
  resourcePath: string,
  snap: Record<string, unknown>
): Promise<void> {
  const kind = ROLLBACK_RECREATABLE_MAP[resourcePath];
  if (!kind) {
    throw new Error(`Automatic recreate rollback is unsupported for ${resourcePath}.`);
  }
  await client.post(resourcePath, sanitizeCreatePayload(kind, snap));
}

async function executeDestructivePlan(opts: {
  readonly client: ReturnType<ToolRuntimeContext['getClient']>;
  readonly action: string;
  readonly resourcePath: string;
  readonly targetId: number;
  readonly liveSnapshot: Record<string, unknown>;
}) {
  const itemPath = `${opts.resourcePath}/${opts.targetId}`;
  return executeWithRollback({
    takeSnapshot: () => Promise.resolve(opts.liveSnapshot),
    apply: async () =>
      opts.action === 'disable'
        ? opts.client.post(`${itemPath}/disable`)
        : opts.client.delete(itemPath),
    rollback: async (snap) => {
      if (opts.action === 'disable') {
        await opts.client.post(`${itemPath}/enable`);
        return;
      }
      await rollbackDeletedResource(opts.client, opts.resourcePath, snap);
    },
  });
}

function resolveAccountOrSettingPath(target: 'setting' | 'user', rawId: number | string): string {
  if (target === 'setting') {
    return `/settings/${validateSettingId(String(rawId))}`;
  }
  const safeUserId = validateStrictUserId(rawId);
  return `/users/${String(safeUserId)}`;
}

async function executeAccountOrSettingUpdate(
  ctx: ToolRuntimeContext,
  args: Record<string, unknown>
) {
  const target = args.target as 'setting' | 'user';
  const rawId = args.id as number | string;
  const apiPath = resolveAccountOrSettingPath(target, rawId);
  assertNotTokenOracle(apiPath);
  assertAccountMutationAllowed(ctx.runtime, apiPath);
  const client = ctx.getClient(args.instance as string | undefined);
  if (target === 'user') {
    await assertNotSelfAccount(client, rawId);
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
