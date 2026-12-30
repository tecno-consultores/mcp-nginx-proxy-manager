// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { NpmClient, type NpmClientDeps } from '../client/npmClient.js';
import type { RuntimeConfig, ToolsetProfile } from '../config/inventory.js';
import { registerNpmPrompts } from '../prompts/npmPrompts.js';
import { registerNpmResources } from '../resources/npmResources.js';
import { NpmConfigError } from '../security/errors.js';
import type { CveCheckOptions } from '../services/cveMatcher.js';
import type { TlsProbeFn } from '../services/diagnose.js';
import { DocsIndexCache, type DocsGroundingDeps } from '../services/docsGrounding.js';
import { HybridSafeModePlanner } from '../services/safeMode.js';
import { buildAllMutationTools } from '../tools/mutationTools.js';
import { buildAllReadTools, type ToolRuntimeContext, type ToolSpec } from '../tools/readTools.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from '../version.js';
import {
  buildDualToolResult,
  buildExceptionToolResult,
  ToolOutputEnvelopeSchema,
} from './outputEnvelope.js';
import { isToolVisible } from './toolProfiles.js';

export interface NpmMcpServerOptions {
  readonly runtime: RuntimeConfig;
  readonly clients?: ReadonlyMap<string, NpmClient>;
  readonly clientDeps?: NpmClientDeps;
  readonly docsCache?: DocsIndexCache;
  readonly docsDeps?: DocsGroundingDeps;
  readonly planner?: HybridSafeModePlanner;
  readonly tlsProbeFn?: TlsProbeFn;
  readonly cveOptions?: CveCheckOptions;
  readonly profileOverride?: ToolsetProfile;
  readonly principalHasMutate?: boolean;
  readonly principalHasAudit?: boolean;
  readonly nowMs?: () => number;
}

export interface CreatedNpmMcpServer {
  readonly server: McpServer;
  readonly registeredToolNames: readonly string[];
  readonly planner: HybridSafeModePlanner;
  readonly clients: ReadonlyMap<string, NpmClient>;
  readonly closeClients: () => Promise<void>;
}

export function buildClientsMap(
  runtime: RuntimeConfig,
  clientDeps?: NpmClientDeps
): Map<string, NpmClient> {
  const map = new Map<string, NpmClient>();
  for (const [id, instCfg] of runtime.instances.entries()) {
    map.set(id, new NpmClient(instCfg, clientDeps));
  }
  return map;
}

function clientSupportsFormElicitation(server: McpServer): boolean {
  return Boolean(server.server.getClientCapabilities()?.elicitation?.form);
}

function buildMcpElicitApproval(server: McpServer): (message: string) => Promise<boolean | null> {
  return async (message: string): Promise<boolean | null> => {
    if (!clientSupportsFormElicitation(server)) {
      return null;
    }
    const result = await server.server.elicitInput({
      mode: 'form',
      message,
      requestedSchema: {
        type: 'object',
        properties: {
          confirm: { type: 'boolean', title: 'Confirm destructive NPM operation' },
        },
        required: ['confirm'],
      },
    });
    return result.action === 'accept' && result.content?.confirm === true;
  };
}

function pickOptionalContextHooks(options: NpmMcpServerOptions) {
  return {
    ...(options.tlsProbeFn ? { tlsProbeFn: options.tlsProbeFn } : {}),
    ...(options.cveOptions ? { cveOptions: options.cveOptions } : {}),
    ...(options.principalHasMutate !== undefined
      ? { principalHasMutate: options.principalHasMutate }
      : {}),
    ...(options.principalHasAudit !== undefined
      ? { principalHasAudit: options.principalHasAudit }
      : {}),
  };
}

function createRuntimeContext(
  server: McpServer,
  options: NpmMcpServerOptions,
  clients: ReadonlyMap<string, NpmClient>
): ToolRuntimeContext {
  const getClient = (instanceId?: string): NpmClient => {
    const id = instanceId?.trim() || options.runtime.defaultInstanceId;
    const client = clients.get(id);
    if (!client) {
      throw new NpmConfigError(`Unknown NPM instance "${id}".`);
    }
    return client;
  };
  const baseDocsDeps: DocsGroundingDeps = {
    localSchemaFetcher: (instId?: string) => getClient(instId).get<unknown>('/schema'),
    ...options.docsDeps,
  };
  return {
    runtime: options.runtime,
    getClient,
    listClients: () => [...clients.values()],
    docsCache: options.docsCache ?? new DocsIndexCache(),
    docsDeps: baseDocsDeps,
    elicitApproval: buildMcpElicitApproval(server),
    nowMs: options.nowMs ?? Date.now,
    ...pickOptionalContextHooks(options),
  };
}

function registerSingleTool(server: McpServer, spec: ToolSpec, ctx: ToolRuntimeContext): void {
  server.registerTool(
    spec.name,
    {
      title: spec.title,
      description: spec.description,
      inputSchema: spec.inputSchema,
      outputSchema: ToolOutputEnvelopeSchema.shape,
      annotations: { ...spec.annotations },
    },
    async (args: Record<string, unknown>) => {
      try {
        const res = await spec.execute(ctx, args);
        return buildDualToolResult({
          ok: res.ok ?? res.status !== 'ERROR',
          tool: spec.name,
          status: res.status ?? 'OK',
          summary: res.summary,
          data: res.data,
          warnings: res.warnings ?? [],
        });
      } catch (error) {
        return buildExceptionToolResult(spec.name, error);
      }
    }
  );
}

function createPlannerFromOptions(options: NpmMcpServerOptions): HybridSafeModePlanner {
  if (options.planner) {
    return options.planner;
  }
  const secret = options.runtime.planSigningSecret;
  return new HybridSafeModePlanner({
    ...(secret ? { signingSecret: secret } : {}),
    ...(options.nowMs ? { now: options.nowMs } : {}),
  });
}

export function createNpmMcpServer(options: NpmMcpServerOptions): CreatedNpmMcpServer {
  const server = new McpServer({ name: PACKAGE_NAME, version: PACKAGE_VERSION });
  const ownsClients = options.clients === undefined;
  const clients = options.clients ?? buildClientsMap(options.runtime, options.clientDeps);
  const planner = createPlannerFromOptions(options);
  const ctx = createRuntimeContext(server, options, clients);
  const profile = options.profileOverride ?? options.runtime.toolsetProfile;
  const catalog = [...buildAllReadTools(), ...buildAllMutationTools(planner)];
  const registeredToolNames: string[] = [];

  for (const spec of catalog) {
    const visible = isToolVisible({
      name: spec.name,
      group: spec.group,
      profile,
      allow: options.runtime.toolsAllow,
      deny: options.runtime.toolsDeny,
    });
    if (visible) {
      registerSingleTool(server, spec, ctx);
      registeredToolNames.push(spec.name);
    }
  }
  registerNpmResources(server, ctx);
  registerNpmPrompts(server);
  return {
    server,
    registeredToolNames,
    planner,
    clients,
    closeClients: async () => {
      if (ownsClients) {
        await Promise.all([...clients.values()].map((c) => c.close()));
      }
    },
  };
}
