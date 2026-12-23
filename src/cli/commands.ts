// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { NpmClient, type NpmClientDeps } from '../client/npmClient.js';
import { loadRuntimeConfig, type RuntimeConfig } from '../config/inventory.js';
import { EXIT_CONFIG, EXIT_NETWORK, EXIT_OK } from '../security/errors.js';
import {
  NPM_SITEMAP_URL,
  assertAllowedSitemapUrl,
  safeExternalFetch,
  type DnsLookupAllFn,
} from '../security/ssrfGuard.js';
import { exportComplianceSarif0600 } from '../services/sarifExport.js';
import { evaluateAuditSnapshot, runNpmSecurityAudit } from '../services/securityAudit.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from '../version.js';
import { probeNpmUpdateCheck, type DoctorUpdateCheck } from './updateCheck.js';

export const CLI_SUBCOMMANDS: readonly string[] = Object.freeze([
  'serve',
  'doctor',
  'init-inventory',
  'install-skill',
  'mcp-config',
  'export-compliance',
  'upgrade',
  'uninstall',
  'completion',
]);

export interface CliCommandIo {
  readonly stdout: (line: string) => void;
  readonly stderr: (line: string) => void;
  readonly env: Readonly<Record<string, string | undefined>>;
}

export interface CliAsyncDeps {
  readonly clientDeps?: NpmClientDeps;
  readonly docsFetchFn?: typeof fetch;
  readonly docsDnsLookupFn?: DnsLookupAllFn;
  readonly npmFetchFn?: typeof fetch;
  readonly npmDnsLookupFn?: DnsLookupAllFn;
  readonly currentVersion?: string;
  readonly homeDir?: string;
  readonly nowMs?: () => number;
}

export function getFlagValue(args: readonly string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  return idx >= 0 ? args[idx + 1] : undefined;
}

export function formatInventoryTemplate(): string {
  return [
    '# SPDX-License-Identifier: MIT',
    '# chmod 0600 required — store only *_env variable names, never cleartext secrets.',
    'default_instance: homelab',
    'instances:',
    '  homelab:',
    '    url: http://127.0.0.1:81',
    '    email: agent@example.com',
    '    password_env: NPM_HOMELAB_PASSWORD',
    '    allow_writes: false',
    '    protected_domains:',
    '      - npm.example.com',
  ].join('\n');
}

export function runInitInventoryCommand(args: readonly string[], io: CliCommandIo): number {
  const outPath = getFlagValue(args, '--output');
  const template = `${formatInventoryTemplate()}\n`;
  if (outPath === undefined) {
    io.stdout(template.trimEnd());
    return EXIT_OK;
  }
  fs.mkdirSync(path.dirname(outPath), { recursive: true, mode: 0o700 });
  fs.writeFileSync(outPath, template, { mode: 0o600 });
  fs.chmodSync(outPath, 0o600);
  io.stdout(`Created 0600 fleet inventory template at ${outPath}`);
  return EXIT_OK;
}

function loadBundledSkillMarkdown(): string {
  const skillPath = path.resolve(
    path.dirname(fileURLToPath(import.meta.url)),
    '../../assets/SKILL.md'
  );
  return fs.readFileSync(skillPath, 'utf8');
}

export function runInstallSkillCommand(args: readonly string[], io: CliCommandIo): number {
  const targetDir = getFlagValue(args, '--dir');
  const content = loadBundledSkillMarkdown();
  if (targetDir === undefined) {
    io.stdout(content);
    return EXIT_OK;
  }
  fs.mkdirSync(targetDir, { recursive: true, mode: 0o700 });
  const dest = path.join(targetDir, 'SKILL.md');
  fs.writeFileSync(dest, content, { mode: 0o644 });
  io.stdout(`Installed NPM operator skill at ${dest}`);
  return EXIT_OK;
}

export function runMcpConfigCommand(io: CliCommandIo): number {
  const snippet = {
    mcpServers: {
      'nginx-proxy-manager': {
        command: 'npx',
        args: ['-y', PACKAGE_NAME, 'serve', '--stdio'],
        env: {
          NPM_INVENTORY_FILE: '$HOME/.config/mcp-nginx-proxy-manager/npm-fleet.yaml',
          NPM_TOOLSET_PROFILE: 'sre-ro',
          NPM_ALLOW_WRITES: 'false',
        },
      },
    },
  };
  io.stdout(JSON.stringify(snippet, null, 2));
  return EXIT_OK;
}

export function runUpgradeCommand(io: CliCommandIo): number {
  io.stdout(
    [
      `${PACKAGE_NAME} v${PACKAGE_VERSION} — safe upgrade instructions:`,
      `  npm:    npm install -g ${PACKAGE_NAME}@latest`,
      `  pnpm:   pnpm add -g ${PACKAGE_NAME}@latest`,
      `  npx:    npx -y ${PACKAGE_NAME}@latest doctor`,
    ].join('\n')
  );
  return EXIT_OK;
}

export function runUninstallCommand(io: CliCommandIo): number {
  io.stdout(
    [
      `${PACKAGE_NAME} — clean uninstall instructions:`,
      `  1. npm uninstall -g ${PACKAGE_NAME}`,
      '  2. Remove local inventory/audit files under ~/.config/mcp-nginx-proxy-manager/',
      '  3. Remove the "nginx-proxy-manager" entry from your MCP client configuration.',
    ].join('\n')
  );
  return EXIT_OK;
}

function renderCompletion(shell: 'bash' | 'zsh' | 'fish'): string {
  const words = CLI_SUBCOMMANDS.join(' ');
  if (shell === 'bash') {
    return [
      '# bash completion for mcp-nginx-proxy-manager',
      '_mcp_npm_completions() {',
      `  COMPREPLY=( $(compgen -W "${words}" -- "\${COMP_WORDS[COMP_CWORD]}") )`,
      '}',
      'complete -F _mcp_npm_completions mcp-nginx-proxy-manager',
    ].join('\n');
  }
  if (shell === 'zsh') {
    return [
      '#compdef mcp-nginx-proxy-manager',
      '_mcp_nginx_proxy_manager() {',
      `  local -a commands; commands=(${words})`,
      '  _describe "command" commands',
      '}',
      'compdef _mcp_nginx_proxy_manager mcp-nginx-proxy-manager',
    ].join('\n');
  }
  return CLI_SUBCOMMANDS.map(
    (cmd) => `complete -c mcp-nginx-proxy-manager -f -n "__fish_use_subcommand" -a "${cmd}"`
  ).join('\n');
}

export function runCompletionCommand(args: readonly string[], io: CliCommandIo): number {
  const shell = args[0] ?? 'bash';
  if (shell !== 'bash' && shell !== 'zsh' && shell !== 'fish') {
    io.stderr(`Unsupported shell "${shell}"; expected bash, zsh, or fish.`);
    return EXIT_CONFIG;
  }
  io.stdout(renderCompletion(shell));
  return EXIT_OK;
}

type DocsReachability = true | false | 'skipped_offline';

async function probeDocsReachability(
  offline: boolean,
  deps: CliAsyncDeps
): Promise<DocsReachability> {
  if (offline) {
    return 'skipped_offline';
  }
  try {
    const res = await safeExternalFetch(assertAllowedSitemapUrl(NPM_SITEMAP_URL), {
      timeoutMs: 5_000,
      maxBytes: 512 * 1024,
      fetchFn: deps.docsFetchFn,
      dnsLookupFn: deps.docsDnsLookupFn,
    });
    return res.status === 200;
  } catch {
    return false;
  }
}

interface InstanceProbeResult {
  readonly id: string;
  readonly reachable: boolean;
  readonly error?: string;
}

async function probeSingleInstance(
  inst: RuntimeConfig['instances'] extends ReadonlyMap<string, infer V> ? V : never,
  deps: CliAsyncDeps
): Promise<InstanceProbeResult> {
  try {
    await new NpmClient(inst, deps.clientDeps).getVersion();
    return { id: inst.id, reachable: true };
  } catch (err) {
    return {
      id: inst.id,
      reachable: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

async function probeInstancesLive(
  cfg: RuntimeConfig,
  deps: CliAsyncDeps
): Promise<InstanceProbeResult[]> {
  return Promise.all([...cfg.instances.values()].map((inst) => probeSingleInstance(inst, deps)));
}

function buildDoctorOutput(
  cfg: RuntimeConfig,
  opts: {
    readonly offline: boolean;
    readonly live: boolean;
    readonly docsReachable: DocsReachability;
    readonly liveProbes: readonly InstanceProbeResult[];
    readonly allReachable: boolean;
    readonly updateCheck?: DoctorUpdateCheck;
  }
): Record<string, unknown> {
  return {
    status: opts.allReachable ? 'ok' : 'degraded',
    version: PACKAGE_VERSION,
    default_instance: cfg.defaultInstanceId,
    instance_count: cfg.instances.size,
    toolset_profile: cfg.toolsetProfile,
    allow_writes: cfg.allowWrites,
    offline: opts.offline,
    docs_reachable: opts.docsReachable,
    ...(opts.updateCheck !== undefined ? { update_check: opts.updateCheck } : {}),
    ...(opts.live ? { live_probes: opts.liveProbes } : {}),
  };
}

async function executeLiveDoctor(
  cfg: RuntimeConfig,
  offline: boolean,
  io: CliCommandIo,
  deps: CliAsyncDeps
): Promise<number> {
  const [docsReachable, liveProbes, updateCheck] = await Promise.all([
    probeDocsReachability(offline, deps),
    probeInstancesLive(cfg, deps),
    probeNpmUpdateCheck({
      offline,
      currentVersion: deps.currentVersion,
      fetchFn: deps.npmFetchFn,
      dnsLookupFn: deps.npmDnsLookupFn,
    }),
  ]);
  const allReachable = liveProbes.every((p) => p.reachable);
  const payload = buildDoctorOutput(cfg, {
    offline,
    live: true,
    docsReachable,
    liveProbes,
    allReachable,
    updateCheck,
  });
  io.stdout(JSON.stringify(payload, null, 2));
  return allReachable ? EXIT_OK : EXIT_NETWORK;
}

export async function runDoctorCommand(
  args: readonly string[],
  io: CliCommandIo,
  deps: CliAsyncDeps = {}
): Promise<number> {
  const cfg = loadRuntimeConfig(io.env);
  const offline = cfg.offline || args.includes('--offline');
  if (args.includes('--live')) {
    return executeLiveDoctor(cfg, offline, io, deps);
  }
  const payload = buildDoctorOutput(cfg, {
    offline,
    live: false,
    docsReachable: 'skipped_offline',
    liveProbes: [],
    allReachable: true,
  });
  io.stdout(JSON.stringify(payload, null, 2));
  return EXIT_OK;
}

function buildOfflineBaselineAudit(instanceId: string, nowMs: number) {
  return evaluateAuditSnapshot({
    instanceId,
    version: { major: 2, minor: 17, revision: 1 },
    proxyHosts: [],
    redirectionHosts: [],
    deadHosts: [],
    streams: [],
    certificates: [],
    accessLists: [],
    settings: [{ id: 'default-site', value: '404' }],
    nowMs,
  });
}

async function runLiveComplianceExport(
  outputDir: string,
  args: readonly string[],
  io: CliCommandIo,
  deps: CliAsyncDeps
): Promise<number> {
  const cfg = loadRuntimeConfig(io.env);
  const id = getFlagValue(args, '--instance') ?? cfg.defaultInstanceId;
  const inst = cfg.instances.get(id);
  if (!inst) {
    io.stderr(`Unknown NPM instance "${id}".`);
    return EXIT_CONFIG;
  }
  const nowMs = deps.nowMs ? deps.nowMs() : Date.now();
  const report = await runNpmSecurityAudit(new NpmClient(inst, deps.clientDeps), nowMs);
  io.stdout(JSON.stringify(exportComplianceSarif0600(outputDir, report), null, 2));
  return EXIT_OK;
}

function runOfflineBaselineExport(
  outputDir: string,
  args: readonly string[],
  io: CliCommandIo,
  deps: CliAsyncDeps
): number {
  const nowMs = deps.nowMs ? deps.nowMs() : Date.now();
  const report = buildOfflineBaselineAudit(getFlagValue(args, '--instance') ?? 'baseline', nowMs);
  io.stdout(JSON.stringify(exportComplianceSarif0600(outputDir, report), null, 2));
  return EXIT_OK;
}

export async function runExportComplianceCommand(
  args: readonly string[],
  io: CliCommandIo,
  deps: CliAsyncDeps = {}
): Promise<number> {
  const outputDir = getFlagValue(args, '--output-dir');
  if (outputDir === undefined) {
    io.stderr('Missing required "--output-dir <path>" argument.');
    return EXIT_CONFIG;
  }
  if (args.includes('--offline-baseline')) {
    return runOfflineBaselineExport(outputDir, args, io, deps);
  }
  return runLiveComplianceExport(outputDir, args, io, deps);
}
