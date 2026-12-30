#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  CLI_SUBCOMMANDS,
  formatInventoryTemplate,
  getFlagValue,
  runCompletionCommand,
  runDoctorCommand,
  runExportComplianceCommand,
  runInitInventoryCommand,
  runInstallSkillCommand,
  runMcpConfigCommand,
  runUninstallCommand,
  type CliAsyncDeps,
} from './cli/commands.js';
import { runUpgradeCommandAsync } from './cli/upgrade.js';
import { loadRuntimeConfig } from './config/inventory.js';
import {
  loadHttpServerConfigFromEnv,
  startMcpRuntime,
  type RunningMcpRuntime,
  type StartRuntimeOptions,
} from './runtime/bootstrap.js';
import {
  EXIT_CONFIG,
  EXIT_OK,
  EXIT_RUNTIME,
  EXIT_SECURITY,
  NpmConfigError,
  NpmMcpError,
} from './security/errors.js';
import { prepareHttpAuthConfig } from './security/rbac.js';
import { redactErrorMessage } from './security/redactor.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from './version.js';

export { CLI_SUBCOMMANDS, formatInventoryTemplate };

const FORBIDDEN_SECRET_FLAGS = new Set([
  '--password',
  '--secret',
  '--token',
  '--totp-secret',
  '--cf-secret',
  '--api-token',
]);

const HELP_COMMANDS = new Set(['--help', '-h', 'help']);
const VERSION_COMMANDS = new Set(['--version', '-v']);

export interface CliIo {
  readonly stdout: (line: string) => void;
  readonly stderr: (line: string) => void;
  readonly isTTY: boolean;
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly deps?: CliAsyncDeps;
  readonly startRuntime?: (opts: StartRuntimeOptions) => Promise<RunningMcpRuntime>;
  readonly onRuntimeStarted?: (running: RunningMcpRuntime) => void;
}

export function formatHelpText(): string {
  return [
    `${PACKAGE_NAME} v${PACKAGE_VERSION}`,
    '',
    'Zero-trust standalone MCP server for Nginx Proxy Manager fleets (/api).',
    '',
    'Usage:',
    '  mcp-nginx-proxy-manager <command> [options]',
    '',
    'Commands:',
    '  serve [--stdio | --http] [--host <ip>] [--port <n>] [--check]  Start MCP server or check config',
    '  doctor [--live] [--offline]                                    Validate config, 0600 files & probes',
    '  init-inventory [--output <path>] [--force]                     Print or write 0600 YAML template',
    '  install-skill [--dir <path>]                                   Install bundled <20 KB SKILL.md',
    '  mcp-config (print-config)                                      Print zero-trust MCP client JSON',
    '  export-compliance --output-dir <dir> [--from-snapshot <file>]  Export 0600 SARIF 2.1.0 + .sha256',
    '  upgrade [--cache-only] [--dir <path>] [--offline] [--dry-run] [--json]  Prune stale npx caches & check updates',
    '  uninstall                                                      Show clean uninstall instructions',
    '  completion [bash|zsh|fish]                                     Generate shell completion script',
    '  --version                                                      Print package version',
    '  --help                                                         Show this help message',
  ].join('\n');
}

export function isInvokedDirectly(moduleUrl: string, argv1: string | undefined): boolean {
  if (!argv1) {
    return false;
  }
  try {
    return fs.realpathSync(fileURLToPath(moduleUrl)) === fs.realpathSync(argv1);
  } catch {
    return false;
  }
}

function assertNoSecretFlags(args: readonly string[]): void {
  for (const arg of args) {
    const eq = arg.indexOf('=');
    const flag = eq === -1 ? arg : arg.slice(0, eq);
    if (FORBIDDEN_SECRET_FLAGS.has(flag)) {
      throw new NpmMcpError({
        message: `Cleartext secret CLI flag "${flag}" is forbidden; use environment variables instead.`,
        code: 'CLI_SECRET_FLAG_FORBIDDEN',
        exitCode: EXIT_SECURITY,
      });
    }
  }
}

function handleStaticSyncCommand(cmd: string, args: readonly string[], io: CliIo): number | null {
  if (VERSION_COMMANDS.has(cmd)) {
    io.stdout(PACKAGE_VERSION);
    return EXIT_OK;
  }
  if (HELP_COMMANDS.has(cmd)) {
    io.stdout(formatHelpText());
    return EXIT_OK;
  }
  const syncMap: Readonly<Record<string, () => number>> = {
    'init-inventory': () => runInitInventoryCommand(args, io),
    'install-skill': () => runInstallSkillCommand(args, io),
    'mcp-config': () => runMcpConfigCommand(io, io.deps?.homeDir),
    'print-config': () => runMcpConfigCommand(io, io.deps?.homeDir),
    uninstall: () => runUninstallCommand(io),
    completion: () => runCompletionCommand(args, io),
  };
  const fn = syncMap[cmd];
  return fn ? fn() : null;
}

const PORT_DIGITS_RE = /^\d+$/;

function isValidCliPort(trimmed: string): boolean {
  if (!PORT_DIGITS_RE.test(trimmed)) {
    return false;
  }
  const port = Number(trimmed);
  return port <= 65_535;
}

function parseOptionalPortFlag(args: readonly string[]): number | undefined {
  const raw = getFlagValue(args, '--port');
  if (raw === undefined) {
    return undefined;
  }
  const trimmed = raw.trim();
  if (!isValidCliPort(trimmed)) {
    throw new NpmConfigError(`Invalid --port "${raw}" (expected integer 0..65535).`);
  }
  return Number(trimmed);
}

function runServeCheck(
  mode: 'stdio' | 'http',
  args: readonly string[],
  io: CliIo
): Promise<number> {
  getFlagValue(args, '--host');
  parseOptionalPortFlag(args);
  loadRuntimeConfig(io.env);
  if (mode === 'http') {
    prepareHttpAuthConfig(loadHttpServerConfigFromEnv(io.env).auth);
  }
  return runDoctorCommand(['--offline'], io, io.deps);
}

function buildServeStartOpts(
  mode: 'stdio' | 'http',
  args: readonly string[],
  io: CliIo
): StartRuntimeOptions {
  const hostOverride = getFlagValue(args, '--host');
  const portOverride = parseOptionalPortFlag(args);
  return {
    mode,
    env: io.env,
    ...(hostOverride ? { hostOverride } : {}),
    ...(portOverride !== undefined ? { portOverride } : {}),
  };
}

async function launchServeRuntime(
  mode: 'stdio' | 'http',
  args: readonly string[],
  io: CliIo
): Promise<number> {
  const starter = io.startRuntime ?? startMcpRuntime;
  const running = await starter(buildServeStartOpts(mode, args, io));
  io.onRuntimeStarted?.(running);
  if (running.mode === 'http') {
    io.stderr(`[mcp-nginx-proxy-manager] HTTP listening on ${running.host}:${running.port}`);
  }
  return EXIT_OK;
}

function hasHelpFlag(args: readonly string[]): boolean {
  return args.includes('--help') || args.includes('-h');
}

function runServeCommand(args: readonly string[], io: CliIo): Promise<number> {
  if (hasHelpFlag(args)) {
    io.stdout(formatHelpText());
    return Promise.resolve(EXIT_OK);
  }
  const mode = args.includes('--http') ? 'http' : 'stdio';
  if (args.includes('--check')) {
    return runServeCheck(mode, args, io);
  }
  return launchServeRuntime(mode, args, io);
}

function dispatchUpgradeAsync(args: readonly string[], io: CliIo): Promise<number> {
  const quiet = args.includes('--json');
  return runUpgradeCommandAsync(args, io, {
    homeDir: io.deps?.homeDir,
    npmFetchFn: io.deps?.npmFetchFn,
    npmDnsLookupFn: io.deps?.npmDnsLookupFn,
    currentVersion: io.deps?.currentVersion,
    syncSkillFn: (targetDir) => {
      runInstallSkillCommand(['--dir', targetDir], io, { silent: quiet });
    },
  });
}

async function dispatchAsyncCommand(
  cmd: string,
  args: readonly string[],
  io: CliIo
): Promise<number> {
  const asyncMap: Readonly<Record<string, () => Promise<number>>> = {
    upgrade: () => dispatchUpgradeAsync(args, io),
    doctor: () => runDoctorCommand(args, io, io.deps),
    'export-compliance': () => runExportComplianceCommand(args, io, io.deps),
    serve: () => runServeCommand(args, io),
  };
  const asyncFn = asyncMap[cmd];
  if (asyncFn) {
    return asyncFn();
  }
  const syncRes = handleStaticSyncCommand(cmd, args, io);
  if (syncRes !== null) {
    return syncRes;
  }
  io.stderr(`Unknown command: "${cmd}". Run --help for usage.`);
  return EXIT_CONFIG;
}

function handleBareInvocation(io: CliIo): number {
  if (io.isTTY) {
    io.stdout(formatHelpText());
    return EXIT_OK;
  }
  io.stderr('No command provided. Pass "serve --stdio" or "--help".');
  return EXIT_CONFIG;
}

function handleCliError(error: unknown, io: CliIo): number {
  if (error instanceof NpmMcpError) {
    io.stderr(`[${error.code}] ${redactErrorMessage(error.message)}`);
    return error.exitCode;
  }
  const raw = error instanceof Error ? error.message : String(error);
  io.stderr(redactErrorMessage(raw));
  return EXIT_RUNTIME;
}

export async function runCliAsync(args: readonly string[], io: CliIo): Promise<number> {
  try {
    assertNoSecretFlags(args);
    const cmd = args[0];
    return cmd ? await dispatchAsyncCommand(cmd, args.slice(1), io) : handleBareInvocation(io);
  } catch (error) {
    return handleCliError(error, io);
  }
}

export function attachGracefulShutdown(
  running: RunningMcpRuntime,
  onDone: (code: number) => void = (code) => process.exit(code)
): () => void {
  let closing = false;
  const shutdown = (): void => {
    if (closing) {
      return;
    }
    closing = true;
    void running
      .close()
      .then(() => onDone(EXIT_OK))
      .catch(() => onDone(EXIT_RUNTIME));
  };
  process.once('SIGINT', shutdown);
  process.once('SIGTERM', shutdown);
  return () => {
    process.off('SIGINT', shutdown);
    process.off('SIGTERM', shutdown);
  };
}

/* v8 ignore start */
if (isInvokedDirectly(import.meta.url, process.argv[1])) {
  void runCliAsync(process.argv.slice(2), {
    stdout: (line) => console.log(line),
    stderr: (line) => console.error(line),
    isTTY: Boolean(process.stdin.isTTY),
    env: process.env,
    onRuntimeStarted: (running) => {
      attachGracefulShutdown(running);
    },
  }).then((code) => {
    if (
      process.argv[2] !== 'serve' ||
      process.argv.includes('--check') ||
      hasHelpFlag(process.argv.slice(3)) ||
      code !== EXIT_OK
    ) {
      process.exit(code);
    }
  });
}
/* v8 ignore stop */
