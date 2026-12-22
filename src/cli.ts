#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { fileURLToPath } from 'node:url';
import { loadRuntimeConfig } from './config/inventory.js';
import {
  EXIT_CONFIG,
  EXIT_OK,
  EXIT_RUNTIME,
  EXIT_SECURITY,
  NpmMcpError,
} from './security/errors.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from './version.js';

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
    '  serve [--stdio | --http] [--check]  Start MCP server or validate configuration',
    '  doctor                              Validate environment, inventory 0600 & guardrails',
    '  init-inventory                      Print split-credential 0600 YAML template',
    '  --version                           Print package version',
    '  --help                              Show this help message',
  ].join('\n');
}

export function formatInventoryTemplate(): string {
  return [
    '# chmod 0600 npm-fleet.yaml — store only *_env variable names, never cleartext secrets',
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

function runDoctor(io: CliIo): number {
  const cfg = loadRuntimeConfig(io.env);
  io.stdout(
    JSON.stringify(
      {
        status: 'ok',
        version: PACKAGE_VERSION,
        default_instance: cfg.defaultInstanceId,
        instance_count: cfg.instances.size,
        toolset_profile: cfg.toolsetProfile,
        allow_writes: cfg.allowWrites,
        offline: cfg.offline,
      },
      null,
      2
    )
  );
  return EXIT_OK;
}

function handleStaticCommand(cmd: string, io: CliIo): number | null {
  if (VERSION_COMMANDS.has(cmd)) {
    io.stdout(PACKAGE_VERSION);
    return EXIT_OK;
  }
  if (HELP_COMMANDS.has(cmd)) {
    io.stdout(formatHelpText());
    return EXIT_OK;
  }
  if (cmd === 'init-inventory') {
    io.stdout(formatInventoryTemplate());
    return EXIT_OK;
  }
  return null;
}

function dispatchCommand(cmd: string, args: readonly string[], io: CliIo): number {
  const staticResult = handleStaticCommand(cmd, io);
  if (staticResult !== null) {
    return staticResult;
  }
  if (cmd === 'doctor' || (cmd === 'serve' && args.includes('--check'))) {
    return runDoctor(io);
  }
  io.stderr(`Unknown or unsupported Wave 1 command: "${cmd}". Run --help for usage.`);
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
    io.stderr(`[${error.code}] ${error.message}`);
    return error.exitCode;
  }
  io.stderr(error instanceof Error ? error.message : String(error));
  return EXIT_RUNTIME;
}

export function runCli(args: readonly string[], io: CliIo): number {
  try {
    assertNoSecretFlags(args);
    const cmd = args[0];
    return cmd ? dispatchCommand(cmd, args.slice(1), io) : handleBareInvocation(io);
  } catch (error) {
    return handleCliError(error, io);
  }
}

/* v8 ignore start */
const isDirectMain =
  process.argv[1] !== undefined && fileURLToPath(import.meta.url) === process.argv[1];
if (isDirectMain) {
  const code = runCli(process.argv.slice(2), {
    stdout: (line) => console.log(line),
    stderr: (line) => console.error(line),
    isTTY: Boolean(process.stdin.isTTY),
    env: process.env,
  });
  process.exit(code);
}
/* v8 ignore stop */
