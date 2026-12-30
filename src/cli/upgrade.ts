// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { parseBoolEnv } from '../config/inventory.js';
import { EXIT_CONFIG, EXIT_OK, NpmSecurityError } from '../security/errors.js';
import type { DnsLookupAllFn } from '../security/ssrfGuard.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from '../version.js';
import {
  RECOMMENDED_UPGRADE_COMMAND,
  probeNpmUpdateCheck,
  type DoctorUpdateCheck,
} from './updateCheck.js';

const CLI_BIN_NAME = 'mcp-nginx-proxy-manager';
const RELOAD_NOTICE =
  'Restart or reload the MCP server in your IDE (active stdio processes retain the previous version in memory until reloaded).';

export interface UpgradeCommandIo {
  readonly stdout: (line: string) => void;
  readonly stderr: (line: string) => void;
  readonly env: Readonly<Record<string, string | undefined>>;
}

export interface UpgradeCommandDeps {
  readonly homeDir?: string | undefined;
  readonly npmFetchFn?: typeof fetch | undefined;
  readonly npmDnsLookupFn?: DnsLookupAllFn | undefined;
  readonly currentVersion?: string | undefined;
  readonly syncSkillFn?: ((targetDir: string) => void) | undefined;
}

export interface UpgradeReport {
  readonly dry_run: boolean;
  readonly cache_only: boolean;
  readonly offline: boolean;
  readonly current_version: string;
  readonly latest_version: string;
  readonly update_available: boolean;
  readonly update_check: DoctorUpdateCheck;
  readonly targeted_paths: readonly string[];
  readonly removed_paths: readonly string[];
  readonly skills_synced: boolean;
  readonly upgrade_commands: readonly string[];
  readonly reload_notice: string;
}

interface ParsedUpgradeArgs {
  cacheOnly: boolean;
  offline: boolean;
  dryRun: boolean;
  json: boolean;
  help: boolean;
  dir?: string;
}

function isOfflineEnv(env: Readonly<Record<string, string | undefined>>): boolean {
  return parseBoolEnv(env.NPM_OFFLINE, false);
}

function applyUpgradeBoolFlag(flag: string, state: ParsedUpgradeArgs): boolean {
  const flags: Readonly<Record<string, () => void>> = {
    '--cache-only': () => {
      state.cacheOnly = true;
    },
    '--offline': () => {
      state.offline = true;
    },
    '--dry-run': () => {
      state.dryRun = true;
    },
    '--json': () => {
      state.json = true;
    },
    '--help': () => {
      state.help = true;
    },
    '-h': () => {
      state.help = true;
    },
  };
  const fn = flags[flag];
  if (!fn) {
    return false;
  }
  fn();
  return true;
}

function requireDirValue(val: string | undefined): string {
  if (!val || val.startsWith('-')) {
    throw new Error('Missing value for "--dir <path>".');
  }
  return val;
}

function consumeDirFlag(
  args: readonly string[],
  index: number,
  state: ParsedUpgradeArgs
): number | null {
  const flag = args[index] ?? '';
  if (flag.startsWith('--dir=')) {
    state.dir = requireDirValue(flag.slice('--dir='.length));
    return 0;
  }
  if (flag !== '--dir') {
    return null;
  }
  state.dir = requireDirValue(args[index + 1]);
  return 1;
}

function parseUpgradeArgs(
  args: readonly string[],
  env: Readonly<Record<string, string | undefined>>
): ParsedUpgradeArgs {
  const state: ParsedUpgradeArgs = {
    cacheOnly: false,
    offline: isOfflineEnv(env),
    dryRun: false,
    json: false,
    help: false,
  };
  for (let i = 0; i < args.length; i += 1) {
    const flag = args[i] ?? '';
    if (applyUpgradeBoolFlag(flag, state)) {
      continue;
    }
    const consumed = consumeDirFlag(args, i, state);
    if (consumed !== null) {
      i += consumed;
      continue;
    }
    throw new Error(`Unknown upgrade flag "${flag}". Run "upgrade --help" for valid options.`);
  }
  return state;
}

function formatUpgradeHelp(): string {
  return [
    `${PACKAGE_NAME} v${PACKAGE_VERSION} — upgrade`,
    '',
    'Usage:',
    '  mcp-nginx-proxy-manager upgrade [--cache-only] [--dir <path>] [--offline] [--dry-run] [--json]',
    '',
    'Options:',
    '  --cache-only    Prune stale npx cache entries only (skip skill sync)',
    '  --dir <path>    Also write bundled SKILL.md into <path> after cache cleanup',
    '  --offline       Skip npmjs latest-version check (zero network egress)',
    '  --dry-run       Report targeted npx cache paths without deleting files',
    '  --json          Emit structured JSON upgrade report',
    '  --help, -h      Show this help message',
  ].join('\n');
}

function hasExtraDepSection(section: unknown): boolean {
  return typeof section === 'object' && section !== null && Object.keys(section).length > 0;
}

function isExclusiveDepsRecord(parsed: {
  dependencies?: Record<string, unknown>;
  devDependencies?: unknown;
  optionalDependencies?: unknown;
}): boolean {
  const deps = parsed.dependencies;
  if (!deps || !Object.hasOwn(deps, PACKAGE_NAME)) {
    return false;
  }
  const onlyOurs = Object.keys(deps).every((k) => k === PACKAGE_NAME);
  return (
    onlyOurs &&
    !hasExtraDepSection(parsed.devDependencies) &&
    !hasExtraDepSection(parsed.optionalDependencies)
  );
}

function isExclusivePackageNpxHash(hashDirPath: string): boolean {
  const pkgJsonPath = path.join(hashDirPath, 'package.json');
  if (!fs.existsSync(pkgJsonPath)) {
    return false;
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(pkgJsonPath, 'utf8')) as {
      dependencies?: Record<string, unknown>;
      devDependencies?: unknown;
      optionalDependencies?: unknown;
    };
    return isExclusiveDepsRecord(parsed);
  } catch {
    return false;
  }
}

function resolveNpxRoot(homeDir: string, customCache?: string): string {
  const trimmed = customCache?.trim();
  return trimmed ? path.join(trimmed, '_npx') : path.join(homeDir, '.npm', '_npx');
}

function inspectComponentLstat(cursor: string): fs.Stats | null {
  try {
    return fs.lstatSync(cursor);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return null;
    }
    throw err;
  }
}

function assertComponentNotSymlink(cursor: string): boolean {
  const stats = inspectComponentLstat(cursor);
  if (stats === null) {
    return false;
  }
  if (stats.isSymbolicLink()) {
    throw new NpmSecurityError(`Refusing symlink in npx cache path: ${cursor}`, 'SYMLINK_BLOCKED');
  }
  return true;
}

function assertBoundaryNotSymlink(boundary: string): void {
  const resolved = path.resolve(boundary);
  let cursor = path.parse(resolved).root;
  const parts = resolved.slice(cursor.length).split(path.sep).filter(Boolean);
  for (const part of parts) {
    cursor = path.join(cursor, part);
    if (!assertComponentNotSymlink(cursor)) {
      return;
    }
  }
}

function collectSharedHashTargets(pkgDir: string, binPath: string, targets: string[]): void {
  if (inspectComponentLstat(pkgDir) !== null) {
    targets.push(pkgDir);
  }
  if (inspectComponentLstat(binPath) !== null) {
    targets.push(binPath);
  }
}

function collectTargetsForHashDir(npxRoot: string, hashDirName: string, targets: string[]): void {
  const hashDirPath = path.join(npxRoot, hashDirName);
  const pkgDir = path.join(hashDirPath, 'node_modules', ...PACKAGE_NAME.split('/'));
  const binPath = path.join(hashDirPath, 'node_modules', '.bin', CLI_BIN_NAME);
  const before = targets.length;
  collectSharedHashTargets(pkgDir, binPath, targets);
  if (targets.length > before && isExclusivePackageNpxHash(hashDirPath)) {
    targets.length = before;
    targets.push(hashDirPath);
  }
}

export function findStaleNpxCacheTargets(homeDir: string, customCache?: string): string[] {
  const npxRoot = resolveNpxRoot(homeDir, customCache);
  assertBoundaryNotSymlink(npxRoot);
  if (!fs.existsSync(npxRoot)) {
    return [];
  }
  const targets: string[] = [];
  for (const dirent of fs.readdirSync(npxRoot, { withFileTypes: true })) {
    if (dirent.isDirectory()) {
      collectTargetsForHashDir(npxRoot, dirent.name, targets);
    }
  }
  return targets;
}

function assertSegmentsNoSymlink(
  boundary: string,
  segments: readonly string[],
  checkLeaf: boolean
): void {
  let cursor = boundary;
  const limit = checkLeaf ? segments.length : Math.max(0, segments.length - 1);
  for (let i = 0; i < limit; i += 1) {
    cursor = path.join(cursor, segments[i]!);
    if (fs.lstatSync(cursor).isSymbolicLink()) {
      throw new NpmSecurityError(
        `Refusing symlink inside npx cache prune path: ${cursor}`,
        'SYMLINK_BLOCKED'
      );
    }
  }
}

export function assertSafePruneTarget(boundary: string, targetPath: string): void {
  assertBoundaryNotSymlink(boundary);
  const resolvedBoundary = path.resolve(boundary);
  const resolvedTarget = path.resolve(targetPath);
  const rel = path.relative(resolvedBoundary, resolvedTarget);
  if (rel === '' || rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new NpmSecurityError(
      `Refusing npx cache prune outside boundary: ${targetPath}`,
      'PATH_ESCAPE'
    );
  }
  const binSuffix = path.join('node_modules', '.bin', CLI_BIN_NAME);
  assertSegmentsNoSymlink(
    resolvedBoundary,
    rel.split(path.sep),
    !resolvedTarget.endsWith(binSuffix)
  );
}

function pruneTargets(targets: readonly string[], boundary: string, dryRun: boolean): string[] {
  if (dryRun) {
    return [];
  }
  const removed: string[] = [];
  for (const targetPath of targets) {
    assertSafePruneTarget(boundary, targetPath);
    fs.rmSync(targetPath, { recursive: true, force: true });
    removed.push(targetPath);
  }
  return removed;
}

function toLegacyLatest(check: DoctorUpdateCheck): string {
  if (check.status === 'skipped_offline') {
    return 'skipped_offline';
  }
  return check.latest_version ?? 'unavailable';
}

function maybeSyncSkill(
  parsed: ParsedUpgradeArgs,
  syncSkillFn?: (targetDir: string) => void
): boolean {
  if (parsed.cacheOnly || parsed.dryRun || !parsed.dir || !syncSkillFn) {
    return false;
  }
  syncSkillFn(parsed.dir);
  return true;
}

function formatUpgradeText(report: UpgradeReport): string {
  const mode = report.dry_run ? 'DRY-RUN' : 'APPLIED';
  const lines = [
    `[upgrade | ${mode}] current=${report.current_version} latest=${report.latest_version} update_available=${report.update_available} cache_targets=${report.targeted_paths.length} removed=${report.removed_paths.length} cache_only=${report.cache_only} skills_synced=${report.skills_synced}`,
    ...report.targeted_paths.map((p) => `  - ${p}`),
    `  Commands: ${report.upgrade_commands.join(' | ')}`,
    `  Notice: ${report.reload_notice}`,
  ];
  return lines.join('\n');
}

function buildUpgradeReport(
  parsed: ParsedUpgradeArgs,
  updateCheck: DoctorUpdateCheck,
  paths: { readonly targeted: readonly string[]; readonly removed: readonly string[] },
  skillsSynced: boolean
): UpgradeReport {
  return {
    dry_run: parsed.dryRun,
    cache_only: parsed.cacheOnly,
    offline: parsed.offline,
    current_version: updateCheck.current_version,
    latest_version: toLegacyLatest(updateCheck),
    update_available: updateCheck.update_available,
    update_check: updateCheck,
    targeted_paths: paths.targeted,
    removed_paths: paths.removed,
    skills_synced: skillsSynced,
    upgrade_commands: [
      RECOMMENDED_UPGRADE_COMMAND,
      `npm install -g ${PACKAGE_NAME}@latest`,
      `pnpm add -g ${PACKAGE_NAME}@latest`,
    ],
    reload_notice: RELOAD_NOTICE,
  };
}

function tryParseUpgradeArgs(
  args: readonly string[],
  io: UpgradeCommandIo
): ParsedUpgradeArgs | null {
  try {
    return parseUpgradeArgs(args, io.env);
  } catch (err) {
    io.stderr(err instanceof Error ? err.message : String(err));
    return null;
  }
}

function resolveCustomCacheEnv(
  env: Readonly<Record<string, string | undefined>>
): string | undefined {
  return env.npm_config_cache?.trim() || env.NPM_CONFIG_CACHE?.trim();
}

async function executeUpgradeCommand(
  parsed: ParsedUpgradeArgs,
  io: UpgradeCommandIo,
  deps: UpgradeCommandDeps
): Promise<number> {
  const homeDir = deps.homeDir ?? os.homedir();
  const customCache = resolveCustomCacheEnv(io.env);
  const npxRoot = resolveNpxRoot(homeDir, customCache);
  const targeted = findStaleNpxCacheTargets(homeDir, customCache);
  const removed = pruneTargets(targeted, npxRoot, parsed.dryRun);
  const updateCheck = await probeNpmUpdateCheck({
    offline: parsed.offline,
    currentVersion: deps.currentVersion,
    fetchFn: deps.npmFetchFn,
    dnsLookupFn: deps.npmDnsLookupFn,
  });
  const skillsSynced = maybeSyncSkill(parsed, deps.syncSkillFn);
  const report = buildUpgradeReport(parsed, updateCheck, { targeted, removed }, skillsSynced);
  io.stdout(parsed.json ? JSON.stringify(report, null, 2) : formatUpgradeText(report));
  return EXIT_OK;
}

export async function runUpgradeCommandAsync(
  args: readonly string[],
  io: UpgradeCommandIo,
  deps: UpgradeCommandDeps = {}
): Promise<number> {
  const parsed = tryParseUpgradeArgs(args, io);
  if (parsed === null) {
    return EXIT_CONFIG;
  }
  if (parsed.help) {
    io.stdout(formatUpgradeHelp());
    return EXIT_OK;
  }
  return executeUpgradeCommand(parsed, io, deps);
}
