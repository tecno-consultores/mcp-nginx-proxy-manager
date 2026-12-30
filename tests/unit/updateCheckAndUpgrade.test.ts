// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { runCliAsync, type CliIo } from '../../src/cli.js';
import {
  RECOMMENDED_UPGRADE_COMMAND,
  isNewerSemver,
  parseStrictSemver,
  probeNpmUpdateCheck,
} from '../../src/cli/updateCheck.js';
import {
  assertSafePruneTarget,
  findStaleNpxCacheTargets,
  runUpgradeCommandAsync,
} from '../../src/cli/upgrade.js';
import { EXIT_CONFIG, EXIT_OK, EXIT_SECURITY } from '../../src/security/errors.js';
import {
  MAX_NPM_REGISTRY_BYTES,
  NPM_PACKAGE_LATEST_URL,
  assertAllowedNpmRegistryUrl,
} from '../../src/security/ssrfGuard.js';
import { PACKAGE_NAME } from '../../src/version.js';
import { FakeNpmServer } from '../fakeNpmServer.js';

const tempDirs: string[] = [];
const PUBLIC_DNS = async () => [{ address: '104.16.25.34' }];
const PRIVATE_DNS = async () => [{ address: '127.0.0.1' }];

function makeTempDir(prefix = 'mcp-npm-upd-'): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

function createIo(overrides: Partial<CliIo> = {}) {
  const out: string[] = [];
  const err: string[] = [];
  const io: CliIo = {
    stdout: (line) => out.push(line),
    stderr: (line) => err.push(line),
    isTTY: false,
    env: {
      NPM_URL: 'http://npm.protected.local:81',
      NPM_EMAIL: 'agent@example.com',
      NPM_PASSWORD: 'correct-secret',
    },
    ...overrides,
  };
  return { io, out, err };
}

describe('REQ-027..REQ-028: assertAllowedNpmRegistryUrl & probeNpmUpdateCheck', () => {
  it('REQ-027 accepts only the exact canonical registry.npmjs.org package latest URL', () => {
    expect(assertAllowedNpmRegistryUrl().toString()).toBe(NPM_PACKAGE_LATEST_URL);
    expect(assertAllowedNpmRegistryUrl(` ${NPM_PACKAGE_LATEST_URL} `).toString()).toBe(
      NPM_PACKAGE_LATEST_URL
    );

    const badUrls = [
      'http://registry.npmjs.org/@sinfallas/mcp-nginx-proxy-manager/latest',
      'https://registry.npmjs.org:8443/@sinfallas/mcp-nginx-proxy-manager/latest',
      'https://u:p@registry.npmjs.org/@sinfallas/mcp-nginx-proxy-manager/latest',
      'https://evil.example/@sinfallas/mcp-nginx-proxy-manager/latest',
      'https://registry.npmjs.org/@sinfallas/other/latest',
      'https://registry.npmjs.org/@sinfallas/mcp-nginx-proxy-manager/latest?a=1',
      'https://registry.npmjs.org/@sinfallas/mcp-nginx-proxy-manager/latest#h',
      'https://registry.npmjs.org/@sinfallas/mcp-nginx-proxy-manager/../x/latest',
      'https://104.16.25.34/@sinfallas/mcp-nginx-proxy-manager/latest',
      '',
    ];
    for (const bad of badUrls) {
      expect(() => assertAllowedNpmRegistryUrl(bad)).toThrow();
    }
  });

  it('REQ-027 parses strict SemVer and compares numerically', () => {
    expect(parseStrictSemver('1.0.0')).toEqual([1, 0, 0]);
    expect(parseStrictSemver('1.10.2')).toEqual([1, 10, 2]);
    expect(parseStrictSemver('v1.0.0')).toBeNull();
    expect(parseStrictSemver('01.0.0')).toBeNull();
    expect(parseStrictSemver('1.0.0-alpha.1')).toBeNull();
    expect(isNewerSemver('1.10.0', '1.2.0')).toBe(true);
    expect(isNewerSemver('2.0.0', '1.9.9')).toBe(true);
    expect(isNewerSemver('1.0.1', '1.0.0')).toBe(true);
    expect(isNewerSemver('1.0.0', '1.0.0')).toBe(false);
    expect(isNewerSemver('0.9.9', '1.0.0')).toBe(false);
    expect(isNewerSemver('1.0.0', 'invalid')).toBe(false);
  });

  it('REQ-027/028 evaluates offline, update_available, up_to_date, and fail-soft error branches', async () => {
    let called = false;
    const offline = await probeNpmUpdateCheck({
      offline: true,
      currentVersion: '1.0.0',
      fetchFn: async () => {
        called = true;
        return new Response('{}', { status: 200 });
      },
      dnsLookupFn: async () => {
        called = true;
        return [{ address: '104.16.25.34' }];
      },
    });
    expect(called).toBe(false);
    expect(offline).toEqual({
      status: 'skipped_offline',
      current_version: '1.0.0',
      update_available: false,
    });

    const newer = await probeNpmUpdateCheck({
      offline: false,
      currentVersion: '1.0.0',
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () => new Response(JSON.stringify({ version: '1.2.0' }), { status: 200 }),
    });
    expect(newer).toEqual({
      status: 'update_available',
      current_version: '1.0.0',
      latest_version: '1.2.0',
      update_available: true,
      upgrade_command: RECOMMENDED_UPGRADE_COMMAND,
    });

    const same = await probeNpmUpdateCheck({
      offline: false,
      currentVersion: '1.0.0',
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () => new Response(JSON.stringify({ version: '1.0.0' }), { status: 200 }),
    });
    expect(same.status).toBe('up_to_date');
    expect(same.update_available).toBe(false);

    const http500 = await probeNpmUpdateCheck({
      offline: false,
      currentVersion: '1.0.0',
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () => new Response('err', { status: 500 }),
    });
    expect(http500.status).toBe('error');
    expect(http500.error).toContain('HTTP 500');

    const badJson = await probeNpmUpdateCheck({
      offline: false,
      currentVersion: '1.0.0',
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () => new Response('invalid-json', { status: 200 }),
    });
    expect(badJson.status).toBe('error');

    const nullJson = await probeNpmUpdateCheck({
      offline: false,
      currentVersion: '1.0.0',
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () => new Response('null', { status: 200 }),
    });
    expect(nullJson.status).toBe('error');

    const badSemver = await probeNpmUpdateCheck({
      offline: false,
      currentVersion: '1.0.0',
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () =>
        new Response(JSON.stringify({ version: '1.1.0-beta.1' }), { status: 200 }),
    });
    expect(badSemver.status).toBe('error');

    const oversized = await probeNpmUpdateCheck({
      offline: false,
      currentVersion: '1.0.0',
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () =>
        new Response(
          JSON.stringify({ version: '1.2.0', pad: 'x'.repeat(MAX_NPM_REGISTRY_BYTES + 128) }),
          { status: 200 }
        ),
    });
    expect(oversized.status).toBe('error');

    const privateDns = await probeNpmUpdateCheck({
      offline: false,
      currentVersion: '1.0.0',
      dnsLookupFn: PRIVATE_DNS,
      fetchFn: async () => new Response(JSON.stringify({ version: '1.2.0' }), { status: 200 }),
    });
    expect(privateDns.status).toBe('error');

    const badRedirect = await probeNpmUpdateCheck({
      offline: false,
      currentVersion: '1.0.0',
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () =>
        new Response(null, { status: 302, headers: { location: 'https://evil.example/x' } }),
    });
    expect(badRedirect.status).toBe('error');

    const redactedThrow = await probeNpmUpdateCheck({
      offline: false,
      currentVersion: '1.0.0',
      dnsLookupFn: PUBLIC_DNS,
      fetchFn: async () => {
        // eslint-disable-next-line @typescript-eslint/only-throw-error
        throw 'Bearer secret-token-1234567890 failed';
      },
    });
    expect(redactedThrow.status).toBe('error');
    expect(redactedThrow.error).not.toContain('secret-token-1234567890');
  });

  it('REQ-027/028 emits update_check in doctor --live (online and offline) without changing exit code', async () => {
    const fake = new FakeNpmServer();
    const online = createIo({
      deps: {
        clientDeps: { fetchFn: fake.createFetch() },
        docsDnsLookupFn: PUBLIC_DNS,
        docsFetchFn: async () => new Response('<urlset/>', { status: 200 }),
        npmDnsLookupFn: PUBLIC_DNS,
        npmFetchFn: async () => new Response(JSON.stringify({ version: '2.0.0' }), { status: 200 }),
        currentVersion: '1.0.0',
      },
    });
    expect(await runCliAsync(['doctor', '--live'], online.io)).toBe(EXIT_OK);
    const parsed = JSON.parse(online.out[0]!) as { update_check: Record<string, unknown> };
    expect(parsed.update_check).toEqual({
      status: 'update_available',
      current_version: '1.0.0',
      latest_version: '2.0.0',
      update_available: true,
      upgrade_command: RECOMMENDED_UPGRADE_COMMAND,
    });

    const offline = createIo({ deps: { clientDeps: { fetchFn: fake.createFetch() } } });
    expect(await runCliAsync(['doctor', '--live', '--offline'], offline.io)).toBe(EXIT_OK);
    expect(JSON.parse(offline.out[0]!).update_check.status).toBe('skipped_offline');
  });
});

describe('REQ-029, REQ-030 & REQ-037: Assisted upgrade command (npx cache pruning, pure JSON, anti-symlink, skill sync)', () => {
  it('REQ-029 & REQ-030 prunes exclusive/shared npx caches, emits pure JSON on --dir --json, and supports --dir=<path>', async () => {
    const home = makeTempDir('mcp-npm-upg-home-');
    const customCache = path.join(home, 'custom-npm-cache');
    const npxRoot = path.join(customCache, '_npx');

    const exclHash = path.join(npxRoot, 'hash-exclusive');
    const exclPkg = path.join(exclHash, 'node_modules', ...PACKAGE_NAME.split('/'));
    fs.mkdirSync(exclPkg, { recursive: true });
    fs.writeFileSync(
      path.join(exclHash, 'package.json'),
      JSON.stringify({ dependencies: { [PACKAGE_NAME]: '^1.0.0' } })
    );

    const sharedHash = path.join(npxRoot, 'hash-shared');
    const sharedPkg = path.join(sharedHash, 'node_modules', ...PACKAGE_NAME.split('/'));
    const sharedBinDir = path.join(sharedHash, 'node_modules', '.bin');
    fs.mkdirSync(sharedPkg, { recursive: true });
    fs.mkdirSync(sharedBinDir, { recursive: true });
    fs.writeFileSync(path.join(sharedPkg, 'cli.js'), '#!/usr/bin/env node\n');
    fs.symlinkSync(
      path.join(sharedPkg, 'cli.js'),
      path.join(sharedBinDir, 'mcp-nginx-proxy-manager')
    );
    fs.writeFileSync(
      path.join(sharedHash, 'package.json'),
      JSON.stringify({ dependencies: { [PACKAGE_NAME]: '^1.0.0', other: '^1.0.0' } })
    );

    const corruptHash = path.join(npxRoot, 'hash-corrupt');
    const corruptPkg = path.join(corruptHash, 'node_modules', ...PACKAGE_NAME.split('/'));
    fs.mkdirSync(corruptPkg, { recursive: true });
    fs.writeFileSync(path.join(corruptHash, 'package.json'), '{bad-json');
    const noDepsHash = path.join(npxRoot, 'hash-nodeps');
    fs.mkdirSync(path.join(noDepsHash, 'node_modules', ...PACKAGE_NAME.split('/')), {
      recursive: true,
    });
    fs.writeFileSync(path.join(noDepsHash, 'package.json'), JSON.stringify({ name: 'x' }));
    const devDepsHash = path.join(npxRoot, 'hash-devdeps');
    fs.mkdirSync(path.join(devDepsHash, 'node_modules', ...PACKAGE_NAME.split('/')), {
      recursive: true,
    });
    fs.writeFileSync(
      path.join(devDepsHash, 'package.json'),
      JSON.stringify({
        dependencies: { [PACKAGE_NAME]: '^1.0.0' },
        devDependencies: { a: '1.0.0' },
      })
    );
    fs.mkdirSync(path.join(npxRoot, 'hash-empty'), { recursive: true });
    fs.writeFileSync(path.join(npxRoot, 'not-a-dir.txt'), 'skip');

    // Dry-run JSON preserves files
    const skillDir = path.join(home, 'skills');
    const dryIo = createIo({
      env: { npm_config_cache: customCache },
      deps: {
        homeDir: home,
        currentVersion: '1.0.0',
        npmDnsLookupFn: PUBLIC_DNS,
        npmFetchFn: async () => new Response(JSON.stringify({ version: '1.3.0' }), { status: 200 }),
      },
    });
    expect(
      await runCliAsync(['upgrade', '--dry-run', `--dir=${skillDir}`, '--json'], dryIo.io)
    ).toBe(EXIT_OK);
    const dryReport = JSON.parse(dryIo.out.join('\n')) as Record<string, unknown>;
    expect(dryReport.dry_run).toBe(true);
    expect(dryReport.update_available).toBe(true);
    expect(dryReport.latest_version).toBe('1.3.0');
    expect((dryReport.targeted_paths as string[]).length).toBe(6);
    expect((dryReport.removed_paths as string[]).length).toBe(0);
    expect(dryReport.skills_synced).toBe(false);
    expect(fs.existsSync(exclHash)).toBe(true);

    // REQ-030: Real apply with --dir + --json emits PURE parseable JSON on stdout (no prose mixed in!)
    const applyJsonIo = createIo({
      env: { NPM_CONFIG_CACHE: customCache, NPM_OFFLINE: 'true' },
      deps: { homeDir: home, currentVersion: '1.0.0' },
    });
    expect(await runCliAsync(['upgrade', '--dir', skillDir, '--json'], applyJsonIo.io)).toBe(
      EXIT_OK
    );
    const applyJson = JSON.parse(applyJsonIo.out.join('\n')) as Record<string, unknown>;
    expect(applyJson.skills_synced).toBe(true);
    expect(fs.existsSync(exclHash)).toBe(false);
    expect(fs.existsSync(sharedPkg)).toBe(false);
    expect(fs.existsSync(path.join(sharedBinDir, 'mcp-nginx-proxy-manager'))).toBe(false);
    expect(fs.existsSync(sharedHash)).toBe(true);
    expect(fs.existsSync(corruptPkg)).toBe(false);
    expect(fs.existsSync(path.join(skillDir, 'SKILL.md'))).toBe(true);

    // Human prose apply output
    const proseIo = createIo({
      env: { NPM_CONFIG_CACHE: customCache, NPM_OFFLINE: 'true' },
      deps: { homeDir: home, currentVersion: '1.0.0' },
    });
    expect(await runCliAsync(['upgrade', '--dir', skillDir], proseIo.io)).toBe(EXIT_OK);
    expect(proseIo.out.join('\n')).toContain('APPLIED');
    expect(proseIo.out.join('\n')).toContain('skipped_offline');

    // Empty cache + cache-only + offline + help + invalid flags
    expect(findStaleNpxCacheTargets(path.join(home, 'missing'))).toEqual([]);
    const cacheOnlyIo = createIo({ env: { NPM_OFFLINE: '1' }, deps: { homeDir: home } });
    expect(
      await runCliAsync(['upgrade', '--cache-only', '--offline', '--json'], cacheOnlyIo.io)
    ).toBe(EXIT_OK);
    expect(JSON.parse(cacheOnlyIo.out.join('\n')).cache_only).toBe(true);

    const helpIo = createIo();
    expect(await runCliAsync(['upgrade', '--help'], helpIo.io)).toBe(EXIT_OK);
    expect(helpIo.out.join('\n')).toContain('--cache-only');
    expect(await runCliAsync(['upgrade', '-h'], createIo().io)).toBe(EXIT_OK);

    expect(await runCliAsync(['upgrade', '--unknown'], createIo().io)).toBe(EXIT_CONFIG);
    expect(await runCliAsync(['upgrade', '--dir'], createIo().io)).toBe(EXIT_CONFIG);
    expect(await runCliAsync(['upgrade', '--dir='], createIo().io)).toBe(EXIT_CONFIG);

    // Invalid NPM_OFFLINE=bogus fails closed with exit 2 (zero network egress)
    let bogusFetched = false;
    const bogusOfflineIo = createIo({
      env: { NPM_OFFLINE: 'bogus' },
      deps: {
        homeDir: home,
        npmFetchFn: async () => {
          bogusFetched = true;
          return new Response('{}', { status: 200 });
        },
      },
    });
    expect(await runCliAsync(['upgrade'], bogusOfflineIo.io)).toBe(EXIT_CONFIG);
    expect(bogusFetched).toBe(false);
    expect(bogusOfflineIo.err.join('\n')).toContain('Invalid boolean');

    // Empty npm_config_cache='' falls back to NPM_CONFIG_CACHE
    const fallbackCache = path.join(home, 'fallback-npm-cache');
    const fbPkg = path.join(
      fallbackCache,
      '_npx',
      'hash-fb',
      'node_modules',
      ...PACKAGE_NAME.split('/')
    );
    fs.mkdirSync(fbPkg, { recursive: true });
    const emptyLowerCacheIo = createIo({
      env: { npm_config_cache: '  ', NPM_CONFIG_CACHE: fallbackCache, NPM_OFFLINE: 'true' },
      deps: { homeDir: home, currentVersion: '1.0.0' },
    });
    expect(await runCliAsync(['upgrade', '--dry-run', '--json'], emptyLowerCacheIo.io)).toBe(
      EXIT_OK
    );
    const fbReport = JSON.parse(emptyLowerCacheIo.out.join('\n')) as {
      targeted_paths: string[];
    };
    expect(fbReport.targeted_paths).toContain(fbPkg);
  });

  it('REQ-029 & REQ-037 blocks symlinked npxRoot and symlink traversal inside _npx cache fail-closed', async () => {
    const home = makeTempDir('mcp-npm-sym-');
    const npxRoot = path.join(home, '.npm', '_npx');
    const outsideDir = path.join(home, 'outside-victim');
    fs.mkdirSync(outsideDir, { recursive: true });
    const hashDir = path.join(npxRoot, 'hash-sym');
    const scopeDir = path.join(hashDir, 'node_modules', '@sinfallas');
    fs.mkdirSync(scopeDir, { recursive: true });
    fs.symlinkSync(outsideDir, path.join(scopeDir, 'mcp-nginx-proxy-manager'));

    const symIo = createIo({ env: { NPM_OFFLINE: 'true' }, deps: { homeDir: home } });
    expect(await runCliAsync(['upgrade', '--offline'], symIo.io)).toBe(EXIT_SECURITY);
    expect(symIo.err.join('\n')).toContain('SYMLINK_BLOCKED');
    expect(fs.existsSync(outsideDir)).toBe(true);

    // REQ-037: Symlinked npxRoot AND symlinked parent (.npm) are blocked fail-closed
    const symHome = makeTempDir('mcp-npm-symroot-');
    fs.mkdirSync(path.join(symHome, '.npm'), { recursive: true });
    fs.symlinkSync(outsideDir, path.join(symHome, '.npm', '_npx'));
    const symRootIo = createIo({ env: { NPM_OFFLINE: 'true' }, deps: { homeDir: symHome } });
    expect(await runCliAsync(['upgrade', '--offline'], symRootIo.io)).toBe(EXIT_SECURITY);
    expect(symRootIo.err.join('\n')).toContain('SYMLINK_BLOCKED');

    const symParentHome = makeTempDir('mcp-npm-symparent-');
    fs.symlinkSync(outsideDir, path.join(symParentHome, '.npm'));
    const symParentIo = createIo({
      env: { NPM_OFFLINE: 'true' },
      deps: { homeDir: symParentHome },
    });
    expect(await runCliAsync(['upgrade', '--offline'], symParentIo.io)).toBe(EXIT_SECURITY);
    expect(symParentIo.err.join('\n')).toContain('SYMLINK_BLOCKED');

    // Deep ancestor symlink in NPM_CONFIG_CACHE (tmp/symlink_dir/sub) is blocked fail-closed
    const ancestorBase = makeTempDir('mcp-npm-anc-');
    const symAncestor = path.join(ancestorBase, 'symlink_dir');
    fs.symlinkSync(outsideDir, symAncestor);
    const ancIo = createIo({
      env: { NPM_OFFLINE: 'true', NPM_CONFIG_CACHE: path.join(symAncestor, 'sub') },
      deps: { homeDir: ancestorBase },
    });
    expect(await runCliAsync(['upgrade', '--offline'], ancIo.io)).toBe(EXIT_SECURITY);
    expect(ancIo.err.join('\n')).toContain('SYMLINK_BLOCKED');

    // Dangling npxRoot symlink is detected by lstatSync and blocked fail-closed
    const danglingHome = makeTempDir('mcp-npm-dangroot-');
    fs.mkdirSync(path.join(danglingHome, '.npm'), { recursive: true });
    fs.symlinkSync(
      path.join(danglingHome, 'missing-target'),
      path.join(danglingHome, '.npm', '_npx')
    );
    const danglingIo = createIo({
      env: { NPM_OFFLINE: 'true' },
      deps: { homeDir: danglingHome },
    });
    expect(await runCliAsync(['upgrade', '--offline'], danglingIo.io)).toBe(EXIT_SECURITY);
    expect(danglingIo.err.join('\n')).toContain('SYMLINK_BLOCKED');

    // Broken/dangling .bin/mcp-nginx-proxy-manager symlink in shared hash dir is still pruned
    const brokenBinHome = makeTempDir('mcp-npm-brokenbin-');
    const brokenNpxRoot = path.join(brokenBinHome, '.npm', '_npx');
    const brokenHash = path.join(brokenNpxRoot, 'hash-broken-bin');
    const brokenPkg = path.join(brokenHash, 'node_modules', ...PACKAGE_NAME.split('/'));
    const brokenBinDir = path.join(brokenHash, 'node_modules', '.bin');
    fs.mkdirSync(brokenPkg, { recursive: true });
    fs.mkdirSync(brokenBinDir, { recursive: true });
    fs.writeFileSync(
      path.join(brokenHash, 'package.json'),
      JSON.stringify({ dependencies: { [PACKAGE_NAME]: '^1.0.0', other: '^1.0.0' } })
    );
    const brokenBinPath = path.join(brokenBinDir, 'mcp-nginx-proxy-manager');
    fs.symlinkSync(path.join(brokenPkg, 'deleted-cli.js'), brokenBinPath);
    const brokenBinIo = createIo({
      env: { NPM_OFFLINE: 'true' },
      deps: { homeDir: brokenBinHome },
    });
    expect(await runCliAsync(['upgrade', '--offline', '--json'], brokenBinIo.io)).toBe(EXIT_OK);
    const brokenReport = JSON.parse(brokenBinIo.out.join('\n')) as {
      targeted_paths: string[];
      removed_paths: string[];
    };
    expect(brokenReport.targeted_paths).toContain(brokenBinPath);
    expect(brokenReport.removed_paths).toContain(brokenBinPath);
    expect(() => fs.lstatSync(brokenBinPath)).toThrow();

    // Non-ENOENT lstat error (ENOTDIR when cache path is a regular file) propagates fail-closed
    const fileAsCache = path.join(danglingHome, 'not-a-dir-cache');
    fs.writeFileSync(fileAsCache, 'plain-file');
    const enotdirIo = createIo({
      env: { NPM_OFFLINE: 'true', NPM_CONFIG_CACHE: fileAsCache },
      deps: { homeDir: danglingHome },
    });
    expect(await runCliAsync(['upgrade', '--offline'], enotdirIo.io)).toBe(1);

    // Direct runUpgradeCommandAsync error fallback + boundary escape + unavailable registry
    const directOut: string[] = [];
    const directErr: string[] = [];
    const directCode = await runUpgradeCommandAsync(
      ['--bad'],
      { stdout: (l) => directOut.push(l), stderr: (l) => directErr.push(l), env: {} },
      { homeDir: home }
    );
    expect(directCode).toBe(EXIT_CONFIG);
    expect(() => assertSafePruneTarget(npxRoot, home)).toThrow(/PATH_ESCAPE|outside boundary/);
    expect(() => assertSafePruneTarget(npxRoot, npxRoot)).toThrow(/PATH_ESCAPE|outside boundary/);

    const errRegOut: string[] = [];
    expect(
      await runUpgradeCommandAsync(
        ['--dry-run', '--json'],
        { stdout: (l) => errRegOut.push(l), stderr: () => undefined, env: {} },
        {
          homeDir: path.join(home, 'no-cache'),
          npmDnsLookupFn: PRIVATE_DNS,
          npmFetchFn: async () => new Response('{}', { status: 200 }),
        }
      )
    ).toBe(EXIT_OK);
    expect(JSON.parse(errRegOut[0]!).latest_version).toBe('unavailable');
  });
});
