// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  CLI_SUBCOMMANDS,
  attachGracefulShutdown,
  isInvokedDirectly,
  runCliAsync,
  type CliIo,
} from '../../src/cli.js';
import {
  EXIT_CONFIG,
  EXIT_NETWORK,
  EXIT_OK,
  EXIT_RUNTIME,
  EXIT_SECURITY,
} from '../../src/security/errors.js';
import { FakeNpmServer } from '../fakeNpmServer.js';

const tempDirs: string[] = [];
const PUBLIC_DNS = async () => [{ address: '104.21.10.5' }];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-npm-cli-'));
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

describe('REQ-024 & REQ-030: Complete 9-Subcommand Async CLI Lifecycle, --from-snapshot & QA-CLI-TTY-01', () => {
  it('REQ-024 exposes all 9 subcommands, enforces secret-flag block (exit 6) and TTY anti-hang', async () => {
    expect(CLI_SUBCOMMANDS).toHaveLength(9);

    const tty = createIo({ isTTY: true });
    expect(await runCliAsync([], tty.io)).toBe(EXIT_OK);
    expect(tty.out.join('\n')).toContain('export-compliance');

    const nonTty = createIo({ isTTY: false });
    expect(await runCliAsync([], nonTty.io)).toBe(EXIT_CONFIG);

    const secret = createIo();
    expect(await runCliAsync(['serve', '--password=leak'], secret.io)).toBe(EXIT_SECURITY);
    expect(await runCliAsync(['serve', '--token', 'leak'], secret.io)).toBe(EXIT_SECURITY);

    const ver = createIo();
    expect(await runCliAsync(['--version'], ver.io)).toBe(EXIT_OK);
    expect(await runCliAsync(['--help'], ver.io)).toBe(EXIT_OK);
    expect(await runCliAsync(['unknown-cmd'], ver.io)).toBe(EXIT_CONFIG);
  });

  it('REQ-024 runs init-inventory, install-skill, mcp-config, upgrade, uninstall, and completion', async () => {
    const dir = makeTempDir();
    const invPath = path.join(dir, 'sub', 'fleet.yaml');
    const io1 = createIo();
    expect(await runCliAsync(['init-inventory'], io1.io)).toBe(EXIT_OK);
    expect(await runCliAsync(['init-inventory', '--output', invPath], io1.io)).toBe(EXIT_OK);
    expect(fs.statSync(invPath).mode & 0o777).toBe(0o600);
    // Existing inventory without --force fails closed; with --force overwrites; --output= syntax & missing values
    expect(await runCliAsync(['init-inventory', `--output=${invPath}`], createIo().io)).toBe(
      EXIT_CONFIG
    );
    expect(
      await runCliAsync(['init-inventory', `--output=${invPath}`, '--force'], createIo().io)
    ).toBe(EXIT_OK);
    expect(await runCliAsync(['init-inventory', '--output='], createIo().io)).toBe(EXIT_CONFIG);
    expect(await runCliAsync(['init-inventory', '--output', '--force'], createIo().io)).toBe(
      EXIT_CONFIG
    );

    const skillDir = path.join(dir, 'skills');
    expect(await runCliAsync(['install-skill'], io1.io)).toBe(EXIT_OK);
    expect(await runCliAsync(['install-skill', '--dir', skillDir], io1.io)).toBe(EXIT_OK);
    expect(fs.statSync(path.join(skillDir, 'SKILL.md')).mode & 0o777).toBe(0o600);

    expect(await runCliAsync(['mcp-config'], io1.io)).toBe(EXIT_OK);
    expect(await runCliAsync(['print-config'], io1.io)).toBe(EXIT_OK);
    expect(await runCliAsync(['upgrade', '--offline'], io1.io)).toBe(EXIT_OK);
    expect(await runCliAsync(['uninstall'], io1.io)).toBe(EXIT_OK);

    for (const sh of ['bash', 'zsh', 'fish']) {
      const shIo = createIo();
      expect(await runCliAsync(['completion', sh], shIo.io)).toBe(EXIT_OK);
      expect(shIo.out.join('\n')).toContain('export-compliance');
    }
    const defaultComp = createIo();
    expect(await runCliAsync(['completion'], defaultComp.io)).toBe(EXIT_OK);
    const badShell = createIo();
    expect(await runCliAsync(['completion', 'powershell'], badShell.io)).toBe(EXIT_CONFIG);
  });

  it('REQ-024 runs doctor (offline, live reachable, live degraded) with docs_reachable reporting', async () => {
    const fake = new FakeNpmServer();

    const offIo = createIo();
    expect(await runCliAsync(['doctor'], offIo.io)).toBe(EXIT_OK);
    expect(JSON.parse(offIo.out[0]!).docs_reachable).toBe('skipped_not_live');

    const liveOkIo = createIo({
      deps: {
        clientDeps: { fetchFn: fake.createFetch() },
        docsDnsLookupFn: PUBLIC_DNS,
        docsFetchFn: async () => new Response('<urlset></urlset>', { status: 200 }),
      },
    });
    expect(await runCliAsync(['doctor', '--live'], liveOkIo.io)).toBe(EXIT_OK);
    const liveOkJson = JSON.parse(liveOkIo.out[0]!) as Record<string, unknown>;
    expect(liveOkJson.docs_reachable).toBe(true);
    expect(liveOkJson.status).toBe('ok');

    const liveFailIo = createIo({
      deps: {
        clientDeps: {
          fetchFn: async () => {
            throw new Error('ECONNREFUSED');
          },
        },
        docsDnsLookupFn: PUBLIC_DNS,
        docsFetchFn: async () => {
          throw new Error('DNS failed');
        },
      },
    });
    expect(await runCliAsync(['doctor', '--live'], liveFailIo.io)).toBe(EXIT_NETWORK);
    const liveFailJson = JSON.parse(liveFailIo.out[0]!) as Record<string, unknown>;
    expect(liveFailJson.docs_reachable).toBe(false);
    expect(liveFailJson.status).toBe('degraded');

    const liveOfflineIo = createIo({ deps: { clientDeps: { fetchFn: fake.createFetch() } } });
    expect(await runCliAsync(['doctor', '--live', '--offline'], liveOfflineIo.io)).toBe(EXIT_OK);
    expect(JSON.parse(liveOfflineIo.out[0]!).docs_reachable).toBe('skipped_offline');
  });

  it('REQ-024 & REQ-037 runs export-compliance (--from-snapshot & live) and serve (--check, --stdio, --http)', async () => {
    const dir = makeTempDir();
    const fake = new FakeNpmServer();

    const missingOut = createIo();
    expect(await runCliAsync(['export-compliance'], missingOut.io)).toBe(EXIT_CONFIG);

    // REQ-037: --from-snapshot audits a real saved 0600 JSON snapshot offline
    const snapPath = path.join(dir, 'snapshot.json');
    fs.writeFileSync(
      snapPath,
      JSON.stringify({
        version: { major: 2, minor: 17, revision: 1 },
        proxyHosts: [{ id: 1, enabled: true, certificate_id: 0, ssl_forced: false }],
        accessLists: [{ id: 1, clients: [{ address: 'all', directive: 'allow' }] }],
      }),
      { mode: 0o600 }
    );
    const snapExp = createIo({ deps: { nowMs: () => Date.parse('2026-12-22T00:00:00.000Z') } });
    expect(
      await runCliAsync(
        [
          'export-compliance',
          '--output-dir',
          dir,
          '--from-snapshot',
          snapPath,
          '--instance',
          'lab',
        ],
        snapExp.io
      )
    ).toBe(EXIT_OK);
    const snapResult = JSON.parse(snapExp.out[0]!) as { findingCount: number; sarifPath: string };
    expect(snapResult.findingCount).toBeGreaterThanOrEqual(2);
    expect(fs.existsSync(snapResult.sarifPath)).toBe(true);

    // Invalid JSON snapshot fails closed with EXIT_SECURITY
    const badJsonSnap = path.join(dir, 'bad.json');
    fs.writeFileSync(badJsonSnap, '{not-json', { mode: 0o600 });
    expect(
      await runCliAsync(
        ['export-compliance', '--output-dir', dir, '--from-snapshot', badJsonSnap],
        createIo().io
      )
    ).toBe(EXIT_SECURITY);

    // Wide permissions (0644) snapshot fails closed with EXIT_SECURITY
    const wideSnap = path.join(dir, 'wide.json');
    fs.writeFileSync(wideSnap, '{}', { mode: 0o644 });
    fs.chmodSync(wideSnap, 0o644);
    expect(
      await runCliAsync(
        ['export-compliance', '--output-dir', dir, '--from-snapshot', wideSnap],
        createIo().io
      )
    ).toBe(EXIT_SECURITY);

    // Live compliance export
    const liveExp = createIo({
      deps: {
        clientDeps: { fetchFn: fake.createFetch() },
        nowMs: () => Date.parse('2026-12-22T00:00:00.000Z'),
      },
    });
    expect(await runCliAsync(['export-compliance', '--output-dir', dir], liveExp.io)).toBe(EXIT_OK);
    expect(
      await runCliAsync(
        ['export-compliance', '--output-dir', dir],
        createIo({ deps: { clientDeps: { fetchFn: fake.createFetch() } } }).io
      )
    ).toBe(EXIT_OK);

    const badInstExp = createIo({ deps: { clientDeps: { fetchFn: fake.createFetch() } } });
    expect(
      await runCliAsync(
        ['export-compliance', '--output-dir', dir, '--instance', 'ghost'],
        badInstExp.io
      )
    ).toBe(EXIT_CONFIG);

    // serve --check for stdio & http (fail-closed without auth or bad RBAC, pass with valid auth)
    expect(await runCliAsync(['serve', '--stdio', '--check'], createIo().io)).toBe(EXIT_OK);
    expect(await runCliAsync(['serve', '--http', '--check'], createIo().io)).toBe(EXIT_SECURITY);
    const badRbac = path.join(dir, 'corrupt-rbac.yaml');
    fs.writeFileSync(badRbac, 'tokens: []\n', { mode: 0o600 });
    const httpBadRbac = createIo({
      env: {
        NPM_URL: 'http://npm.protected.local:81',
        NPM_EMAIL: 'agent@example.com',
        NPM_PASSWORD: 'correct-secret',
        MCP_RBAC_TOKENS_FILE: badRbac,
      },
    });
    expect(await runCliAsync(['serve', '--http', '--check'], httpBadRbac.io)).toBe(EXIT_CONFIG);

    const httpCheckOk = createIo({
      env: {
        NPM_URL: 'http://npm.protected.local:81',
        NPM_EMAIL: 'agent@example.com',
        NPM_PASSWORD: 'correct-secret',
        MCP_HTTP_TOKEN: 't'.repeat(40),
      },
    });
    expect(await runCliAsync(['serve', '--http', '--check'], httpCheckOk.io)).toBe(EXIT_OK);

    // serve --http & --stdio invoke startRuntime cleanly
    let startedRuntimeMode = '';
    const httpStartIo = createIo({
      startRuntime: async (opts) => ({
        mode: opts.mode,
        host: opts.hostOverride ?? '127.0.0.1',
        port: opts.portOverride ?? 3000,
        close: async () => undefined,
      }),
      onRuntimeStarted: (r) => {
        startedRuntimeMode = r.mode;
      },
    });
    expect(
      await runCliAsync(
        ['serve', '--http', '--host', '127.0.0.1', '--port', '3009'],
        httpStartIo.io
      )
    ).toBe(EXIT_OK);
    expect(startedRuntimeMode).toBe('http');
    expect(httpStartIo.err.join('\n')).toContain('3009');
    expect(await runCliAsync(['serve', '--stdio'], httpStartIo.io)).toBe(EXIT_OK);
    expect(startedRuntimeMode).toBe('stdio');

    // Invalid --port flag fails closed
    expect(await runCliAsync(['serve', '--http', '--port', '99999'], httpStartIo.io)).toBe(
      EXIT_CONFIG
    );

    // isInvokedDirectly & attachGracefulShutdown coverage
    expect(isInvokedDirectly(import.meta.url, undefined)).toBe(false);
    expect(isInvokedDirectly(import.meta.url, path.join(dir, 'nonexistent.js'))).toBe(false);
    const doneCodes: number[] = [];
    let closeCalls = 0;
    const detachOk = attachGracefulShutdown(
      {
        mode: 'stdio',
        close: async () => {
          closeCalls += 1;
        },
      },
      (code) => doneCodes.push(code)
    );
    process.emit('SIGTERM', 'SIGTERM');
    process.emit('SIGINT', 'SIGINT');
    await new Promise((r) => setTimeout(r, 15));
    detachOk();
    expect(closeCalls).toBe(1);
    expect(doneCodes).toEqual([EXIT_OK]);

    const errCodes: number[] = [];
    const detachErr = attachGracefulShutdown(
      {
        mode: 'stdio',
        close: async () => {
          throw new Error('close failed');
        },
      },
      (code) => errCodes.push(code)
    );
    process.emit('SIGINT', 'SIGINT');
    await new Promise((r) => setTimeout(r, 15));
    detachErr();
    expect(errCodes).toEqual([EXIT_RUNTIME]);

    const boomIo = createIo({
      startRuntime: async () => {
        throw new Error('unexpected crash');
      },
    });
    expect(await runCliAsync(['serve', '--stdio'], boomIo.io)).toBe(EXIT_RUNTIME);
  });
});
