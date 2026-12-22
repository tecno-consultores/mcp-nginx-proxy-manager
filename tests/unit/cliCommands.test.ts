// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { CLI_SUBCOMMANDS, runCli, runCliAsync, type CliIo } from '../../src/cli.js';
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

describe('REQ-024: Complete 9-Subcommand CLI Lifecycle & QA-CLI-TTY-01', () => {
  it('REQ-024 exposes all 9 subcommands, enforces secret-flag block (exit 6) and TTY anti-hang', async () => {
    expect(CLI_SUBCOMMANDS).toHaveLength(9);

    const tty = createIo({ isTTY: true });
    expect(await runCliAsync([], tty.io)).toBe(EXIT_OK);
    expect(tty.out.join('\n')).toContain('export-compliance');

    const nonTty = createIo({ isTTY: false });
    expect(await runCliAsync([], nonTty.io)).toBe(EXIT_CONFIG);
    expect(runCli([], nonTty.io)).toBe(EXIT_CONFIG);

    const secret = createIo();
    expect(await runCliAsync(['serve', '--password=leak'], secret.io)).toBe(EXIT_SECURITY);
    expect(runCli(['serve', '--token', 'leak'], secret.io)).toBe(EXIT_SECURITY);

    const ver = createIo();
    expect(await runCliAsync(['--version'], ver.io)).toBe(EXIT_OK);
    expect(await runCliAsync(['--help'], ver.io)).toBe(EXIT_OK);
    expect(await runCliAsync(['unknown-cmd'], ver.io)).toBe(EXIT_CONFIG);
    expect(runCli(['unknown-cmd'], ver.io)).toBe(EXIT_CONFIG);
  });

  it('REQ-024 runs init-inventory, install-skill, mcp-config, upgrade, uninstall, and completion', async () => {
    const dir = makeTempDir();
    const invPath = path.join(dir, 'sub', 'fleet.yaml');
    const io1 = createIo();
    expect(await runCliAsync(['init-inventory'], io1.io)).toBe(EXIT_OK);
    expect(await runCliAsync(['init-inventory', '--output', invPath], io1.io)).toBe(EXIT_OK);
    expect(fs.statSync(invPath).mode & 0o777).toBe(0o600);

    const skillDir = path.join(dir, 'skills');
    expect(await runCliAsync(['install-skill'], io1.io)).toBe(EXIT_OK);
    expect(await runCliAsync(['install-skill', '--dir', skillDir], io1.io)).toBe(EXIT_OK);
    expect(fs.existsSync(path.join(skillDir, 'SKILL.md'))).toBe(true);

    expect(await runCliAsync(['mcp-config'], io1.io)).toBe(EXIT_OK);
    expect(await runCliAsync(['print-config'], io1.io)).toBe(EXIT_OK);
    expect(await runCliAsync(['upgrade'], io1.io)).toBe(EXIT_OK);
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
    expect(JSON.parse(offIo.out[0]!).docs_reachable).toBe('skipped_offline');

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

    // doctor --live --offline skips docs probe cleanly
    const liveOfflineIo = createIo({ deps: { clientDeps: { fetchFn: fake.createFetch() } } });
    expect(await runCliAsync(['doctor', '--live', '--offline'], liveOfflineIo.io)).toBe(EXIT_OK);
    expect(JSON.parse(liveOfflineIo.out[0]!).docs_reachable).toBe('skipped_offline');

    // Sync runCli doctor & serve --check fallbacks
    expect(runCli(['doctor'], createIo().io)).toBe(EXIT_OK);
    expect(runCli(['serve', '--check'], createIo().io)).toBe(EXIT_OK);
  });

  it('REQ-024 runs export-compliance (offline-baseline & live) and serve (--check, --stdio, --http)', async () => {
    const dir = makeTempDir();
    const fake = new FakeNpmServer();

    const missingOut = createIo();
    expect(await runCliAsync(['export-compliance'], missingOut.io)).toBe(EXIT_CONFIG);

    const offlineExp = createIo({ deps: { nowMs: () => Date.parse('2026-12-22T00:00:00.000Z') } });
    expect(
      await runCliAsync(
        ['export-compliance', '--output-dir', dir, '--offline-baseline'],
        offlineExp.io
      )
    ).toBe(EXIT_OK);
    expect(
      await runCliAsync(
        ['export-compliance', '--output-dir', dir, '--offline-baseline', '--instance', 'lab'],
        createIo().io
      )
    ).toBe(EXIT_OK);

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

    // serve --check for stdio & http (fail-closed without auth, pass with auth)
    expect(await runCliAsync(['serve', '--stdio', '--check'], createIo().io)).toBe(EXIT_OK);
    expect(await runCliAsync(['serve', '--http', '--check'], createIo().io)).toBe(EXIT_SECURITY);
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
    const httpStartIo = createIo({
      startRuntime: async (opts) => ({
        mode: opts.mode,
        host: opts.hostOverride ?? '127.0.0.1',
        port: opts.portOverride ?? 3000,
        close: async () => undefined,
      }),
    });
    expect(
      await runCliAsync(
        ['serve', '--http', '--host', '127.0.0.1', '--port', '3009'],
        httpStartIo.io
      )
    ).toBe(EXIT_OK);
    expect(httpStartIo.err.join('\n')).toContain('3009');
    expect(await runCliAsync(['serve', '--stdio'], httpStartIo.io)).toBe(EXIT_OK);

    // Unexpected runtime error returns EXIT_RUNTIME (1)
    const boomIo = createIo({
      startRuntime: async () => {
        throw new Error('unexpected crash');
      },
    });
    expect(await runCliAsync(['serve', '--stdio'], boomIo.io)).toBe(EXIT_RUNTIME);
  });
});
