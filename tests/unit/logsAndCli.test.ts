// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { formatHelpText, formatInventoryTemplate, runCli } from '../../src/cli.js';
import { NpmClient } from '../../src/client/npmClient.js';
import { DEFAULT_PROXY_DEFAULTS, type NpmInstanceConfig } from '../../src/config/inventory.js';
import {
  fetchAdaptiveLogSources,
  fetchAdaptiveLogTail,
  listLocalLogFiles,
  readLocalProxyHostLogs,
} from '../../src/logs/nginxLogReader.js';
import {
  EXIT_CONFIG,
  EXIT_OK,
  EXIT_SECURITY,
  NpmConfigError,
  NpmSecurityError,
  NpmValidationError,
} from '../../src/security/errors.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from '../../src/version.js';
import { FakeNpmServer } from '../fakeNpmServer.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-npm-logs-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

function inst(overrides: Partial<NpmInstanceConfig> = {}): NpmInstanceConfig {
  return {
    id: 'homelab',
    url: 'http://127.0.0.1:81',
    email: 'agent@example.com',
    password: 'correct-secret',
    timeoutMs: 5000,
    allowWrites: false,
    protectedDomains: ['127.0.0.1'],
    proxyDefaults: { ...DEFAULT_PROXY_DEFAULTS },
    ...overrides,
  };
}

describe('REQ-009: Adaptive Logs (Native v2.17+ REST & Bounded Local log_dir Fallback)', () => {
  it('REQ-009 uses native REST /api/logs/sources and /api/logs/tail on NPM >= 2.17', async () => {
    const fake = new FakeNpmServer({ version: { major: 2, minor: 17, revision: 1 } });
    const client = new NpmClient(inst(), { fetchFn: fake.createFetch() });
    const sources = (await fetchAdaptiveLogSources(client)) as Record<string, unknown>;
    expect(sources.source).toBe('native_rest');

    const tail = (await fetchAdaptiveLogTail(client, { type: 'system', lines: 50 })) as Record<
      string,
      unknown
    >;
    expect(tail.source).toBe('native_rest');
    expect(tail.lines).toEqual(['line for system']);
  });

  it('REQ-009 falls back to bounded streaming log_dir on NPM < 2.17 and enforces anti-symlink/size caps', async () => {
    const dir = makeTempDir();
    const accessFile = path.join(dir, 'proxy-host-1_access.log');
    fs.writeFileSync(accessFile, 'GET /health 200\nPOST /api/login 401\nGET /metrics 200\n');
    // Large >64KiB log to exercise chunked backward tail reader
    const bigLines =
      Array.from({ length: 2000 }, (_, i) => `2026-12-22 line-${i} ${'x'.repeat(40)}`).join('\n') +
      '\n';
    fs.writeFileSync(path.join(dir, 'proxy-host-2_error.log'), bigLines);
    fs.writeFileSync(path.join(dir, 'unrelated.txt'), 'ignore');

    const fakeLegacy = new FakeNpmServer({ version: { major: 2, minor: 12, revision: 6 } });
    const client = new NpmClient(inst({ logDir: dir }), { fetchFn: fakeLegacy.createFetch() });

    const sources = (await fetchAdaptiveLogSources(client)) as { source: string; files: unknown[] };
    expect(sources.source).toBe('local_log_dir');
    expect(sources.files).toHaveLength(2);

    const tail = (await fetchAdaptiveLogTail(client, {
      type: 'host',
      host_type: 'proxy',
      host_id: 1,
      channel: 'access',
      search: 'login',
    })) as { lines: string[] };
    expect(tail.lines).toEqual(['POST /api/login 401']);

    const chunkedTail = readLocalProxyHostLogs({
      logDir: dir,
      hostId: 2,
      channel: 'error',
      lines: 3,
    });
    expect(chunkedTail.returned_lines).toBe(3);
    expect(chunkedTail.lines[2]).toContain('line-1999');

    // Unsupported legacy query
    await expect(fetchAdaptiveLogTail(client, { type: 'system' })).rejects.toThrow(
      NpmValidationError
    );

    // Symlink blocked & skipped in list + oversized cap
    fs.symlinkSync(accessFile, path.join(dir, 'proxy-host-3_access.log'));
    expect(listLocalLogFiles(dir)).toHaveLength(2);
    expect(() => readLocalProxyHostLogs({ logDir: dir, hostId: 3, channel: 'access' })).toThrow(
      NpmSecurityError
    );
    expect(() =>
      readLocalProxyHostLogs({ logDir: dir, hostId: 1, channel: 'access', maxBytes: 5 })
    ).toThrow(NpmValidationError);

    // Missing file & missing logDir
    expect(() => readLocalProxyHostLogs({ logDir: dir, hostId: 99, channel: 'access' })).toThrow(
      NpmConfigError
    );
    expect(() => listLocalLogFiles(undefined)).toThrow(NpmConfigError);
    expect(() => listLocalLogFiles(path.join(dir, 'missing'))).toThrow(NpmConfigError);
  });
});

describe('REQ-010: CLI Anti-Hang (QA-CLI-TTY-01) & Secret Flag Guard', () => {
  function invoke(args: string[], isTTY: boolean, env: Record<string, string | undefined> = {}) {
    const out: string[] = [];
    const err: string[] = [];
    const code = runCli(args, {
      stdout: (l) => out.push(l),
      stderr: (l) => err.push(l),
      isTTY,
      env,
    });
    return { code, out: out.join('\n'), err: err.join('\n') };
  }

  it('REQ-010 prints help and exits 0 on bare interactive TTY (QA-CLI-TTY-01)', () => {
    const res = invoke([], true);
    expect(res.code).toBe(EXIT_OK);
    expect(res.out).toContain(PACKAGE_NAME);
    expect(formatHelpText()).toContain(PACKAGE_VERSION);
    expect(formatInventoryTemplate()).toContain('password_env');
  });

  it('REQ-010 handles non-TTY bare call, --version, --help, init-inventory, doctor, serve --check, and secret flags', () => {
    expect(invoke([], false).code).toBe(EXIT_CONFIG);
    expect(invoke(['--version'], false).out).toBe(PACKAGE_VERSION);
    expect(invoke(['--help'], false).code).toBe(EXIT_OK);
    expect(invoke(['init-inventory'], false).out).toContain('instances:');
    expect(invoke(['unknown-cmd'], false).code).toBe(EXIT_CONFIG);

    const docOk = invoke(['doctor'], false, {
      NPM_URL: 'http://127.0.0.1:81',
      NPM_EMAIL: 'agent@example.com',
      NPM_PASSWORD: 'pw',
    });
    expect(docOk.code).toBe(EXIT_OK);
    expect(JSON.parse(docOk.out).status).toBe('ok');

    const checkOk = invoke(['serve', '--check'], false, {
      NPM_URL: 'http://127.0.0.1:81',
      NPM_EMAIL: 'agent@example.com',
      NPM_PASSWORD: 'pw',
    });
    expect(checkOk.code).toBe(EXIT_OK);

    // Cleartext secret CLI flags fail closed with exit code 6
    for (const flag of ['--password=abc', '--secret', '--token=xyz', '--totp-secret=123']) {
      const blocked = invoke(['doctor', flag], false);
      expect(blocked.code).toBe(EXIT_SECURITY);
      expect(blocked.err).toContain('CLI_SECRET_FLAG_FORBIDDEN');
    }

    // Config error maps to exit code 2; unexpected error maps to exit code 1
    expect(invoke(['doctor'], false, {}).code).toBe(EXIT_CONFIG);
    const runtimeErr = runCli(['--version'], {
      stdout: () => {
        throw new Error('boom');
      },
      stderr: () => undefined,
      isTTY: false,
      env: {},
    });
    expect(runtimeErr).toBe(1);
    const nonErr = runCli(['--version'], {
      stdout: () => {
        // eslint-disable-next-line @typescript-eslint/only-throw-error
        throw 'boom-str';
      },
      stderr: () => undefined,
      isTTY: false,
      env: {},
    });
    expect(nonErr).toBe(1);
  });
});
