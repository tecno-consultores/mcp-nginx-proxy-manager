// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { EXIT_SECURITY, NpmSecurityError } from '../../src/security/errors.js';
import { assertSecureFile, readSecureTextFile } from '../../src/security/fileGuard.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-npm-fg-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('REQ-002: Secure File Guard (0600 & Anti-Symlink)', () => {
  it('REQ-002 reads a valid 0600 regular file', () => {
    const dir = makeTempDir();
    const target = path.join(dir, 'secret.yaml');
    fs.writeFileSync(target, 'hello: world\n', { mode: 0o600 });
    fs.chmodSync(target, 0o600);
    expect(readSecureTextFile(target)).toBe('hello: world\n');
  });

  it('REQ-002 rejects missing files, directories, symlinks, wide perms, and oversized files with exit code 6', () => {
    const expectSecCode = (fn: () => unknown, code: string, msgRe: RegExp) => {
      try {
        fn();
        expect.unreachable(`expected ${code}`);
      } catch (err) {
        expect(err).toBeInstanceOf(NpmSecurityError);
        const sec = err as NpmSecurityError;
        expect(sec.code).toBe(code);
        expect(sec.exitCode).toBe(EXIT_SECURITY);
        expect(sec.message).toMatch(msgRe);
      }
    };

    const dir = makeTempDir();
    const missing = path.join(dir, 'nope.yaml');
    expectSecCode(() => assertSecureFile(missing), 'FILE_NOT_FOUND', /does not exist/);
    expectSecCode(() => assertSecureFile(dir), 'NOT_A_FILE', /not a regular file/);

    const real = path.join(dir, 'real.yaml');
    fs.writeFileSync(real, 'x', { mode: 0o600 });
    const link = path.join(dir, 'link.yaml');
    fs.symlinkSync(real, link);
    expectSecCode(() => assertSecureFile(link), 'SYMLINK_BLOCKED', /Refusing symlink/);

    const wide = path.join(dir, 'wide.yaml');
    fs.writeFileSync(wide, 'x', { mode: 0o640 });
    fs.chmodSync(wide, 0o640);
    expectSecCode(() => assertSecureFile(wide), 'INSECURE_FILE_MODE', /0640.*0600/);

    const big = path.join(dir, 'big.yaml');
    fs.writeFileSync(big, 'abcdef', { mode: 0o600 });
    // Exact boundary size === maxBytes passes; size === maxBytes + 1 rejected with FILE_TOO_LARGE
    expect(assertSecureFile(big, 6)).toBe(path.resolve(big));
    expectSecCode(() => assertSecureFile(big, 5), 'FILE_TOO_LARGE', /maximum size/);

    // Parent directory symlink escape
    const realSub = path.join(dir, 'realsub');
    fs.mkdirSync(realSub);
    const inner = path.join(realSub, 'inv.yaml');
    fs.writeFileSync(inner, 'ok', { mode: 0o600 });
    const linkDir = path.join(dir, 'linksub');
    fs.symlinkSync(realSub, linkDir);
    expectSecCode(
      () => assertSecureFile(path.join(linkDir, 'inv.yaml')),
      'SYMLINK_BLOCKED',
      /Parent directory contains a symlink/
    );
  });
});
