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
    const dir = makeTempDir();
    const missing = path.join(dir, 'nope.yaml');
    expect(() => assertSecureFile(missing)).toThrow(NpmSecurityError);

    expect(() => assertSecureFile(dir)).toThrow(NpmSecurityError);

    const real = path.join(dir, 'real.yaml');
    fs.writeFileSync(real, 'x', { mode: 0o600 });
    const link = path.join(dir, 'link.yaml');
    fs.symlinkSync(real, link);
    try {
      assertSecureFile(link);
      expect.unreachable('symlink must fail');
    } catch (err) {
      expect(err).toBeInstanceOf(NpmSecurityError);
      expect((err as NpmSecurityError).code).toBe('SYMLINK_BLOCKED');
      expect((err as NpmSecurityError).exitCode).toBe(EXIT_SECURITY);
    }

    const wide = path.join(dir, 'wide.yaml');
    fs.writeFileSync(wide, 'x', { mode: 0o640 });
    fs.chmodSync(wide, 0o640);
    expect(() => assertSecureFile(wide)).toThrow(/0600/);

    const big = path.join(dir, 'big.yaml');
    fs.writeFileSync(big, 'abcdef', { mode: 0o600 });
    expect(() => assertSecureFile(big, 3)).toThrow(/maximum size/);

    // Parent directory symlink escape
    const realSub = path.join(dir, 'realsub');
    fs.mkdirSync(realSub);
    const inner = path.join(realSub, 'inv.yaml');
    fs.writeFileSync(inner, 'ok', { mode: 0o600 });
    const linkDir = path.join(dir, 'linksub');
    fs.symlinkSync(realSub, linkDir);
    expect(() => assertSecureFile(path.join(linkDir, 'inv.yaml'))).toThrow(/symlink/);
  });
});
