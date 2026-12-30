// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { EXIT_SECURITY, NpmSecurityError } from '../../src/security/errors.js';
import {
  assertSecureFile,
  readSecureTextFile,
  resolveConfinedOutputPath,
  writeAtomicFile0600,
} from '../../src/security/fileGuard.js';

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

describe('REQ-002, REQ-034 & REQ-037: Secure File Guard (0600, Anti-Symlink, NPM_OUTPUT_DIR Confinement & Atomic Writes)', () => {
  it('REQ-002 reads a valid 0600 regular file', () => {
    const dir = makeTempDir();
    const target = path.join(dir, 'secret.yaml');
    fs.writeFileSync(target, 'hello: world\n', { mode: 0o600 });
    fs.chmodSync(target, 0o600);
    expect(readSecureTextFile(target)).toBe('hello: world\n');
  });

  it('REQ-002 & REQ-037 rejects missing files, directories, symlinks, wide perms, and oversized files with exit code 6', () => {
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
    expectSecCode(() => readSecureTextFile(missing), 'FILE_NOT_FOUND', /does not exist/);
    expectSecCode(() => assertSecureFile(dir), 'NOT_A_FILE', /not a regular file/);
    expectSecCode(() => readSecureTextFile(dir), 'NOT_A_FILE', /not a regular file/);

    const real = path.join(dir, 'real.yaml');
    fs.writeFileSync(real, 'x', { mode: 0o600 });
    const link = path.join(dir, 'link.yaml');
    fs.symlinkSync(real, link);
    expectSecCode(() => assertSecureFile(link), 'SYMLINK_BLOCKED', /Refusing symlink/);
    expectSecCode(() => readSecureTextFile(link), 'SYMLINK_BLOCKED', /Refusing symlink/);

    const wide = path.join(dir, 'wide.yaml');
    fs.writeFileSync(wide, 'x', { mode: 0o640 });
    fs.chmodSync(wide, 0o640);
    expectSecCode(() => assertSecureFile(wide), 'INSECURE_FILE_MODE', /0640.*0600/);
    expectSecCode(() => readSecureTextFile(wide), 'INSECURE_FILE_MODE', /0640.*0600/);

    const big = path.join(dir, 'big.yaml');
    fs.writeFileSync(big, 'abcdef', { mode: 0o600 });
    expect(assertSecureFile(big, 6)).toBe(path.resolve(big));
    expectSecCode(() => assertSecureFile(big, 5), 'FILE_TOO_LARGE', /maximum size/);
    expectSecCode(() => readSecureTextFile(big, 5), 'FILE_TOO_LARGE', /maximum size/);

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

    // Missing parent directory maps ENOENT cleanly to NpmSecurityError('FILE_NOT_FOUND')
    const missingParentTarget = path.join(dir, 'no-such-parent', 'secret.yaml');
    expectSecCode(
      () => assertSecureFile(missingParentTarget),
      'FILE_NOT_FOUND',
      /parent directory not found/i
    );
    expectSecCode(
      () => readSecureTextFile(missingParentTarget),
      'FILE_NOT_FOUND',
      /parent directory not found/i
    );
    // Non-ENOENT parent error (ENOTDIR through regular file) propagates cleanly
    expect(() => readSecureTextFile(path.join(real, 'nested', 'secret.yaml'))).toThrow();

    // Real POSIX FIFO (named pipe) with 0600 fails closed immediately without blocking (O_NONBLOCK)
    const fifoPath = path.join(dir, 'named.fifo');
    execFileSync('mkfifo', [fifoPath]);
    fs.chmodSync(fifoPath, 0o600);
    expectSecCode(() => assertSecureFile(fifoPath), 'NOT_A_FILE', /not a regular file/);
    expectSecCode(() => readSecureTextFile(fifoPath), 'NOT_A_FILE', /not a regular file/);
  });

  it('REQ-034 confines paths strictly inside NPM_OUTPUT_DIR and writes atomic 0600 files/buffers with O_NOFOLLOW', () => {
    const root = makeTempDir();
    const outDir = path.join(root, 'output');
    const outsideFile = path.join(root, 'outside.json');

    // Missing NPM_OUTPUT_DIR fails closed
    expect(() =>
      resolveConfinedOutputPath({ outputDir: undefined, requestedPath: 'a.json' })
    ).toThrow(/NPM_OUTPUT_DIR/);
    expect(() => resolveConfinedOutputPath({ outputDir: '   ', requestedPath: 'a.json' })).toThrow(
      /NPM_OUTPUT_DIR/
    );
    expect(() =>
      resolveConfinedOutputPath({ outputDir: outDir, requestedPath: 'a.json', createBase: false })
    ).toThrow(/does not exist/);

    // Base as regular file fails closed
    fs.writeFileSync(outsideFile, 'x', { mode: 0o600 });
    expect(() =>
      resolveConfinedOutputPath({ outputDir: outsideFile, requestedPath: 'a.json' })
    ).toThrow(/not a directory/);

    // Valid relative & absolute paths inside outDir succeed
    const relResolved = resolveConfinedOutputPath({
      outputDir: outDir,
      requestedPath: 'sub/golden.json',
      createBase: true,
    });
    expect(relResolved).toBe(path.join(outDir, 'sub', 'golden.json'));
    const absResolved = resolveConfinedOutputPath({
      outputDir: outDir,
      requestedPath: path.join(outDir, 'ok.json'),
    });
    expect(absResolved).toBe(path.join(outDir, 'ok.json'));
    expect(
      resolveConfinedOutputPath({ outputDir: outDir, requestedPath: outDir, allowBaseItself: true })
    ).toBe(outDir);
    expect(() =>
      resolveConfinedOutputPath({
        outputDir: outDir,
        requestedPath: outDir,
        allowBaseItself: false,
      })
    ).toThrow(/escapes/);

    // Traversal & absolute escapes fail closed
    expect(() =>
      resolveConfinedOutputPath({ outputDir: outDir, requestedPath: '../outside.json' })
    ).toThrow(/escapes/);
    expect(() =>
      resolveConfinedOutputPath({ outputDir: outDir, requestedPath: '/etc/passwd' })
    ).toThrow(/escapes/);
    expect(() => resolveConfinedOutputPath({ outputDir: outDir, requestedPath: '' })).toThrow(
      /must not be empty/
    );

    // Null-byte path rejected
    expect(() =>
      resolveConfinedOutputPath({ outputDir: outDir, requestedPath: 'bad\0.json' })
    ).toThrow(/must not be empty/);

    // Symlink inside base, intermediate symlink subdir, dangling symlink & symlink base itself refused
    const symOut = path.join(root, 'sym-out');
    fs.symlinkSync(outDir, symOut);
    expect(() => resolveConfinedOutputPath({ outputDir: symOut, requestedPath: 'a.json' })).toThrow(
      /Refusing symlink/
    );

    const danglingOutDir = path.join(root, 'dangling-out');
    fs.symlinkSync(path.join(root, 'nonexistent-target-dir'), danglingOutDir);
    expect(() =>
      resolveConfinedOutputPath({
        outputDir: danglingOutDir,
        requestedPath: 'a.json',
        createBase: true,
      })
    ).toThrow(/Refusing symlink/);

    const danglingLeaf = path.join(outDir, 'dangling.json');
    fs.symlinkSync(path.join(root, 'does-not-exist.json'), danglingLeaf);
    expect(() =>
      resolveConfinedOutputPath({ outputDir: outDir, requestedPath: 'dangling.json' })
    ).toThrow(/Refusing symlink/);

    const realSubOut = path.join(root, 'external-sub');
    fs.mkdirSync(realSubOut);
    const interSym = path.join(outDir, 'link-sub');
    fs.symlinkSync(realSubOut, interSym);
    expect(() =>
      resolveConfinedOutputPath({ outputDir: outDir, requestedPath: 'link-sub/escaped.json' })
    ).toThrow(/Refusing symlink/);

    // Non-ENOENT errno (ENOTDIR when traversing through regular file) propagates cleanly
    const regFileInOut = path.join(outDir, 'not-a-dir');
    fs.writeFileSync(regFileInOut, 'data', { mode: 0o600 });
    expect(() =>
      resolveConfinedOutputPath({ outputDir: outDir, requestedPath: 'not-a-dir/child.json' })
    ).toThrow();

    // Atomic 0600 text & binary writes
    const textDest = path.join(outDir, 'nested', 'data.json');
    writeAtomicFile0600(textDest, '{"ok":true}\n');
    expect(fs.statSync(textDest).mode & 0o777).toBe(0o600);
    expect(fs.readFileSync(textDest, 'utf8')).toBe('{"ok":true}\n');

    const binDest = path.join(outDir, 'cert.zip');
    writeAtomicFile0600(binDest, Buffer.from([0x50, 0x4b, 0x03, 0x04]));
    expect(fs.statSync(binDest).mode & 0o777).toBe(0o600);
    expect(fs.readFileSync(binDest).subarray(0, 4)).toEqual(Buffer.from([0x50, 0x4b, 0x03, 0x04]));

    // Overwriting a symlink target is refused fail-closed
    const linkDest = path.join(outDir, 'symlink-target.json');
    fs.symlinkSync(outsideFile, linkDest);
    expect(() => writeAtomicFile0600(linkDest, 'pwn')).toThrow(NpmSecurityError);
    expect(fs.readFileSync(outsideFile, 'utf8')).toBe('x');
  });
});
