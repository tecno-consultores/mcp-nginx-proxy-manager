// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { NpmSecurityError } from './errors.js';

const DEFAULT_MAX_BYTES = 1024 * 1024;

function assertNotSymlink(filePath: string): fs.Stats {
  let stats: fs.Stats;
  try {
    stats = fs.lstatSync(filePath);
  } catch {
    throw new NpmSecurityError(`Secure file does not exist: ${filePath}`, 'FILE_NOT_FOUND');
  }
  if (stats.isSymbolicLink()) {
    throw new NpmSecurityError(`Refusing symlink for secure file: ${filePath}`, 'SYMLINK_BLOCKED');
  }
  if (!stats.isFile()) {
    throw new NpmSecurityError(`Path is not a regular file: ${filePath}`, 'NOT_A_FILE');
  }
  return stats;
}

function assertStrictMode0600(filePath: string, mode: number): void {
  const perms = mode & 0o777;
  if ((perms & 0o077) !== 0) {
    const oct = perms.toString(8).padStart(4, '0');
    throw new NpmSecurityError(
      `File ${filePath} has unsafe permissions ${oct}; chmod 0600 required.`,
      'INSECURE_FILE_MODE'
    );
  }
}

export function assertNoParentSymlinkEscape(resolvedPath: string): void {
  const parentDir = path.dirname(resolvedPath);
  const realParent = fs.realpathSync(parentDir);
  if (realParent !== parentDir) {
    throw new NpmSecurityError(
      `Parent directory contains a symlink for secure file: ${resolvedPath}`,
      'SYMLINK_BLOCKED'
    );
  }
}

export function assertSecureFile(filePath: string, maxBytes: number = DEFAULT_MAX_BYTES): string {
  const resolved = path.resolve(filePath);
  const stats = assertNotSymlink(resolved);
  assertStrictMode0600(resolved, stats.mode);
  assertNoParentSymlinkEscape(resolved);
  if (stats.size > maxBytes) {
    throw new NpmSecurityError(
      `Secure file ${resolved} exceeds maximum size of ${maxBytes} bytes.`,
      'FILE_TOO_LARGE'
    );
  }
  return resolved;
}

function openNoFollowReadOnly(resolvedPath: string): number {
  try {
    return fs.openSync(resolvedPath, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ELOOP') {
      throw new NpmSecurityError(
        `Refusing symlink for secure file: ${resolvedPath}`,
        'SYMLINK_BLOCKED'
      );
    }
    throw new NpmSecurityError(`Secure file does not exist: ${resolvedPath}`, 'FILE_NOT_FOUND');
  }
}

function assertOpenFdSecure(fd: number, resolvedPath: string, maxBytes: number): void {
  const stats = fs.fstatSync(fd);
  if (!stats.isFile()) {
    throw new NpmSecurityError(`Path is not a regular file: ${resolvedPath}`, 'NOT_A_FILE');
  }
  assertStrictMode0600(resolvedPath, stats.mode);
  if (stats.size > maxBytes) {
    throw new NpmSecurityError(
      `Secure file ${resolvedPath} exceeds maximum size of ${maxBytes} bytes.`,
      'FILE_TOO_LARGE'
    );
  }
}

export function readSecureTextFile(filePath: string, maxBytes: number = DEFAULT_MAX_BYTES): string {
  const resolved = path.resolve(filePath);
  assertNoParentSymlinkEscape(resolved);
  const fd = openNoFollowReadOnly(resolved);
  try {
    assertOpenFdSecure(fd, resolved, maxBytes);
    return fs.readFileSync(fd, 'utf8');
  } finally {
    fs.closeSync(fd);
  }
}

function lstatOrNull(targetPath: string): fs.Stats | null {
  try {
    return fs.lstatSync(targetPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return null;
    }
    throw err;
  }
}

function checkPathComponentExists(cursor: string): boolean {
  const stats = lstatOrNull(cursor);
  if (stats === null) {
    return false;
  }
  if (stats.isSymbolicLink()) {
    throw new NpmSecurityError(`Refusing symlink path component: ${cursor}`, 'SYMLINK_BLOCKED');
  }
  return true;
}

export function assertNoSymlinkPathComponent(dirPath: string): void {
  const resolved = path.resolve(dirPath);
  let cursor = path.parse(resolved).root;
  const parts = resolved.slice(cursor.length).split(path.sep).filter(Boolean);
  for (const part of parts) {
    cursor = path.join(cursor, part);
    if (!checkPathComponentExists(cursor)) {
      return;
    }
  }
}

function ensureBaseDirExists(resolvedBase: string, createBase: boolean): void {
  if (fs.existsSync(resolvedBase)) {
    return;
  }
  if (!createBase) {
    throw new NpmSecurityError(
      `Configured NPM_OUTPUT_DIR does not exist: ${resolvedBase}`,
      'OUTPUT_DIR_MISSING'
    );
  }
  fs.mkdirSync(resolvedBase, { recursive: true, mode: 0o700 });
}

function resolveAllowedBaseDir(outputDir: string | undefined, createBase: boolean): string {
  const trimmed = outputDir?.trim() ?? '';
  if (trimmed.length === 0) {
    throw new NpmSecurityError(
      'Local file operation requires NPM_OUTPUT_DIR to be configured.',
      'OUTPUT_DIR_REQUIRED'
    );
  }
  const resolvedBase = path.resolve(trimmed);
  assertNoSymlinkPathComponent(resolvedBase);
  ensureBaseDirExists(resolvedBase, createBase);
  if (!fs.lstatSync(resolvedBase).isDirectory()) {
    throw new NpmSecurityError(
      `Configured NPM_OUTPUT_DIR is not a directory: ${resolvedBase}`,
      'NOT_A_DIRECTORY'
    );
  }
  return resolvedBase;
}

function assertInsideBoundary(
  baseDir: string,
  candidatePath: string,
  allowBaseItself: boolean
): void {
  const rel = path.relative(baseDir, candidatePath);
  const escapes = rel.startsWith('..') || path.isAbsolute(rel);
  if (escapes || (rel === '' && !allowBaseItself)) {
    throw new NpmSecurityError(
      `Path "${candidatePath}" escapes configured NPM_OUTPUT_DIR "${baseDir}".`,
      'PATH_ESCAPE'
    );
  }
}

export function resolveConfinedOutputPath(options: {
  readonly outputDir: string | undefined;
  readonly requestedPath: string;
  readonly allowBaseItself?: boolean;
  readonly createBase?: boolean;
}): string {
  const baseDir = resolveAllowedBaseDir(options.outputDir, options.createBase === true);
  const raw = options.requestedPath.trim();
  if (raw.length === 0 || raw.includes('\0')) {
    throw new NpmSecurityError('Requested output path must not be empty.', 'INVALID_PATH');
  }
  const resolved = path.isAbsolute(raw) ? path.resolve(raw) : path.resolve(baseDir, raw);
  assertInsideBoundary(baseDir, resolved, options.allowBaseItself === true);
  assertNoSymlinkPathComponent(resolved);
  return resolved;
}

function assertTargetNotSymlink(filePath: string): void {
  try {
    if (fs.lstatSync(filePath).isSymbolicLink()) {
      throw new NpmSecurityError(`Refusing to overwrite symlink: ${filePath}`, 'SYMLINK_BLOCKED');
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') {
      throw err;
    }
  }
}

function writeExclusiveTempFile0600(tmpPath: string, content: string | Buffer): void {
  const flags =
    fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW;
  const fd = fs.openSync(tmpPath, flags, 0o600);
  try {
    fs.fchmodSync(fd, 0o600);
    fs.writeFileSync(fd, content);
  } finally {
    fs.closeSync(fd);
  }
}

export function writeAtomicFile0600(filePath: string, content: string | Buffer): void {
  const resolved = path.resolve(filePath);
  const parentDir = path.dirname(resolved);
  assertNoSymlinkPathComponent(parentDir);
  fs.mkdirSync(parentDir, { recursive: true, mode: 0o700 });
  assertNoParentSymlinkEscape(resolved);
  assertTargetNotSymlink(resolved);
  const tmpPath = path.join(
    parentDir,
    `.tmp-${path.basename(resolved)}-${crypto.randomBytes(6).toString('hex')}`
  );
  try {
    writeExclusiveTempFile0600(tmpPath, content);
    fs.renameSync(tmpPath, resolved);
  } catch (err) {
    fs.rmSync(tmpPath, { force: true });
    throw err;
  }
}
