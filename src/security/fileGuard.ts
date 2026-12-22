// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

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

function assertNoParentSymlinkEscape(resolvedPath: string): void {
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

export function readSecureTextFile(filePath: string, maxBytes: number = DEFAULT_MAX_BYTES): string {
  const safePath = assertSecureFile(filePath, maxBytes);
  return fs.readFileSync(safePath, 'utf8');
}
