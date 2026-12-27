// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as path from 'node:path';
import type { NpmClient } from '../client/npmClient.js';
import { supportsNativeRestLogs } from '../client/versionCompat.js';
import { NpmConfigError, NpmSecurityError, NpmValidationError } from '../security/errors.js';
import { validatePositiveId } from '../security/validators.js';

export const MAX_LOCAL_LOG_LINES = 500;
export const MAX_LOCAL_LOG_BYTES = 50 * 1024 * 1024;
const LOG_FILE_RE = /^proxy-host-(\d+)_(access|error)\.log$/;
const CHUNK_BYTES = 64 * 1024;

export interface LocalLogTailResult {
  readonly source: 'local_log_dir';
  readonly host_id: number;
  readonly channel: 'access' | 'error';
  readonly file: string;
  readonly returned_lines: number;
  readonly lines: readonly string[];
}

export interface LocalLogSourceEntry {
  readonly host_id: number;
  readonly channel: 'access' | 'error';
  readonly file: string;
  readonly size_bytes: number;
}

function lstatLogDir(resolved: string): fs.Stats {
  try {
    return fs.lstatSync(resolved);
  } catch {
    throw new NpmConfigError(`Configured log_dir does not exist: ${resolved}`);
  }
}

function assertDirStats(stats: fs.Stats, resolved: string): void {
  if (stats.isSymbolicLink()) {
    throw new NpmSecurityError(`Refusing symlink log_dir: ${resolved}`, 'SYMLINK_BLOCKED');
  }
  if (!stats.isDirectory()) {
    throw new NpmConfigError(`Configured log_dir is not a directory: ${resolved}`);
  }
}

function resolveLogDir(logDir: string | undefined): string {
  const trimmed = logDir?.trim() ?? '';
  if (trimmed === '') {
    throw new NpmConfigError('NPM log_dir is not configured for this instance.');
  }
  const resolved = path.resolve(trimmed);
  assertDirStats(lstatLogDir(resolved), resolved);
  return resolved;
}

function buildSafeLogPath(logDir: string, hostId: number, channel: 'access' | 'error'): string {
  const safeId = validatePositiveId(hostId, 'host_id');
  return path.join(logDir, `proxy-host-${safeId}_${channel}.log`);
}

async function openNoFollowLogHandle(target: string): Promise<fs.promises.FileHandle> {
  const fileName = path.basename(target);
  try {
    return await fs.promises.open(target, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === 'ELOOP') {
      throw new NpmSecurityError(`Refusing unsafe log file: ${fileName}`, 'SYMLINK_BLOCKED');
    }
    throw new NpmConfigError(`Log file not found: ${fileName}`);
  }
}

function assertValidLogStats(stats: fs.Stats, fileName: string, maxBytes: number): void {
  if (!stats.isFile()) {
    throw new NpmSecurityError(`Refusing unsafe log file: ${fileName}`, 'SYMLINK_BLOCKED');
  }
  if (stats.size > maxBytes) {
    throw new NpmValidationError(`Log file ${fileName} exceeds ${maxBytes} bytes cap.`);
  }
}

function countNewlines(buf: Buffer): number {
  let count = 0;
  for (const byte of buf) {
    if (byte === 0x0a) {
      count += 1;
    }
  }
  return count;
}

async function readTailBufferAsync(
  handle: fs.promises.FileHandle,
  fileSize: number,
  maxLines: number
): Promise<string> {
  let offset = fileSize;
  let newlines = 0;
  const chunks: Buffer[] = [];
  const targetNewlines = maxLines + 1;
  while (offset > 0 && newlines < targetNewlines) {
    const readSize = Math.min(CHUNK_BYTES, offset);
    offset -= readSize;
    const buf = Buffer.alloc(readSize);
    const { bytesRead } = await handle.read(buf, 0, readSize, offset);
    const slice = buf.subarray(0, bytesRead);
    chunks.push(slice);
    newlines += countNewlines(slice);
  }
  chunks.reverse();
  return Buffer.concat(chunks).toString('utf8');
}

function stripTrailingCr(raw: string): string {
  return raw.endsWith('\r') ? raw.slice(0, -1) : raw;
}

function pushRingLine(ring: string[], line: string, maxLines: number): void {
  ring.push(line);
  if (ring.length > maxLines) {
    ring.shift();
  }
}

function appendMatchingLines(
  ring: string[],
  rawLines: readonly string[],
  needleLower: string,
  maxLines: number
): void {
  for (const raw of rawLines) {
    const line = stripTrailingCr(raw);
    if (line.length > 0 && line.toLowerCase().includes(needleLower)) {
      pushRingLine(ring, line, maxLines);
    }
  }
}

async function streamSearchTailAsync(
  handle: fs.promises.FileHandle,
  fileSize: number,
  maxLines: number,
  search: string
): Promise<string[]> {
  const needleLower = search.toLowerCase();
  const ring: string[] = [];
  let offset = 0;
  let carry = '';
  const buf = Buffer.alloc(CHUNK_BYTES);
  while (offset < fileSize) {
    const toRead = Math.min(CHUNK_BYTES, fileSize - offset);
    const { bytesRead } = await handle.read(buf, 0, toRead, offset);
    if (bytesRead === 0) {
      break;
    }
    offset += bytesRead;
    const parts = (carry + buf.subarray(0, bytesRead).toString('utf8')).split('\n');
    carry = parts.pop() ?? '';
    appendMatchingLines(ring, parts, needleLower, maxLines);
  }
  appendMatchingLines(ring, [carry], needleLower, maxLines);
  return ring;
}

function splitTailLines(rawText: string, maxLines: number): string[] {
  return rawText
    .replace(/\r\n/g, '\n')
    .split('\n')
    .filter((line) => line.length > 0)
    .slice(-maxLines);
}

function inspectLogEntry(dir: string, name: string): LocalLogSourceEntry | null {
  const match = LOG_FILE_RE.exec(name);
  if (!match) {
    return null;
  }
  const st = fs.lstatSync(path.join(dir, name));
  if (st.isSymbolicLink() || !st.isFile()) {
    return null;
  }
  return {
    host_id: Number(match[1]),
    channel: match[2] as 'access' | 'error',
    file: name,
    size_bytes: st.size,
  };
}

export function listLocalLogFiles(logDir: string | undefined): LocalLogSourceEntry[] {
  const dir = resolveLogDir(logDir);
  const names = fs.readdirSync(dir).toSorted((a, b) => a.localeCompare(b));
  const entries: LocalLogSourceEntry[] = [];
  for (const name of names) {
    const entry = inspectLogEntry(dir, name);
    if (entry) {
      entries.push(entry);
    }
  }
  return entries;
}

export async function readLocalProxyHostLogs(options: {
  readonly logDir: string | undefined;
  readonly hostId: number;
  readonly channel: 'access' | 'error';
  readonly lines?: number;
  readonly search?: string;
  readonly maxBytes?: number;
}): Promise<LocalLogTailResult> {
  const clampedLines = Math.min(Math.max(1, options.lines ?? 100), MAX_LOCAL_LOG_LINES);
  const dir = resolveLogDir(options.logDir);
  const filePath = buildSafeLogPath(dir, options.hostId, options.channel);
  const handle = await openNoFollowLogHandle(filePath);
  try {
    const stats = await handle.stat();
    assertValidLogStats(stats, path.basename(filePath), options.maxBytes ?? MAX_LOCAL_LOG_BYTES);
    const lines = options.search
      ? await streamSearchTailAsync(handle, stats.size, clampedLines, options.search)
      : splitTailLines(await readTailBufferAsync(handle, stats.size, clampedLines), clampedLines);
    return {
      source: 'local_log_dir',
      host_id: options.hostId,
      channel: options.channel,
      file: path.basename(filePath),
      returned_lines: lines.length,
      lines,
    };
  } finally {
    await handle.close();
  }
}

export async function fetchAdaptiveLogSources(client: NpmClient): Promise<unknown> {
  const version = await client.getVersion();
  if (supportsNativeRestLogs(version)) {
    return {
      source: 'native_rest',
      ...(await client.get<Record<string, unknown>>('/logs/sources')),
    };
  }
  return { source: 'local_log_dir', files: listLocalLogFiles(client.config.logDir) };
}

export interface AdaptiveLogTailQuery {
  readonly type: 'system' | 'letsencrypt' | 'host';
  readonly host_type?: 'proxy' | 'redirection' | 'dead' | 'stream';
  readonly host_id?: number;
  readonly channel?: 'access' | 'error';
  readonly lines?: number;
  readonly level?: string;
  readonly search?: string;
}

function isLegacyProxyLogQuery(query: AdaptiveLogTailQuery): query is AdaptiveLogTailQuery & {
  readonly host_id: number;
  readonly channel: 'access' | 'error';
} {
  return (
    query.type === 'host' &&
    query.host_type === 'proxy' &&
    query.host_id !== undefined &&
    query.channel !== undefined
  );
}

async function readLegacyLogFallback(
  client: NpmClient,
  query: AdaptiveLogTailQuery
): Promise<LocalLogTailResult> {
  if (!isLegacyProxyLogQuery(query)) {
    throw new NpmValidationError(
      'Local log_dir fallback on NPM < 2.17 supports type=host, host_type=proxy, host_id, and channel.'
    );
  }
  return readLocalProxyHostLogs({
    logDir: client.config.logDir,
    hostId: query.host_id,
    channel: query.channel,
    ...(query.lines !== undefined ? { lines: query.lines } : {}),
    ...(query.search !== undefined ? { search: query.search } : {}),
  });
}

export async function fetchAdaptiveLogTail(
  client: NpmClient,
  query: AdaptiveLogTailQuery
): Promise<unknown> {
  const version = await client.getVersion();
  if (!supportsNativeRestLogs(version)) {
    return readLegacyLogFallback(client, query);
  }
  const rest = await client.get<Record<string, unknown>>('/logs/tail', {
    type: query.type,
    host_type: query.host_type,
    host_id: query.host_id,
    channel: query.channel,
    lines: query.lines,
    level: query.level,
    search: query.search,
  });
  return { source: 'native_rest', ...rest };
}
