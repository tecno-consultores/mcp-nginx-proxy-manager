// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as path from 'node:path';
import { StringDecoder } from 'node:string_decoder';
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
  if (fs.realpathSync(resolved) !== resolved) {
    throw new NpmSecurityError(
      `Refusing log_dir with symlink ancestor: ${resolved}`,
      'SYMLINK_BLOCKED'
    );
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

const LOG_OPEN_FLAGS = fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK;

async function openNoFollowLogHandle(target: string): Promise<fs.promises.FileHandle> {
  const fileName = path.basename(target);
  try {
    return await fs.promises.open(target, LOG_OPEN_FLAGS);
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

interface BackwardScanState {
  completeNonEmptyLines: number;
  currentLineHasContent: boolean;
}

function updateBackwardScanByte(byte: number, state: BackwardScanState): void {
  if (byte === 0x0a) {
    state.completeNonEmptyLines += state.currentLineHasContent ? 1 : 0;
    state.currentLineHasContent = false;
    return;
  }
  if (byte !== 0x0d) {
    state.currentLineHasContent = true;
  }
}

function scanChunkBackward(buf: Buffer, state: BackwardScanState): void {
  for (let i = buf.length - 1; i >= 0; i -= 1) {
    updateBackwardScanByte(buf[i]!, state);
  }
}

function finalizeTailBuffer(chunks: Buffer[], reachedStart: boolean): string {
  chunks.reverse();
  const combined = Buffer.concat(chunks);
  if (reachedStart) {
    return combined.toString('utf8');
  }
  const firstNewline = combined.indexOf(0x0a);
  return combined.subarray(firstNewline + 1).toString('utf8');
}

async function readTailBufferAsync(
  handle: fs.promises.FileHandle,
  fileSize: number,
  maxLines: number
): Promise<string> {
  let offset = fileSize;
  const chunks: Buffer[] = [];
  const state: BackwardScanState = { completeNonEmptyLines: 0, currentLineHasContent: false };
  while (offset > 0 && state.completeNonEmptyLines < maxLines) {
    const readSize = Math.min(CHUNK_BYTES, offset);
    offset -= readSize;
    const buf = Buffer.alloc(readSize);
    const { bytesRead } = await handle.read(buf, 0, readSize, offset);
    const slice = buf.subarray(0, bytesRead);
    chunks.push(slice);
    scanChunkBackward(slice, state);
  }
  return finalizeTailBuffer(chunks, offset === 0);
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
  const decoder = new StringDecoder('utf8');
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
    const decoded = decoder.write(buf.subarray(0, bytesRead));
    const parts = (carry + decoded).split('\n');
    carry = parts.pop() ?? '';
    appendMatchingLines(ring, parts, needleLower, maxLines);
  }
  appendMatchingLines(ring, [carry + decoder.end()], needleLower, maxLines);
  return ring;
}

function splitTailLines(rawText: string, maxLines: number): string[] {
  return rawText
    .replace(/\r\n/g, '\n')
    .split('\n')
    .filter((line) => line.length > 0)
    .slice(-maxLines);
}

function lstatLogFileOrNull(filePath: string): fs.Stats | null {
  try {
    return fs.lstatSync(filePath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return null;
    }
    throw err;
  }
}

function isRegularLogFile(st: fs.Stats | null): st is fs.Stats {
  return st !== null && !st.isSymbolicLink() && st.isFile();
}

export function inspectLogEntry(dir: string, name: string): LocalLogSourceEntry | null {
  const match = LOG_FILE_RE.exec(name);
  if (!match) {
    return null;
  }
  const st = lstatLogFileOrNull(path.join(dir, name));
  if (!isRegularLogFile(st)) {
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

function clampRequestedLogLines(rawLines: number | undefined): number {
  const requested = typeof rawLines === 'number' && Number.isFinite(rawLines) ? rawLines : 100;
  return Math.min(Math.max(1, Math.floor(requested)), MAX_LOCAL_LOG_LINES);
}

export async function readLocalProxyHostLogs(options: {
  readonly logDir: string | undefined;
  readonly hostId: number;
  readonly channel: 'access' | 'error';
  readonly lines?: number;
  readonly search?: string;
  readonly maxBytes?: number;
}): Promise<LocalLogTailResult> {
  const clampedLines = clampRequestedLogLines(options.lines);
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
