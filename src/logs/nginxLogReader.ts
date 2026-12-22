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

function resolveLogDir(logDir: string | undefined): string {
  if (!logDir || logDir.trim() === '') {
    throw new NpmConfigError('NPM log_dir is not configured for this instance.');
  }
  const resolved = path.resolve(logDir);
  if (!fs.existsSync(resolved) || !fs.statSync(resolved).isDirectory()) {
    throw new NpmConfigError(`Configured log_dir does not exist: ${resolved}`);
  }
  return fs.realpathSync(resolved);
}

function resolveSafeLogFile(
  logDir: string,
  hostId: number,
  channel: 'access' | 'error',
  maxBytes: number
): string {
  const safeId = validatePositiveId(hostId, 'host_id');
  const fileName = `proxy-host-${safeId}_${channel}.log`;
  const target = path.join(logDir, fileName);
  let stats: fs.Stats;
  try {
    stats = fs.lstatSync(target);
  } catch {
    throw new NpmConfigError(`Log file not found: ${fileName}`);
  }
  if (stats.isSymbolicLink() || !stats.isFile()) {
    throw new NpmSecurityError(`Refusing unsafe log file: ${fileName}`, 'SYMLINK_BLOCKED');
  }
  if (stats.size > maxBytes) {
    throw new NpmValidationError(`Log file ${fileName} exceeds ${maxBytes} bytes cap.`);
  }
  return target;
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

function readTailBuffer(fd: number, fileSize: number, maxLines: number): string {
  let offset = fileSize;
  let newlines = 0;
  const chunks: Buffer[] = [];
  const targetNewlines = maxLines + 1;
  while (offset > 0 && newlines < targetNewlines) {
    const readSize = Math.min(CHUNK_BYTES, offset);
    offset -= readSize;
    const buf = Buffer.alloc(readSize);
    fs.readSync(fd, buf, 0, readSize, offset);
    chunks.push(buf);
    newlines += countNewlines(buf);
  }
  chunks.reverse();
  return Buffer.concat(chunks).toString('utf8');
}

function splitAndFilterLines(rawText: string, maxLines: number, search?: string): string[] {
  const all = rawText
    .replace(/\r\n/g, '\n')
    .split('\n')
    .filter((line) => line.length > 0);
  const filtered = search
    ? all.filter((line) => line.toLowerCase().includes(search.toLowerCase()))
    : all;
  return filtered.slice(-maxLines);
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

export function readLocalProxyHostLogs(options: {
  readonly logDir: string | undefined;
  readonly hostId: number;
  readonly channel: 'access' | 'error';
  readonly lines?: number;
  readonly search?: string;
  readonly maxBytes?: number;
}): LocalLogTailResult {
  const clampedLines = Math.min(Math.max(1, options.lines ?? 100), MAX_LOCAL_LOG_LINES);
  const dir = resolveLogDir(options.logDir);
  const filePath = resolveSafeLogFile(
    dir,
    options.hostId,
    options.channel,
    options.maxBytes ?? MAX_LOCAL_LOG_BYTES
  );
  const fd = fs.openSync(filePath, 'r');
  try {
    const { size } = fs.fstatSync(fd);
    const raw =
      options.search || size <= CHUNK_BYTES
        ? fs.readFileSync(fd, 'utf8')
        : readTailBuffer(fd, size, clampedLines);
    const lines = splitAndFilterLines(raw, clampedLines, options.search);
    return {
      source: 'local_log_dir',
      host_id: options.hostId,
      channel: options.channel,
      file: path.basename(filePath),
      returned_lines: lines.length,
      lines,
    };
  } finally {
    fs.closeSync(fd);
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

function readLegacyLogFallback(client: NpmClient, query: AdaptiveLogTailQuery): LocalLogTailResult {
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
