// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import { NpmSecurityError } from '../security/errors.js';
import { readSecureTextFile, writeAtomicFile0600 } from '../security/fileGuard.js';
import { redactOutbound } from '../security/redactor.js';

export interface ConfigDriftEntry {
  readonly path: string;
  readonly kind: 'added' | 'removed' | 'changed';
  readonly baseline?: unknown;
  readonly live?: unknown;
}

export interface ConfigDiffResult {
  readonly drifted: boolean;
  readonly baselineSha256: string;
  readonly liveSha256: string;
  readonly signatureVerified: boolean;
  readonly changes: readonly ConfigDriftEntry[];
}

export interface ConfigDiffOptions {
  readonly expectedSha256?: string;
  readonly signatureFilePath?: string;
  readonly ed25519PublicKeyPath?: string;
}

const VOLATILE_KEYS = new Set(['created_on', 'modified_on', 'nginx_online', 'nginx_err']);

function normalizeObject(record: Record<string, unknown>): Record<string, unknown> {
  const sorted: Record<string, unknown> = {};
  const keys = Object.keys(record).toSorted((a, b) => a.localeCompare(b));
  for (const key of keys) {
    if (!VOLATILE_KEYS.has(key.toLowerCase())) {
      sorted[key] = normalizeNode(record[key]);
    }
  }
  return sorted;
}

function normalizeNode(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => normalizeNode(item));
  }
  if (value !== null && typeof value === 'object') {
    return normalizeObject(value as Record<string, unknown>);
  }
  return value;
}

export function canonicalizeNpmSnapshot(raw: Record<string, unknown>): string {
  const scrubbed = redactOutbound(raw) as Record<string, unknown>;
  return `${JSON.stringify(normalizeNode(scrubbed), null, 2)}\n`;
}

export function computeSha256Hex(content: string): string {
  return crypto.createHash('sha256').update(content, 'utf8').digest('hex');
}

export function saveGoldenSnapshot0600(
  filePath: string,
  rawSnapshot: Record<string, unknown>
): { readonly filePath: string; readonly sha256Path: string; readonly sha256: string } {
  const canonical = canonicalizeNpmSnapshot(rawSnapshot);
  const sha256 = computeSha256Hex(canonical);
  writeAtomicFile0600(filePath, canonical);
  const sha256Path = `${filePath}.sha256`;
  writeAtomicFile0600(sha256Path, `${sha256}\n`);
  return { filePath, sha256Path, sha256 };
}

function sidecarExistsOrSymlink(sidecarPath: string): boolean {
  try {
    fs.lstatSync(sidecarPath);
    return true;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      return false;
    }
    throw err;
  }
}

function resolveExpectedSha(baselinePath: string, expectedSha256?: string): string | undefined {
  if (expectedSha256 !== undefined) {
    return expectedSha256.trim().toLowerCase();
  }
  const sidecarPath = `${baselinePath}.sha256`;
  return sidecarExistsOrSymlink(sidecarPath)
    ? readSecureTextFile(sidecarPath).trim().toLowerCase()
    : undefined;
}

function verifyBaselineIntegrity(
  baselinePath: string,
  baselineText: string,
  baselineSha256: string,
  expectedSha256?: string
): void {
  const expected = resolveExpectedSha(baselinePath, expectedSha256);
  if (expected !== undefined && expected !== baselineSha256) {
    throw new NpmSecurityError(
      `Golden baseline SHA-256 mismatch for ${baselinePath}.`,
      'BASELINE_INTEGRITY_FAILED'
    );
  }
  if (baselineText.trim().length === 0) {
    throw new NpmSecurityError('Golden baseline file is empty.', 'BASELINE_INTEGRITY_FAILED');
  }
}

function loadEd25519PublicKey(keyPath: string): crypto.KeyObject {
  const pubPem = readSecureTextFile(keyPath);
  let key: crypto.KeyObject;
  try {
    key = crypto.createPublicKey(pubPem);
  } catch {
    throw new NpmSecurityError('Invalid Ed25519 public key PEM.', 'INVALID_ED25519_KEY');
  }
  if (key.asymmetricKeyType !== 'ed25519') {
    throw new NpmSecurityError(
      `Expected Ed25519 public key, got "${key.asymmetricKeyType ?? 'unknown'}".`,
      'INVALID_ED25519_KEY'
    );
  }
  return key;
}

function resolveEd25519Paths(
  options: ConfigDiffOptions
): { readonly keyPath: string; readonly sigPath: string } | null {
  const { ed25519PublicKeyPath: keyPath, signatureFilePath: sigPath } = options;
  if (!keyPath) {
    if (sigPath !== undefined) {
      throw new NpmSecurityError(
        'signatureFilePath requires a configured Ed25519 public key.',
        'PUBKEY_MISSING'
      );
    }
    return null;
  }
  if (!sigPath) {
    throw new NpmSecurityError(
      'signatureFilePath is required when ed25519PublicKeyPath is provided.',
      'SIGNATURE_MISSING'
    );
  }
  return { keyPath, sigPath };
}

function verifyOptionalEd25519(baselineText: string, options: ConfigDiffOptions): boolean {
  const paths = resolveEd25519Paths(options);
  if (paths === null) {
    return false;
  }
  const key = loadEd25519PublicKey(paths.keyPath);
  const sigB64 = readSecureTextFile(paths.sigPath).trim();
  const valid = crypto.verify(
    null,
    Buffer.from(baselineText, 'utf8'),
    key,
    Buffer.from(sigB64, 'base64')
  );
  if (!valid) {
    throw new NpmSecurityError(
      'Ed25519 baseline signature verification failed.',
      'SIGNATURE_INVALID'
    );
  }
  return true;
}

function isPlainRecord(val: unknown): val is Record<string, unknown> {
  return val !== null && typeof val === 'object' && !Array.isArray(val);
}

function parseBaselineJson(baselineText: string): Record<string, unknown> {
  try {
    const parsed: unknown = JSON.parse(baselineText);
    if (isPlainRecord(parsed)) {
      return parsed;
    }
  } catch {
    // Fall through to integrity error
  }
  throw new NpmSecurityError(
    'Golden baseline file is not valid JSON.',
    'BASELINE_INTEGRITY_FAILED'
  );
}

function diffRecords(
  baseObj: Record<string, unknown>,
  liveObj: Record<string, unknown>,
  prefix: string,
  out: ConfigDriftEntry[]
): void {
  const keys = new Set([...Object.keys(baseObj), ...Object.keys(liveObj)]);
  for (const key of [...keys].toSorted((a, b) => a.localeCompare(b))) {
    const childPath = prefix ? `${prefix}.${key}` : key;
    diffSingleKey({ baseObj, liveObj, key, childPath }, out);
  }
}

function diffSingleKey(
  ctx: {
    readonly baseObj: Record<string, unknown>;
    readonly liveObj: Record<string, unknown>;
    readonly key: string;
    readonly childPath: string;
  },
  out: ConfigDriftEntry[]
): void {
  if (!Object.hasOwn(ctx.liveObj, ctx.key)) {
    out.push({ path: ctx.childPath, kind: 'removed', baseline: ctx.baseObj[ctx.key] });
    return;
  }
  if (!Object.hasOwn(ctx.baseObj, ctx.key)) {
    out.push({ path: ctx.childPath, kind: 'added', live: ctx.liveObj[ctx.key] });
    return;
  }
  diffValues(ctx.baseObj[ctx.key], ctx.liveObj[ctx.key], ctx.childPath, out);
}

function diffValues(
  baseVal: unknown,
  liveVal: unknown,
  currentPath: string,
  out: ConfigDriftEntry[]
): void {
  if (isPlainRecord(baseVal) && isPlainRecord(liveVal)) {
    diffRecords(baseVal, liveVal, currentPath, out);
    return;
  }
  if (JSON.stringify(baseVal) !== JSON.stringify(liveVal)) {
    out.push({ path: currentPath, kind: 'changed', baseline: baseVal, live: liveVal });
  }
}

export function diffNpmConfig(
  baselinePath: string,
  liveSnapshot: Record<string, unknown>,
  options: ConfigDiffOptions = {}
): ConfigDiffResult {
  const baselineText = readSecureTextFile(baselinePath);
  const baselineSha256 = computeSha256Hex(baselineText);
  verifyBaselineIntegrity(baselinePath, baselineText, baselineSha256, options.expectedSha256);
  const signatureVerified = verifyOptionalEd25519(baselineText, options);

  const liveCanonical = canonicalizeNpmSnapshot(liveSnapshot);
  const liveSha256 = computeSha256Hex(liveCanonical);
  const changes: ConfigDriftEntry[] = [];
  if (baselineSha256 !== liveSha256) {
    const baseParsed = parseBaselineJson(baselineText);
    const liveParsed = JSON.parse(liveCanonical) as Record<string, unknown>;
    diffRecords(baseParsed, liveParsed, '', changes);
  }
  return {
    drifted: changes.length > 0,
    baselineSha256,
    liveSha256,
    signatureVerified,
    changes,
  };
}
