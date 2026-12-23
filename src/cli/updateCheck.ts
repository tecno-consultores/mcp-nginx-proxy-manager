// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { redactErrorMessage } from '../security/redactor.js';
import {
  MAX_NPM_REGISTRY_BYTES,
  NPM_PACKAGE_LATEST_URL,
  assertAllowedNpmRegistryUrl,
  safeExternalFetch,
  type DnsLookupAllFn,
} from '../security/ssrfGuard.js';
import { PACKAGE_VERSION } from '../version.js';

export interface DoctorUpdateCheck {
  readonly status: 'up_to_date' | 'update_available' | 'error' | 'skipped_offline';
  readonly current_version: string;
  readonly latest_version?: string;
  readonly update_available: boolean;
  readonly upgrade_command?: string;
  readonly error?: string;
}

export interface ProbeUpdateOptions {
  readonly offline: boolean;
  readonly currentVersion?: string | undefined;
  readonly fetchFn?: typeof fetch | undefined;
  readonly dnsLookupFn?: DnsLookupAllFn | undefined;
}

const STRICT_SEMVER_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
export const RECOMMENDED_UPGRADE_COMMAND =
  'npx -y @sinfallas/mcp-nginx-proxy-manager@latest upgrade';

export function parseStrictSemver(raw: string): readonly [number, number, number] | null {
  const match = STRICT_SEMVER_RE.exec(raw.trim());
  if (match === null) {
    return null;
  }
  return [
    Number.parseInt(match[1]!, 10),
    Number.parseInt(match[2]!, 10),
    Number.parseInt(match[3]!, 10),
  ];
}

function compareSemverTuples(
  latest: readonly [number, number, number],
  current: readonly [number, number, number]
): number {
  for (let i = 0; i < 3; i += 1) {
    const diff = latest[i]! - current[i]!;
    if (diff !== 0) {
      return diff;
    }
  }
  return 0;
}

export function isNewerSemver(latest: string, current: string): boolean {
  const latestTuple = parseStrictSemver(latest);
  const currentTuple = parseStrictSemver(current);
  if (latestTuple === null || currentTuple === null) {
    return false;
  }
  return compareSemverTuples(latestTuple, currentTuple) > 0;
}

function buildUpdateError(currentVersion: string, rawMessage: string): DoctorUpdateCheck {
  return {
    status: 'error',
    current_version: currentVersion,
    update_available: false,
    error: redactErrorMessage(rawMessage).slice(0, 200),
  };
}

function parseJsonRecord(body: string): Readonly<Record<string, unknown>> | null {
  try {
    const parsed: unknown = JSON.parse(body);
    return typeof parsed === 'object' && parsed !== null
      ? (parsed as Readonly<Record<string, unknown>>)
      : null;
  } catch {
    return null;
  }
}

function extractValidSemverField(body: string): string | null {
  const record = parseJsonRecord(body);
  const version = record?.version;
  if (typeof version !== 'string' || parseStrictSemver(version) === null) {
    return null;
  }
  return version.trim();
}

function buildUpdateComparison(currentVersion: string, latestVersion: string): DoctorUpdateCheck {
  if (isNewerSemver(latestVersion, currentVersion)) {
    return {
      status: 'update_available',
      current_version: currentVersion,
      latest_version: latestVersion,
      update_available: true,
      upgrade_command: RECOMMENDED_UPGRADE_COMMAND,
    };
  }
  return {
    status: 'up_to_date',
    current_version: currentVersion,
    latest_version: latestVersion,
    update_available: false,
  };
}

function evaluateRegistryResponse(
  currentVersion: string,
  status: number,
  body: string
): DoctorUpdateCheck {
  if (status !== 200) {
    return buildUpdateError(currentVersion, `npm registry returned HTTP ${status}`);
  }
  const latestVersion = extractValidSemverField(body);
  if (latestVersion === null) {
    return buildUpdateError(currentVersion, 'Invalid npm registry version metadata.');
  }
  return buildUpdateComparison(currentVersion, latestVersion);
}

function extractErrorText(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

export async function probeNpmUpdateCheck(opts: ProbeUpdateOptions): Promise<DoctorUpdateCheck> {
  const currentVersion = opts.currentVersion ?? PACKAGE_VERSION;
  if (opts.offline) {
    return { status: 'skipped_offline', current_version: currentVersion, update_available: false };
  }
  try {
    const res = await safeExternalFetch(assertAllowedNpmRegistryUrl(NPM_PACKAGE_LATEST_URL), {
      timeoutMs: 5_000,
      maxBytes: MAX_NPM_REGISTRY_BYTES,
      maxRedirects: 1,
      allowedRedirectValidator: assertAllowedNpmRegistryUrl,
      fetchFn: opts.fetchFn,
      dnsLookupFn: opts.dnsLookupFn,
    });
    return evaluateRegistryResponse(currentVersion, res.status, res.body);
  } catch (err) {
    return buildUpdateError(currentVersion, extractErrorText(err));
  }
}
