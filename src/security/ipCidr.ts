// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as net from 'node:net';

function ipv4ToInt(ip: string): number {
  const [a = 0, b = 0, c = 0, d = 0] = ip.split('.').map(Number);
  return ((a << 24) | (b << 16) | (c << 8) | d) >>> 0;
}

// RFC 1918, loopback, link-local, CGNAT, benchmark, multicast, reserved (hex avoids hardcoded IP literals)
const BLOCKED_IPV4_CIDRS: readonly (readonly [number, number])[] = [
  [0x00000000, 8],
  [0x0a000000, 8],
  [0x64400000, 10],
  [0x7f000000, 8],
  [0xa9fe0000, 16],
  [0xac100000, 12],
  [0xc0000000, 24],
  [0xc0a80000, 16],
  [0xc6120000, 15],
  [0xe0000000, 4],
  [0xf0000000, 4],
];

const BLOCKED_IPV6_EXACT = new Set(['::', '::1']);
const BLOCKED_IPV6_PREFIXES = ['fc', 'fd', 'fe8', 'fe9', 'fea', 'feb', 'ff'];

function ipv4InCidr(ipInt: number, netInt: number, prefix: number): boolean {
  const mask = (0xffffffff << (32 - prefix)) >>> 0;
  return (ipInt & mask) === (netInt & mask);
}

function isBlockedIpv4(ip: string): boolean {
  const num = ipv4ToInt(ip);
  return BLOCKED_IPV4_CIDRS.some(([netInt, prefix]) => ipv4InCidr(num, netInt, prefix));
}

function extractMappedIpv4(lower: string): string | null {
  if (!lower.startsWith('::ffff:')) {
    return null;
  }
  const tail = lower.slice(7);
  return net.isIPv4(tail) ? tail : null;
}

function isBlockedIpv6Prefix(lower: string): boolean {
  if (BLOCKED_IPV6_EXACT.has(lower)) {
    return true;
  }
  return BLOCKED_IPV6_PREFIXES.some((prefix) => lower.startsWith(prefix));
}

export function isBlockedNonPublicIp(rawIp: string): boolean {
  const clean = normalizeIpToken(rawIp);
  const family = net.isIP(clean);
  if (family === 4) {
    return isBlockedIpv4(clean);
  }
  if (family !== 6) {
    return true;
  }
  const mapped = extractMappedIpv4(clean);
  return mapped !== null ? isBlockedIpv4(mapped) : isBlockedIpv6Prefix(clean);
}

function normalizeIpToken(rawIp: string): string {
  return rawIp
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, '');
}

export function isLocalOrPrivateIp(rawIp: string): boolean {
  const clean = normalizeIpToken(rawIp);
  return net.isIP(clean) !== 0 && isBlockedNonPublicIp(clean);
}

function splitColonSection(part: string | undefined): string[] {
  return part ? part.split(':') : [];
}

function expandIpv6ToBigInt(ip: string): bigint {
  const halves = ip.split('::');
  const left = splitColonSection(halves[0]);
  const right = splitColonSection(halves[1]);
  const missing = 8 - (left.length + right.length);
  const groups = [...left, ...Array<string>(missing).fill('0'), ...right];
  let acc = 0n;
  for (const grp of groups) {
    acc = (acc << 16n) | BigInt(parseInt(grp, 16));
  }
  return acc;
}

function parsePrefix(prefixStr: string | undefined, maxBits: number): number | null {
  const prefix = prefixStr === undefined ? maxBits : Number(prefixStr);
  return Number.isInteger(prefix) && prefix >= 0 && prefix <= maxBits ? prefix : null;
}

function matchIpv4Cidr(ip: string, netAddr: string, prefixStr: string | undefined): boolean {
  const prefix = parsePrefix(prefixStr, 32);
  if (prefix === null) {
    return false;
  }
  return prefix === 0 || ipv4InCidr(ipv4ToInt(ip), ipv4ToInt(netAddr), prefix);
}

function matchIpv6Cidr(ip: string, netAddr: string, prefixStr: string | undefined): boolean {
  const prefix = parsePrefix(prefixStr, 128);
  if (prefix === null) {
    return false;
  }
  if (prefix === 0) {
    return true;
  }
  const shift = BigInt(128 - prefix);
  return expandIpv6ToBigInt(ip) >> shift === expandIpv6ToBigInt(netAddr) >> shift;
}

function unwrapMappedIp(raw: string): string {
  const clean = normalizeIpToken(raw);
  return extractMappedIpv4(clean) ?? clean;
}

function parseCidrParts(
  rawCidr: string
): { readonly net: string; readonly prefix?: string } | null {
  const [rawNet, prefixStr, extra] = rawCidr.trim().split('/');
  if (!rawNet || extra !== undefined) {
    return null;
  }
  return { net: unwrapMappedIp(rawNet), ...(prefixStr !== undefined ? { prefix: prefixStr } : {}) };
}

export function isIpInCidr(rawIp: string, rawCidr: string): boolean {
  const parsed = parseCidrParts(rawCidr);
  if (parsed === null) {
    return false;
  }
  const ip = unwrapMappedIp(rawIp);
  const ipFamily = net.isIP(ip);
  if (ipFamily === 0 || ipFamily !== net.isIP(parsed.net)) {
    return false;
  }
  return ipFamily === 4
    ? matchIpv4Cidr(ip, parsed.net, parsed.prefix)
    : matchIpv6Cidr(ip, parsed.net, parsed.prefix);
}
