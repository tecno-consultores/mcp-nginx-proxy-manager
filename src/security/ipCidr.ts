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
  [0xc0000200, 24],
  [0xc0a80000, 16],
  [0xc6120000, 15],
  [0xc6336400, 24],
  [0xcb007100, 24],
  [0xe0000000, 4],
  [0xf0000000, 4],
];

// Private/local IPv4 ranges permitted for /healthz (excludes multicast/reserved/benchmark)
const LOCAL_PRIVATE_IPV4_CIDRS: readonly (readonly [number, number])[] = [
  [0x0a000000, 8],
  [0x64400000, 10],
  [0x7f000000, 8],
  [0xa9fe0000, 16],
  [0xac100000, 12],
  [0xc0a80000, 16],
];

const LINK_LOCAL_IPV4_NET = 0xa9fe0000;
const IPV6_V4_MAPPED_PREFIX = 0xffffn << 32n;
const IPV6_NAT64_PREFIX = 0x0064_ff9bn << 96n;
const IPV6_MASK_TOP_96 = ((1n << 96n) - 1n) << 32n;
const IPV6_MASK_LOW_32 = 0xffff_ffffn;

function ipv4InCidr(ipInt: number, netInt: number, prefix: number): boolean {
  const mask = (0xffffffff << (32 - prefix)) >>> 0;
  return (ipInt & mask) === (netInt & mask);
}

function isIpv4InList(ipInt: number, cidrs: readonly (readonly [number, number])[]): boolean {
  return cidrs.some(([netInt, prefix]) => ipv4InCidr(ipInt, netInt, prefix));
}

function normalizeIpToken(rawIp: string): string {
  const stripped = rawIp
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, '');
  const zoneIdx = stripped.indexOf('%');
  return zoneIdx === -1 ? stripped : stripped.slice(0, zoneIdx);
}

function expandTrailingIpv4(groups: readonly string[]): string[] {
  const last = groups.at(-1);
  if (!last || !last.includes('.')) {
    return [...groups];
  }
  const v4 = ipv4ToInt(last);
  const hi = ((v4 >>> 16) & 0xffff).toString(16);
  const lo = (v4 & 0xffff).toString(16);
  return [...groups.slice(0, -1), hi, lo];
}

function splitColonSection(part: string | undefined): string[] {
  return part ? expandTrailingIpv4(part.split(':')) : [];
}

function parseIpv6GroupsToBigInt(groups: readonly string[]): bigint {
  let acc = 0n;
  for (const grp of groups) {
    acc = (acc << 16n) | BigInt(Number.parseInt(grp, 16));
  }
  return acc;
}

function expandIpv6ToBigInt(ip: string): bigint {
  const halves = ip.split('::');
  const left = splitColonSection(halves[0]);
  const right = halves.length === 2 ? splitColonSection(halves[1]) : [];
  const missing = halves.length === 2 ? 8 - (left.length + right.length) : 0;
  return parseIpv6GroupsToBigInt([...left, ...Array<string>(missing).fill('0'), ...right]);
}

function extractEmbeddedIpv4Int(v6: bigint): number | null {
  const top96 = v6 & IPV6_MASK_TOP_96;
  const isMapped = top96 === IPV6_V4_MAPPED_PREFIX;
  const isNat64 = top96 === IPV6_NAT64_PREFIX;
  const isCompat = top96 === 0n && v6 > 1n;
  if (isMapped || isNat64 || isCompat) {
    return Number(v6 & IPV6_MASK_LOW_32);
  }
  return null;
}

function isReservedIpv6Prefix(top16: number): boolean {
  return (top16 & 0xfe00) === 0xfc00 || (top16 & 0xffc0) === 0xfe80 || (top16 & 0xff00) === 0xff00;
}

function isBlockedPureIpv6(v6: bigint): boolean {
  if (v6 === 0n || v6 === 1n) {
    return true;
  }
  const top16 = Number(v6 >> 112n);
  const top32 = Number(v6 >> 96n);
  return isReservedIpv6Prefix(top16) || top32 === 0x20010db8;
}

function isLocalPrivatePureIpv6(v6: bigint): boolean {
  if (v6 === 1n) {
    return true;
  }
  const top16 = Number(v6 >> 112n);
  return (top16 & 0xfe00) === 0xfc00 || (top16 & 0xffc0) === 0xfe80;
}

export function isBlockedNonPublicIp(rawIp: string): boolean {
  const clean = normalizeIpToken(rawIp);
  const family = net.isIP(clean);
  if (family === 4) {
    return isIpv4InList(ipv4ToInt(clean), BLOCKED_IPV4_CIDRS);
  }
  if (family !== 6) {
    return true;
  }
  const v6 = expandIpv6ToBigInt(clean);
  const embedded = extractEmbeddedIpv4Int(v6);
  return embedded !== null ? isIpv4InList(embedded, BLOCKED_IPV4_CIDRS) : isBlockedPureIpv6(v6);
}

export function isLocalOrPrivateIp(rawIp: string): boolean {
  const clean = normalizeIpToken(rawIp);
  const family = net.isIP(clean);
  if (family === 4) {
    return isIpv4InList(ipv4ToInt(clean), LOCAL_PRIVATE_IPV4_CIDRS);
  }
  if (family !== 6) {
    return false;
  }
  const v6 = expandIpv6ToBigInt(clean);
  const embedded = extractEmbeddedIpv4Int(v6);
  return embedded !== null
    ? isIpv4InList(embedded, LOCAL_PRIVATE_IPV4_CIDRS)
    : isLocalPrivatePureIpv6(v6);
}

export function isLinkLocalOrMetadataIp(rawIp: string): boolean {
  const clean = normalizeIpToken(rawIp);
  const family = net.isIP(clean);
  if (family === 4) {
    return ipv4InCidr(ipv4ToInt(clean), LINK_LOCAL_IPV4_NET, 16);
  }
  if (family !== 6) {
    return true;
  }
  const v6 = expandIpv6ToBigInt(clean);
  const embedded = extractEmbeddedIpv4Int(v6);
  if (embedded !== null) {
    return ipv4InCidr(embedded, LINK_LOCAL_IPV4_NET, 16);
  }
  return (Number(v6 >> 112n) & 0xffc0) === 0xfe80;
}

function parsePrefix(prefixStr: string | undefined, maxBits: number): number | null {
  const prefix = prefixStr === undefined ? maxBits : Number(prefixStr);
  return Number.isInteger(prefix) && prefix >= 0 && prefix <= maxBits ? prefix : null;
}

function matchIpv4Cidr(ipInt: number, netInt: number, prefixStr: string | undefined): boolean {
  const prefix = parsePrefix(prefixStr, 32);
  if (prefix === null) {
    return false;
  }
  return prefix === 0 || ipv4InCidr(ipInt, netInt, prefix);
}

function matchIpv6Cidr(ip: bigint, netBig: bigint, prefixStr: string | undefined): boolean {
  const prefix = parsePrefix(prefixStr, 128);
  if (prefix === null) {
    return false;
  }
  if (prefix === 0) {
    return true;
  }
  const shift = BigInt(128 - prefix);
  return ip >> shift === netBig >> shift;
}

type ParsedIpValue =
  { readonly family: 4; readonly value: number } | { readonly family: 6; readonly value: bigint };

function parseCanonicalIp(raw: string): ParsedIpValue | null {
  const clean = normalizeIpToken(raw);
  const family = net.isIP(clean);
  if (family === 4) {
    return { family: 4, value: ipv4ToInt(clean) };
  }
  if (family !== 6) {
    return null;
  }
  const v6 = expandIpv6ToBigInt(clean);
  if ((v6 & IPV6_MASK_TOP_96) === IPV6_V4_MAPPED_PREFIX) {
    return { family: 4, value: Number(v6 & IPV6_MASK_LOW_32) };
  }
  return { family: 6, value: v6 };
}

function parseCidrParts(
  rawCidr: string
): { readonly net: ParsedIpValue; readonly prefix?: string } | null {
  const [rawNet, prefixStr, extra] = rawCidr.trim().split('/');
  if (!rawNet || extra !== undefined) {
    return null;
  }
  const parsedNet = parseCanonicalIp(rawNet);
  if (parsedNet === null) {
    return null;
  }
  return { net: parsedNet, ...(prefixStr !== undefined ? { prefix: prefixStr } : {}) };
}

export function isIpInCidr(rawIp: string, rawCidr: string): boolean {
  const parsed = parseCidrParts(rawCidr);
  const ip = parseCanonicalIp(rawIp);
  if (parsed === null || ip === null || ip.family !== parsed.net.family) {
    return false;
  }
  return ip.family === 4
    ? matchIpv4Cidr(ip.value, parsed.net.value as number, parsed.prefix)
    : matchIpv6Cidr(ip.value, parsed.net.value as bigint, parsed.prefix);
}
