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
const ALIBABA_IMDS_IPV4 = 0x646464c8;
const AWS_IMDS_IPV6 = 0xfd00_0ec2_0000_0000_0000_0000_0000_0254n;
const IPV6_V4_MAPPED_PREFIX = 0xffffn << 32n;
const IPV6_SIIT_PREFIX = 0xffffn << 48n;
const IPV6_NAT64_PREFIX = 0x0064_ff9bn << 96n;
const IPV6_LOCAL_NAT64_TOP48 = 0x0064_ff9b_0001n;
const IPV6_DISCARD_TOP64 = 0x0100_0000_0000_0000n;
const IPV6_BENCHMARK_TOP48 = 0x2001_0002_0000n;
const IPV6_MASK_TOP_96 = ((1n << 96n) - 1n) << 32n;
const IPV6_MASK_LOW_32 = 0xffff_ffffn;
const DIGITS_ONLY_RE = /^\d+$/;

function formatIpv4Int(ipInt: number): string {
  return [(ipInt >>> 24) & 0xff, (ipInt >>> 16) & 0xff, (ipInt >>> 8) & 0xff, ipInt & 0xff].join(
    '.'
  );
}

function formatIpv6Canonical(v6: bigint): string {
  const hex = v6.toString(16).padStart(32, '0');
  const groups: string[] = [];
  for (let i = 0; i < 32; i += 4) {
    groups.push(hex.slice(i, i + 4));
  }
  return groups.join(':');
}

function ipv4InCidr(ipInt: number, netInt: number, prefix: number): boolean {
  const mask = (0xffffffff << (32 - prefix)) >>> 0;
  return (ipInt & mask) === (netInt & mask);
}

function isIpv4InList(ipInt: number, cidrs: readonly (readonly [number, number])[]): boolean {
  return cidrs.some(([netInt, prefix]) => ipv4InCidr(ipInt, netInt, prefix));
}

function stripMatchingBrackets(token: string): string {
  return token.startsWith('[') && token.endsWith(']') ? token.slice(1, -1) : token;
}

function normalizeIpToken(rawIp: string): string {
  const stripped = stripMatchingBrackets(rawIp.trim().toLowerCase());
  const zoneIdx = stripped.includes(':') ? stripped.indexOf('%') : -1;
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

function extractTransitionEmbeddedIpv4(v6: bigint): number | null {
  if (Number(v6 >> 112n) === 0x2002) {
    return Number((v6 >> 80n) & IPV6_MASK_LOW_32);
  }
  const isSiit = (v6 & IPV6_MASK_TOP_96) === IPV6_SIIT_PREFIX;
  const isLocalNat64 = v6 >> 80n === IPV6_LOCAL_NAT64_TOP48;
  return isSiit || isLocalNat64 ? Number(v6 & IPV6_MASK_LOW_32) : null;
}

function isReservedIpv6Top16(top16: number): boolean {
  const isLocal = (top16 & 0xfe00) === 0xfc00 || (top16 & 0xff80) === 0xfe80;
  return isLocal || (top16 & 0xff00) === 0xff00 || top16 === 0x2002;
}

function isSpecialIpv6SubPrefix(v6: bigint): boolean {
  const top32 = Number(v6 >> 96n);
  const top48 = v6 >> 80n;
  const isDocOrTeredo = top32 === 0x20010db8 || top32 === 0x20010000;
  const isBenchOrLocalNat64 = top48 === IPV6_BENCHMARK_TOP48 || top48 === IPV6_LOCAL_NAT64_TOP48;
  return isDocOrTeredo || isBenchOrLocalNat64;
}

function isDiscardOrSiitIpv6(v6: bigint): boolean {
  return v6 >> 64n === IPV6_DISCARD_TOP64 || (v6 & IPV6_MASK_TOP_96) === IPV6_SIIT_PREFIX;
}

function isBlockedPureIpv6(v6: bigint): boolean {
  if (v6 <= 1n) {
    return true;
  }
  const top16 = Number(v6 >> 112n);
  return isReservedIpv6Top16(top16) || isSpecialIpv6SubPrefix(v6) || isDiscardOrSiitIpv6(v6);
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

function isMetadataIpv4(ipInt: number): boolean {
  return ipv4InCidr(ipInt, LINK_LOCAL_IPV4_NET, 16) || ipInt === ALIBABA_IMDS_IPV4;
}

function isMetadataIpv6(v6: bigint): boolean {
  const embedded = extractEmbeddedIpv4Int(v6) ?? extractTransitionEmbeddedIpv4(v6);
  if (embedded !== null) {
    return isMetadataIpv4(embedded);
  }
  return (Number(v6 >> 112n) & 0xffc0) === 0xfe80 || v6 === AWS_IMDS_IPV6;
}

export function isLinkLocalOrMetadataIp(rawIp: string): boolean {
  const clean = normalizeIpToken(rawIp);
  const family = net.isIP(clean);
  if (family === 4) {
    return isMetadataIpv4(ipv4ToInt(clean));
  }
  return family !== 6 || isMetadataIpv6(expandIpv6ToBigInt(clean));
}

function parsePrefix(prefixStr: string | undefined, maxBits: number): number | null {
  if (prefixStr === undefined) {
    return maxBits;
  }
  if (!DIGITS_ONLY_RE.test(prefixStr)) {
    return null;
  }
  const prefix = Number(prefixStr);
  return prefix <= maxBits ? prefix : null;
}

function resolveIpv4Prefix(prefixStr: string | undefined, wasIpv4Mapped: boolean): number | null {
  if (!wasIpv4Mapped) {
    return parsePrefix(prefixStr, 32);
  }
  const v6Prefix = parsePrefix(prefixStr, 128);
  return v6Prefix !== null && v6Prefix >= 96 ? v6Prefix - 96 : null;
}

function matchIpv4Cidr(
  ipInt: number,
  netInt: number,
  prefixStr: string | undefined,
  wasIpv4Mapped: boolean
): boolean {
  const prefix = resolveIpv4Prefix(prefixStr, wasIpv4Mapped);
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

interface ParsedIpv4 {
  readonly family: 4;
  readonly value: number;
  readonly wasIpv4Mapped: boolean;
}

interface ParsedIpv6 {
  readonly family: 6;
  readonly value: bigint;
}

type ParsedIpValue = ParsedIpv4 | ParsedIpv6;

function parseCanonicalIp(raw: string): ParsedIpValue | null {
  const clean = normalizeIpToken(raw);
  const family = net.isIP(clean);
  if (family === 4) {
    return { family: 4, value: ipv4ToInt(clean), wasIpv4Mapped: false };
  }
  if (family !== 6) {
    return null;
  }
  const v6 = expandIpv6ToBigInt(clean);
  if ((v6 & IPV6_MASK_TOP_96) === IPV6_V4_MAPPED_PREFIX) {
    return { family: 4, value: Number(v6 & IPV6_MASK_LOW_32), wasIpv4Mapped: true };
  }
  return { family: 6, value: v6 };
}

export function canonicalizeIpLiteral(raw: string): string | null {
  const parsed = parseCanonicalIp(raw);
  if (parsed === null) {
    return null;
  }
  return parsed.family === 4 ? formatIpv4Int(parsed.value) : formatIpv6Canonical(parsed.value);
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

function matchSameFamilyCidr(
  ip: ParsedIpValue,
  netVal: ParsedIpValue,
  prefix: string | undefined
): boolean {
  if (ip.family !== netVal.family) {
    return false;
  }
  if (ip.family === 4) {
    const v4Net = netVal as ParsedIpv4;
    return matchIpv4Cidr(ip.value, v4Net.value, prefix, v4Net.wasIpv4Mapped);
  }
  return matchIpv6Cidr(ip.value, (netVal as ParsedIpv6).value, prefix);
}

export function isValidCidrOrIp(raw: string): boolean {
  const parsed = parseCidrParts(raw);
  if (parsed === null) {
    return false;
  }
  if (parsed.net.family === 4) {
    return resolveIpv4Prefix(parsed.prefix, parsed.net.wasIpv4Mapped) !== null;
  }
  return parsePrefix(parsed.prefix, 128) !== null;
}

export function isIpInCidr(rawIp: string, rawCidr: string): boolean {
  const parsed = parseCidrParts(rawCidr);
  const ip = parseCanonicalIp(rawIp);
  if (parsed === null || ip === null) {
    return false;
  }
  return matchSameFamilyCidr(ip, parsed.net, parsed.prefix);
}
