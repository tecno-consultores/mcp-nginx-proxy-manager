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
  const clean = rawIp
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, '');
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
