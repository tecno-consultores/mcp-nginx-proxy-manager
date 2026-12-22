// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import { NpmConfigError } from '../security/errors.js';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function charToBase32Value(ch: string): number {
  const idx = BASE32_ALPHABET.indexOf(ch);
  if (idx === -1) {
    throw new NpmConfigError('Invalid base32 character in TOTP secret.');
  }
  return idx;
}

export function decodeBase32(input: string): Buffer {
  const clean = input.toUpperCase().replace(/[\s=-]+/g, '');
  if (clean.length === 0) {
    throw new NpmConfigError('TOTP base32 secret must not be empty.');
  }
  let bits = 0;
  let value = 0;
  const bytes: number[] = [];
  for (const ch of clean) {
    value = (value << 5) | charToBase32Value(ch);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >>> bits) & 0xff);
    }
  }
  return Buffer.from(bytes);
}

function truncateHotpDigest(digest: Buffer): number {
  const offset = digest.at(-1)! & 0x0f;
  return (digest.readUInt32BE(offset) & 0x7fffffff) % 1_000_000;
}

export function generateTotpCode(secretBase32: string, nowMs: number = Date.now()): string {
  const key = decodeBase32(secretBase32);
  const counter = BigInt(Math.floor(nowMs / 1000 / 30));
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(counter, 0);
  const digest = crypto.createHmac('sha1', key).update(counterBuf).digest();
  return String(truncateHotpDigest(digest)).padStart(6, '0');
}
