// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as net from 'node:net';
import { NpmValidationError } from './errors.js';

const SETTING_ID_RE = /^[a-z0-9-]{1,64}$/;
const ALLOWED_SCHEMES = new Set(['http', 'https']);
const ALLOWED_REDIRECT_CODES = new Set([300, 301, 302, 303, 307, 308]);
const ALLOWED_PATH_CHAR_RE = /^[A-Za-z0-9/._~%-]+$/;
const LABEL_CHARS_RE = /^[a-z0-9-]+$/i;

export function hasControlCharacters(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

export function validatePositiveId(value: number, field = 'id'): number {
  if (!Number.isInteger(value) || value < 1) {
    throw new NpmValidationError(`${field} must be a positive integer`);
  }
  return value;
}

export function validatePort(value: number, field = 'port'): number {
  if (!Number.isInteger(value) || value < 1 || value > 65535) {
    throw new NpmValidationError(`${field} must be an integer between 1 and 65535`);
  }
  return value;
}

export function validateForwardScheme(value: string): 'http' | 'https' {
  if (!ALLOWED_SCHEMES.has(value)) {
    throw new NpmValidationError('forward_scheme must be "http" or "https"');
  }
  return value as 'http' | 'https';
}

export function validateRedirectCode(value: number): number {
  if (!ALLOWED_REDIRECT_CODES.has(value)) {
    throw new NpmValidationError('forward_http_code must be one of: 300, 301, 302, 303, 307, 308');
  }
  return value;
}

export function validateSettingId(value: string): string {
  if (!SETTING_ID_RE.test(value)) {
    throw new NpmValidationError('setting_id must match ^[a-z0-9-]{1,64}$');
  }
  return value;
}

function isValidEmailDomain(domain: string | undefined): boolean {
  if (!domain) {
    return false;
  }
  return domain.includes('.') && !domain.startsWith('.') && !domain.endsWith('.');
}

function isValidEmailParts(value: string): boolean {
  if (hasControlCharacters(value) || /\s/.test(value)) {
    return false;
  }
  const parts = value.split('@');
  return parts.length === 2 && Boolean(parts[0]) && isValidEmailDomain(parts[1]);
}

export function validateEmail(value: string): string {
  if (!isValidEmailParts(value)) {
    throw new NpmValidationError('email must be a valid email address');
  }
  return value;
}

function isValidDnsLabel(label: string): boolean {
  if (label.length === 0 || label.length > 63) {
    return false;
  }
  if (label.startsWith('-') || label.endsWith('-')) {
    return false;
  }
  return LABEL_CHARS_RE.test(label);
}

function stripWildcardPrefix(host: string, allowWildcard: boolean): string {
  if (allowWildcard && host.startsWith('*.')) {
    return host.slice(2);
  }
  if (host.includes('*')) {
    throw new NpmValidationError('wildcards are only permitted as a leading "*."');
  }
  return host;
}

function assertNoUrlSyntax(value: string): void {
  const forbidden = ['://', '/', '?', '#'];
  if (hasControlCharacters(value) || forbidden.some((tok) => value.includes(tok))) {
    throw new NpmValidationError('hostname must not contain URL syntax or control characters');
  }
}

function assertValidHostLength(host: string): void {
  if (host.length === 0 || host.length > 253) {
    throw new NpmValidationError('hostname must be between 1 and 253 characters');
  }
}

export function validateHostname(value: string, allowWildcard = false): string {
  assertValidHostLength(value);
  assertNoUrlSyntax(value);
  const trimmed = value.endsWith('.') ? value.slice(0, -1) : value;
  const host = stripWildcardPrefix(trimmed, allowWildcard);
  assertValidHostLength(host);
  if (host.split('.').some((label) => !isValidDnsLabel(label))) {
    throw new NpmValidationError(`hostname "${value}" contains an invalid DNS label`);
  }
  return value;
}

export function validateHostOrIp(value: string, field = 'host'): string {
  if (net.isIP(value) !== 0) {
    return value;
  }
  try {
    return validateHostname(value, false);
  } catch (error) {
    throw new NpmValidationError(`${field} is invalid: ${(error as Error).message}`);
  }
}

export function validateDomainNames(domains: readonly string[]): string[] {
  if (domains.length === 0) {
    throw new NpmValidationError('domain_names must contain at least one domain');
  }
  const seen = new Set<string>();
  const result: string[] = [];
  for (const domain of domains) {
    validateHostname(domain, true);
    const normalized = domain.toLowerCase().replace(/\.$/, '');
    if (seen.has(normalized)) {
      throw new NpmValidationError(`domain_names contains duplicate entry: ${domain}`);
    }
    seen.add(normalized);
    result.push(domain);
  }
  return result;
}

export function validateLocationPath(locationPath: string): string {
  if (!locationPath.startsWith('/') || !ALLOWED_PATH_CHAR_RE.test(locationPath)) {
    throw new NpmValidationError('location path must be a literal URL path starting with "/"');
  }
  return locationPath;
}

function isValidPrefix(family: number, prefixStr: string): boolean {
  if (family === 0 || !/^\d+$/.test(prefixStr)) {
    return false;
  }
  const maxPrefix = family === 4 ? 32 : 128;
  const prefix = Number(prefixStr);
  return prefix >= 0 && prefix <= maxPrefix;
}

export function validateIpOrCidr(address: string): string {
  if (address === 'all') {
    return address;
  }
  const slash = address.indexOf('/');
  if (slash === -1) {
    if (net.isIP(address) === 0) {
      throw new NpmValidationError(`Invalid IP address: ${address}`);
    }
    return address;
  }
  const family = net.isIP(address.slice(0, slash));
  if (!isValidPrefix(family, address.slice(slash + 1))) {
    throw new NpmValidationError(`Invalid CIDR range: ${address}`);
  }
  return address;
}
