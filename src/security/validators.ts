// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as net from 'node:net';
import { NpmValidationError } from './errors.js';

const SETTING_ID_RE = /^[a-z0-9-]{1,64}$/;
const ALLOWED_SCHEMES = new Set(['http', 'https']);
const ALLOWED_REDIRECT_CODES = new Set([300, 301, 302, 303, 307, 308]);
const ALLOWED_PATH_CHAR_RE = /^[A-Za-z0-9/._~%-]+$/;
const LABEL_CHARS_RE = /^[a-z0-9-]+$/i;
const DIGITS_ONLY_RE = /^\d+$/;
const HEX_LABEL_RE = /^0x[0-9a-f]+$/i;
const POSITIVE_INT_STR_RE = /^[1-9]\d*$/;
const FORWARD_FORBIDDEN_RE = /[\s@'"$;{}\\]/;

function hasBracket(value: string): boolean {
  return value.includes('[') || value.includes(']');
}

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
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new NpmValidationError(`${field} must be a positive integer`);
  }
  return value;
}

export function validateStrictUserId(value: number | string): string {
  if (typeof value === 'number') {
    return String(validatePositiveId(value, 'user_id'));
  }
  if (hasControlCharacters(value)) {
    throw new NpmValidationError('user_id must not contain control characters');
  }
  const trimmed = value.trim();
  if (trimmed.toLowerCase() === 'me') {
    return 'me';
  }
  if (POSITIVE_INT_STR_RE.test(trimmed)) {
    return String(validatePositiveId(Number(trimmed), 'user_id'));
  }
  throw new NpmValidationError('user_id must be a positive integer or "me"');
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
  if (!domain || !domain.includes('.') || domain.includes('..')) {
    return false;
  }
  return !domain.startsWith('.') && !domain.endsWith('.');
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

function isNumericIpv4Label(label: string): boolean {
  return DIGITS_ONLY_RE.test(label) || HEX_LABEL_RE.test(label);
}

function isAllNumericInetAton(labels: readonly string[]): boolean {
  return labels.every(isNumericIpv4Label);
}

export function validateHostname(value: string, allowWildcard = false): string {
  assertValidHostLength(value);
  assertNoUrlSyntax(value);
  const trimmed = value.endsWith('.') ? value.slice(0, -1) : value;
  const host = stripWildcardPrefix(trimmed, allowWildcard);
  assertValidHostLength(host);
  const labels = host.split('.');
  if (isAllNumericInetAton(labels) || labels.some((label) => !isValidDnsLabel(label))) {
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

function extractBracketRestPort(rest: string): string | undefined {
  if (rest === '') {
    return undefined;
  }
  if (!rest.startsWith(':') || hasBracket(rest)) {
    throw new NpmValidationError('forward_domain_name is invalid');
  }
  return rest.slice(1);
}

function parseBracketedAuthority(authority: string): {
  readonly host: string;
  readonly portStr: string | undefined;
} {
  const closeIdx = authority.indexOf(']');
  if (closeIdx <= 1) {
    throw new NpmValidationError('forward_domain_name contains forbidden characters');
  }
  const host = authority.slice(1, closeIdx);
  if (net.isIP(host) !== 6) {
    throw new NpmValidationError('forward_domain_name is invalid');
  }
  return { host, portStr: extractBracketRestPort(authority.slice(closeIdx + 1)) };
}

function parsePlainAuthority(authority: string): {
  readonly host: string;
  readonly portStr: string | undefined;
} {
  if (hasBracket(authority)) {
    throw new NpmValidationError('forward_domain_name contains forbidden characters');
  }
  const colonIdx = authority.indexOf(':');
  if (colonIdx === -1) {
    return { host: authority, portStr: undefined };
  }
  const host = authority.slice(0, colonIdx);
  const portStr = authority.slice(colonIdx + 1);
  if (portStr.includes(':')) {
    throw new NpmValidationError('forward_domain_name IPv6 literals must be enclosed in brackets');
  }
  return { host, portStr };
}

function validateOptionalForwardPort(portStr: string | undefined): void {
  if (portStr === undefined) {
    return;
  }
  if (!POSITIVE_INT_STR_RE.test(portStr)) {
    throw new NpmValidationError('forward_domain_name port must be an integer between 1 and 65535');
  }
  validatePort(Number(portStr), 'forward_domain_name port');
}

function splitForwardAuthorityAndPath(trimmed: string): {
  readonly authority: string;
  readonly pathPart: string | undefined;
} {
  const slashIdx = trimmed.indexOf('/');
  if (slashIdx === -1) {
    return { authority: trimmed, pathPart: undefined };
  }
  return { authority: trimmed.slice(0, slashIdx), pathPart: trimmed.slice(slashIdx) };
}

function validateForwardAuthority(authority: string): void {
  const { host, portStr } = authority.startsWith('[')
    ? parseBracketedAuthority(authority)
    : parsePlainAuthority(authority);
  validateHostOrIp(host, 'forward_domain_name');
  validateOptionalForwardPort(portStr);
}

function assertForwardDomainEnvelope(trimmed: string): void {
  if (trimmed.length === 0 || trimmed.length > 253) {
    throw new NpmValidationError('forward_domain_name is invalid');
  }
  if (FORWARD_FORBIDDEN_RE.test(trimmed)) {
    throw new NpmValidationError('forward_domain_name contains forbidden characters');
  }
}

export function validateForwardDomainName(value: string): string {
  if (hasControlCharacters(value)) {
    throw new NpmValidationError('forward_domain_name is invalid');
  }
  const trimmed = value.trim();
  assertForwardDomainEnvelope(trimmed);
  const { authority, pathPart } = splitForwardAuthorityAndPath(trimmed);
  validateForwardAuthority(authority);
  if (pathPart !== undefined) {
    validateLocationPath(pathPart);
  }
  return trimmed;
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

function decodeLocationForCheck(locationPath: string): string {
  try {
    return decodeURIComponent(locationPath);
  } catch {
    throw new NpmValidationError('location path contains malformed percent-encoding');
  }
}

export function validateLocationPath(locationPath: string): string {
  if (!locationPath.startsWith('/') || !ALLOWED_PATH_CHAR_RE.test(locationPath)) {
    throw new NpmValidationError('location path must be a literal URL path starting with "/"');
  }
  const decoded = decodeLocationForCheck(locationPath);
  if (hasControlCharacters(decoded) || decoded.split('/').some((s) => s === '.' || s === '..')) {
    throw new NpmValidationError('location path must not contain traversal or control characters');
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
