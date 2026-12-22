// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { describe, expect, it } from 'vitest';
import { NpmValidationError } from '../../src/security/errors.js';
import {
  hasControlCharacters,
  validateDomainNames,
  validateEmail,
  validateForwardScheme,
  validateHostOrIp,
  validateHostname,
  validateIpOrCidr,
  validateLocationPath,
  validatePort,
  validatePositiveId,
  validateRedirectCode,
  validateSettingId,
} from '../../src/security/validators.js';

describe('REQ-003: Strict Input Validators', () => {
  it('REQ-003 detects control characters', () => {
    expect(hasControlCharacters('clean-text')).toBe(false);
    expect(hasControlCharacters('bad\nline')).toBe(true);
    expect(hasControlCharacters('del\x7fchar')).toBe(true);
  });

  it('REQ-003 validates IDs, ports, schemes, redirect codes, setting_ids and emails', () => {
    expect(validatePositiveId(1)).toBe(1);
    expect(() => validatePositiveId(0)).toThrow(NpmValidationError);
    expect(() => validatePositiveId(1.5)).toThrow(NpmValidationError);

    expect(validatePort(443)).toBe(443);
    expect(() => validatePort(0)).toThrow(NpmValidationError);
    expect(() => validatePort(70000)).toThrow(NpmValidationError);

    expect(validateForwardScheme('http')).toBe('http');
    expect(validateForwardScheme('https')).toBe('https');
    expect(() => validateForwardScheme('ftp')).toThrow(NpmValidationError);

    expect(validateRedirectCode(301)).toBe(301);
    expect(() => validateRedirectCode(200)).toThrow(NpmValidationError);

    expect(validateSettingId('default-site')).toBe('default-site');
    expect(() => validateSettingId('../etc')).toThrow(NpmValidationError);

    expect(validateEmail('admin@example.com')).toBe('admin@example.com');
    expect(() => validateEmail('not-an-email')).toThrow(NpmValidationError);
    expect(() => validateEmail('a@b.com\n')).toThrow(NpmValidationError);
  });

  it('REQ-003 validates hostnames, wildcards, IPs, domain lists, paths and CIDRs', () => {
    expect(validateHostname('app.example.com.')).toBe('app.example.com.');
    expect(validateHostname('*.example.com', true)).toBe('*.example.com');
    expect(() => validateHostname('')).toThrow(NpmValidationError);
    expect(() => validateHostname('https://app.example.com')).toThrow(NpmValidationError);
    expect(() => validateHostname('a.*.example.com', true)).toThrow(NpmValidationError);
    expect(() => validateHostname('*.example.com', false)).toThrow(NpmValidationError);
    expect(() => validateHostname('a'.repeat(255))).toThrow(NpmValidationError);
    expect(() => validateHostname('-bad.example.com')).toThrow(NpmValidationError);

    expect(validateHostOrIp('10.0.0.5')).toBe('10.0.0.5');
    expect(validateHostOrIp('2001:db8::1')).toBe('2001:db8::1');
    expect(validateHostOrIp('backend.internal')).toBe('backend.internal');
    expect(() => validateHostOrIp('bad host/path')).toThrow(NpmValidationError);

    expect(validateDomainNames(['App.Example.com', '*.sub.example.com'])).toEqual([
      'App.Example.com',
      '*.sub.example.com',
    ]);
    expect(() => validateDomainNames([])).toThrow(NpmValidationError);
    expect(() => validateDomainNames(['app.example.com', 'APP.EXAMPLE.COM.'])).toThrow(
      NpmValidationError
    );

    expect(validateLocationPath('/api/v1/health')).toBe('/api/v1/health');
    expect(() => validateLocationPath('no-leading-slash')).toThrow(NpmValidationError);
    expect(() => validateLocationPath('/bad;inject')).toThrow(NpmValidationError);

    expect(validateIpOrCidr('all')).toBe('all');
    expect(validateIpOrCidr('192.168.1.10')).toBe('192.168.1.10');
    expect(validateIpOrCidr('10.0.0.0/8')).toBe('10.0.0.0/8');
    expect(validateIpOrCidr('2001:db8::/32')).toBe('2001:db8::/32');
    expect(() => validateIpOrCidr('999.999.1.1')).toThrow(NpmValidationError);
    expect(() => validateIpOrCidr('10.0.0.0/33')).toThrow(NpmValidationError);
    expect(() => validateIpOrCidr('10.0.0.0/abc')).toThrow(NpmValidationError);
  });
});
