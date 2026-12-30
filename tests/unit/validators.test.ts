// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { describe, expect, it } from 'vitest';
import {
  EXIT_CONFIG,
  EXIT_NETWORK,
  EXIT_OK,
  EXIT_RUNTIME,
  EXIT_SECURITY,
  NpmApiError,
  NpmAuthError,
  NpmConfigError,
  NpmMcpError,
  NpmSecurityError,
  NpmTransportError,
  NpmValidationError,
} from '../../src/security/errors.js';
import {
  hasControlCharacters,
  validateDomainNames,
  validateEmail,
  validateForwardDomainName,
  validateForwardScheme,
  validateHostOrIp,
  validateHostname,
  validateIpOrCidr,
  validateLocationPath,
  validatePort,
  validatePositiveId,
  validateRedirectCode,
  validateSettingId,
  validateStrictUserId,
} from '../../src/security/validators.js';

describe('REQ-003, REQ-035 & REQ-037: Strict Input Validators & Typed Error Taxonomy', () => {
  it('REQ-003 verifies typed error hierarchy, exit codes, default codes, and optional HTTP status', () => {
    expect([EXIT_OK, EXIT_RUNTIME, EXIT_CONFIG, EXIT_NETWORK, EXIT_SECURITY]).toEqual([
      0, 1, 2, 4, 6,
    ]);
    const base = new NpmMcpError({ message: 'base', code: 'BASE', exitCode: 1 });
    expect(base.name).toBe('NpmMcpError');
    expect(base.code).toBe('BASE');
    expect(base.exitCode).toBe(1);
    expect(base.status).toBeUndefined();
    const withStatus = new NpmMcpError({ message: 's', code: 'S', exitCode: 4, status: 503 });
    expect(withStatus.status).toBe(503);

    const cfg = new NpmConfigError('bad cfg');
    expect(cfg.name).toBe('NpmConfigError');
    expect(cfg.code).toBe('CONFIG_ERROR');
    expect(cfg.exitCode).toBe(EXIT_CONFIG);
    expect(new NpmConfigError('x', 'CUSTOM_CFG').code).toBe('CUSTOM_CFG');

    const val = new NpmValidationError('bad val');
    expect(val.name).toBe('NpmValidationError');
    expect(val.code).toBe('VALIDATION_ERROR');
    expect(val.exitCode).toBe(EXIT_CONFIG);

    const sec = new NpmSecurityError('blocked');
    expect(sec.name).toBe('NpmSecurityError');
    expect(sec.code).toBe('SECURITY_BLOCKED');
    expect(sec.exitCode).toBe(EXIT_SECURITY);

    const auth = new NpmAuthError('unauthorized');
    expect(auth.name).toBe('NpmAuthError');
    expect(auth.code).toBe('AUTH_ERROR');
    expect(auth.exitCode).toBe(EXIT_NETWORK);
    expect(auth.status).toBeUndefined();
    expect(new NpmAuthError('denied', 401).status).toBe(401);

    const tr = new NpmTransportError('timeout');
    expect(tr.name).toBe('NpmTransportError');
    expect(tr.code).toBe('TRANSPORT_ERROR');
    expect(tr.exitCode).toBe(EXIT_NETWORK);
    expect(tr.status).toBeUndefined();
    expect(new NpmTransportError('bad gw', 'GW', 502).status).toBe(502);

    const api = new NpmApiError('not found', 404);
    expect(api.name).toBe('NpmApiError');
    expect(api.code).toBe('NPM_API_ERROR');
    expect(api.exitCode).toBe(EXIT_RUNTIME);
    expect(api.status).toBe(404);
  });

  it('REQ-003 detects control characters at exact ASCII boundaries', () => {
    expect(hasControlCharacters('clean-text')).toBe(false);
    expect(hasControlCharacters(' \x20\x7e')).toBe(false);
    expect(hasControlCharacters('\x1f')).toBe(true);
    expect(hasControlCharacters('bad\nline')).toBe(true);
    expect(hasControlCharacters('del\x7fchar')).toBe(true);
  });

  it('REQ-003, REQ-035 & REQ-037 validates IDs, strict user_id, ports, schemes, redirect codes, setting_ids and emails', () => {
    expect(validatePositiveId(1)).toBe(1);
    expect(validatePositiveId(Number.MAX_SAFE_INTEGER)).toBe(Number.MAX_SAFE_INTEGER);
    expect(() => validatePositiveId(0, 'host_id')).toThrow(/host_id must be a positive integer/);
    expect(() => validatePositiveId(1.5)).toThrow(/id must be a positive integer/);
    expect(() => validatePositiveId(Number.MAX_SAFE_INTEGER + 1)).toThrow(
      /id must be a positive integer/
    );
    expect(() => validatePositiveId(1e24, 'user_id')).toThrow(/user_id must be a positive integer/);
    expect(() => validatePositiveId(Number.POSITIVE_INFINITY)).toThrow(
      /id must be a positive integer/
    );

    expect(validateStrictUserId(42)).toBe('42');
    expect(validateStrictUserId('42')).toBe('42');
    expect(validateStrictUserId('me')).toBe('me');
    expect(validateStrictUserId(' ME ')).toBe('me');
    expect(() => validateStrictUserId('1\n')).toThrow(/control characters/);
    for (const bad of [
      0,
      -1,
      1.5,
      Number.MAX_SAFE_INTEGER + 1,
      '0',
      '999999999999999999999999',
      '9007199254740992',
      '../tokens',
      '1/2fa',
      'admin',
      '',
    ]) {
      expect(() => validateStrictUserId(bad)).toThrow(NpmValidationError);
    }

    expect(validatePort(1)).toBe(1);
    expect(validatePort(443)).toBe(443);
    expect(validatePort(65535)).toBe(65535);
    expect(() => validatePort(0, 'listen_port')).toThrow(/listen_port must be an integer/);
    expect(() => validatePort(65536)).toThrow(/port must be an integer/);
    expect(() => validatePort(80.5)).toThrow(NpmValidationError);

    expect(validateForwardScheme('http')).toBe('http');
    expect(validateForwardScheme('https')).toBe('https');
    expect(() => validateForwardScheme('ftp')).toThrow(/forward_scheme/);

    for (const code of [300, 301, 302, 303, 307, 308]) {
      expect(validateRedirectCode(code)).toBe(code);
    }
    expect(() => validateRedirectCode(200)).toThrow(/forward_http_code/);

    expect(validateSettingId('default-site')).toBe('default-site');
    expect(() => validateSettingId('../etc')).toThrow(/setting_id/);

    expect(validateEmail('admin@example.com')).toBe('admin@example.com');
    for (const badEmail of [
      'not-an-email',
      '@example.com',
      'a@',
      'a@nodot',
      'a@b..com',
      'a@.example.com',
      'a@example.com.',
      'a b@example.com',
      'a@b@example.com',
      'a@b.com\n',
    ]) {
      expect(() => validateEmail(badEmail)).toThrow(/valid email address/);
    }
  });

  it('REQ-003 & REQ-037 validates hostnames, wildcards, IPs, domain lists, paths and CIDRs at exact boundaries', () => {
    expect(validateHostname('app.example.com.')).toBe('app.example.com.');
    expect(validateHostname('*.example.com', true)).toBe('*.example.com');
    expect(validateHostname('123.example.com')).toBe('123.example.com');
    expect(validateHostname('0x7f.example.com')).toBe('0x7f.example.com');
    expect(validateHostname(`${'a'.repeat(63)}.example.com`)).toBe(`${'a'.repeat(63)}.example.com`);
    const max253 = `${'a'.repeat(63)}.${'b'.repeat(63)}.${'c'.repeat(63)}.${'d'.repeat(61)}`;
    expect(max253.length).toBe(253);
    expect(validateHostname(max253)).toBe(max253);
    expect(() => validateHostname(`${max253}x`)).toThrow(/1 and 253/);
    expect(() => validateHostname('')).toThrow(/1 and 253/);
    expect(() => validateHostname('*..', true)).toThrow(/1 and 253/);
    expect(() => validateHostname('*.', true)).toThrow(/wildcards/);
    expect(() => validateHostname('https://app.example.com')).toThrow(/URL syntax/);
    expect(() => validateHostname('app.example.com/path')).toThrow(/URL syntax/);
    expect(() => validateHostname('app.example.com?q=1')).toThrow(/URL syntax/);
    expect(() => validateHostname('app.example.com#frag')).toThrow(/URL syntax/);
    expect(() => validateHostname('app.example.com\n')).toThrow(/URL syntax/);
    expect(() => validateHostname('a.*.example.com', true)).toThrow(/wildcards/);
    expect(() => validateHostname('*.example.com', false)).toThrow(/wildcards/);
    expect(() => validateHostname('1.2.3.4')).toThrow(/invalid DNS label/);
    for (const inetAtonHost of [
      '123',
      '2130706433',
      '0x7f000001',
      '0X7F000001',
      '017700000001',
      '0x7f.0.0.1',
      '127.0.0.0x1',
      '0177.0.0.1',
      '127.1',
      '127.0.1',
      '0x7f.1',
    ]) {
      expect(() => validateHostname(inetAtonHost), `hostname ${inetAtonHost}`).toThrow(
        /invalid DNS label/
      );
      expect(() => validateHostOrIp(inetAtonHost), `hostOrIp ${inetAtonHost}`).toThrow(
        NpmValidationError
      );
      expect(
        () => validateForwardDomainName(`${inetAtonHost}:80/app`),
        `forward ${inetAtonHost}`
      ).toThrow(NpmValidationError);
    }
    expect(() => validateHostname('*.123', true)).toThrow(/invalid DNS label/);
    expect(() => validateHostname('*.0x7f.0.0.1', true)).toThrow(/invalid DNS label/);
    expect(() => validateHostname('-bad.example.com')).toThrow(/invalid DNS label/);
    expect(() => validateHostname('bad-.example.com')).toThrow(/invalid DNS label/);
    expect(() => validateHostname('a..example.com')).toThrow(/invalid DNS label/);
    expect(() => validateHostname(`${'a'.repeat(64)}.example.com`)).toThrow(/invalid DNS label/);

    expect(validateForwardDomainName('example.com')).toBe('example.com');
    expect(validateForwardDomainName('example.com:8443/app')).toBe('example.com:8443/app');
    expect(validateForwardDomainName('  app.example.com:8443/v1  ')).toBe(
      'app.example.com:8443/v1'
    );
    expect(validateForwardDomainName('[2001:db8::1]:8443/app')).toBe('[2001:db8::1]:8443/app');
    expect(validateForwardDomainName('[::1]')).toBe('[::1]');
    expect(validateForwardDomainName('10.0.0.5:8080/api')).toBe('10.0.0.5:8080/api');
    expect(() => validateForwardDomainName('')).toThrow(/forward_domain_name is invalid/);
    expect(() => validateForwardDomainName('a'.repeat(254))).toThrow(
      /forward_domain_name is invalid/
    );
    expect(() => validateForwardDomainName('app.example.com\n')).toThrow(
      /forward_domain_name is invalid/
    );
    expect(() => validateForwardDomainName('bad host')).toThrow(/forbidden characters/);
    expect(() => validateForwardDomainName('app.example.com;inject')).toThrow(
      /forbidden characters/
    );
    expect(() => validateForwardDomainName('app.example.com\\x')).toThrow(/forbidden characters/);
    expect(() => validateForwardDomainName('app{1}.example.com')).toThrow(/forbidden characters/);
    expect(() => validateForwardDomainName('example.com:80@evil.com')).toThrow(
      /forbidden characters/
    );
    expect(() => validateForwardDomainName('example.com/"$arg_x')).toThrow(/forbidden characters/);
    expect(() => validateForwardDomainName("example.com/'quoted")).toThrow(/forbidden characters/);
    expect(() => validateForwardDomainName('example.com/$var')).toThrow(/forbidden characters/);
    expect(() => validateForwardDomainName('app[1].example.com')).toThrow(/forbidden characters/);
    expect(() => validateForwardDomainName('[]')).toThrow(/forbidden characters/);
    expect(() => validateForwardDomainName('example.com:99999')).toThrow(
      /integer between 1 and 65535/
    );
    expect(() => validateForwardDomainName('example.com:notaport')).toThrow(
      /integer between 1 and 65535/
    );
    expect(() => validateForwardDomainName('example.com:')).toThrow(/integer between 1 and 65535/);
    expect(() => validateForwardDomainName('example.com:0')).toThrow(/integer between 1 and 65535/);
    expect(() => validateForwardDomainName('2001:db8::1')).toThrow(/brackets/);
    expect(() => validateForwardDomainName('[not-ipv6]:80')).toThrow(
      /forward_domain_name is invalid/
    );
    expect(() => validateForwardDomainName('[::1]extra')).toThrow(/forward_domain_name is invalid/);
    expect(() => validateForwardDomainName('[::1]:80]')).toThrow(/forward_domain_name is invalid/);
    expect(() => validateForwardDomainName('example.com/../etc')).toThrow(/traversal/);

    expect(validateHostOrIp('10.0.0.5')).toBe('10.0.0.5');
    expect(validateHostOrIp('2001:db8::1')).toBe('2001:db8::1');
    expect(validateHostOrIp('backend.internal')).toBe('backend.internal');
    expect(() => validateHostOrIp('bad host/path', 'forward_host')).toThrow(
      /forward_host is invalid/
    );

    expect(validateDomainNames(['App.Example.com', '*.sub.example.com'])).toEqual([
      'App.Example.com',
      '*.sub.example.com',
    ]);
    expect(() => validateDomainNames([])).toThrow(/at least one domain/);
    expect(() => validateDomainNames(['app.example.com', 'APP.EXAMPLE.COM.'])).toThrow(
      /duplicate entry/
    );

    expect(validateLocationPath('/api/v1/health')).toBe('/api/v1/health');
    expect(() => validateLocationPath('no-leading-slash')).toThrow(/starting with "\/"/);
    expect(() => validateLocationPath('/bad;inject')).toThrow(/starting with "\/"/);
    expect(() => validateLocationPath('/%zz')).toThrow(/percent-encoding/);
    expect(() => validateLocationPath('/a/./b')).toThrow(/traversal/);
    expect(() => validateLocationPath('/a/../b')).toThrow(/traversal/);
    expect(() => validateLocationPath('/a%0ab')).toThrow(/traversal/);

    expect(validateIpOrCidr('all')).toBe('all');
    expect(validateIpOrCidr('192.168.1.10')).toBe('192.168.1.10');
    expect(validateIpOrCidr('0.0.0.0/0')).toBe('0.0.0.0/0');
    expect(validateIpOrCidr('10.0.0.0/32')).toBe('10.0.0.0/32');
    expect(validateIpOrCidr('2001:db8::/0')).toBe('2001:db8::/0');
    expect(validateIpOrCidr('2001:db8::/128')).toBe('2001:db8::/128');
    expect(() => validateIpOrCidr('999.999.1.1')).toThrow(/Invalid IP address/);
    expect(() => validateIpOrCidr('bad/8')).toThrow(/Invalid CIDR range/);
    expect(() => validateIpOrCidr('10.0.0.0/33')).toThrow(/Invalid CIDR range/);
    expect(() => validateIpOrCidr('2001:db8::/129')).toThrow(/Invalid CIDR range/);
    expect(() => validateIpOrCidr('10.0.0.0/abc')).toThrow(/Invalid CIDR range/);
  });
});
