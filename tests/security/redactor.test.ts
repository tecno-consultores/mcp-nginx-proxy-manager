// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { describe, expect, it } from 'vitest';
import {
  REDACTED,
  SENSITIVE_KEYS,
  redactErrorMessage,
  redactOutbound,
} from '../../src/security/redactor.js';

describe('REQ-004 & REQ-037: Recursive Fail-Closed Exact-Key Redactor', () => {
  it('REQ-004 scrubs all nested sensitive keys and Basic/Bearer/PEM strings without mutating source objects', () => {
    const source = {
      id: 1,
      items: [{ username: 'alice', password: 'super-secret-password' }],
      meta: {
        dns_provider_credentials: 'dns_cloudflare_api_token = real-token',
        certificate_key: 'raw-key',
      },
      auth: {
        secret: 'totp-seed',
        otpauth_url: 'otpauth://totp/x',
        backup_codes: ['1111', '2222'],
        token: 'jwt-token',
        challenge_token: 'chal-tok',
        password_hash: '$2b$10$abc',
        private_key: 'pk',
        jwt: 'j',
        passphrase: 'pp',
        hash: 'h',
        authorization: 'Bearer raw',
        cookie: 'sid=123',
        'set-cookie': 'sid=456',
        cf_access_client_secret: 'cf-sec',
        'cf-access-client-secret': 'cf-hdr-sec',
        'CF-Access-Client-Secret': 'cf-hdr-upper',
        totp_secret: 'totp',
        api_key: 'ak',
        apikey: 'ak2',
        api_token: 'atok',
        access_token: 'at',
        refresh_token: 'rt',
        client_secret: 'cs',
        signing_secret: 'ss',
        npm_password: 'np',
      },
      note: 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig',
      basicNote: 'Authorization: Basic dXNlcjpwYXNzMTIz',
      pem: '-----BEGIN PRIVATE KEY-----\nMIIE...\n-----END PRIVATE KEY-----',
      nullVal: null,
      undefVal: undefined,
      flag: true,
    };

    const scrubbed = redactOutbound(source) as Record<string, any>;
    expect(SENSITIVE_KEYS.size).toBeGreaterThanOrEqual(27);
    expect(scrubbed.items[0].password).toBe(REDACTED);
    expect(scrubbed.meta.dns_provider_credentials).toBe(REDACTED);
    expect(scrubbed.meta.certificate_key).toBe(REDACTED);
    for (const k of Object.keys(source.auth)) {
      expect(scrubbed.auth[k]).toBe(REDACTED);
    }
    expect(scrubbed.note).toBe(`Authorization: Bearer ${REDACTED}`);
    expect(scrubbed.basicNote).toBe(`Authorization: Basic ${REDACTED}`);
    expect(scrubbed.pem).toBe(REDACTED);
    expect(scrubbed.nullVal).toBeNull();
    expect(scrubbed.flag).toBe(true);
    // Source remains untouched
    expect(source.items[0]!.password).toBe('super-secret-password');
  });

  it('REQ-004 preserves non-secret operational keys (code, credentials help, current, forward_http_code, key_type, pass_auth)', () => {
    const payload = {
      error: { code: 400, message: 'Bad request' },
      dns_provider: { id: 'cloudflare', credentials: 'dns_cloudflare_api_token = <token>' },
      version: { current: 'v2.17.1', latest: 'v2.17.1' },
      key_type: 'ecdsa',
      forward_http_code: 301,
      pass_auth: true,
    };
    expect(redactOutbound(payload)).toEqual(payload);
  });

  it('REQ-004 handles cyclic structures safely and fails closed on non-JSON-native objects', () => {
    const cyclic: Record<string, unknown> = { ok: 1, token: 'secret' };
    cyclic.self = cyclic;
    const out = redactOutbound(cyclic) as Record<string, unknown>;
    expect(out.token).toBe(REDACTED);
    expect(out.self).toBe(out);

    expect(() => redactOutbound(new Date())).toThrow(TypeError);
    expect(() => redactOutbound(new Map([['k', 'v']]))).toThrow(TypeError);
    expect(() => redactOutbound(Symbol('x'))).toThrow(TypeError);
    expect(redactErrorMessage('Failed with Bearer abcdef123456')).toBe(
      `Failed with Bearer ${REDACTED}`
    );
    expect(redactErrorMessage('Failed with Basic YWRtaW46c2VjcmV0')).toBe(
      `Failed with Basic ${REDACTED}`
    );
  });
});
