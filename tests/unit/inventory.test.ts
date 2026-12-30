// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  DEFAULT_PROXY_DEFAULTS,
  loadRuntimeConfig,
  normalizeNpmUrl,
  parseBoolEnv,
  parseCsvEnv,
} from '../../src/config/inventory.js';
import { EXIT_SECURITY, NpmConfigError, NpmSecurityError } from '../../src/security/errors.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-npm-inv-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe('REQ-001, REQ-002, REQ-031, REQ-032, REQ-034, REQ-035 & REQ-037: Config & Multi-Instance Fleet Inventory', () => {
  it('REQ-001, REQ-031, REQ-032, REQ-034, REQ-035 & REQ-037 loads single-instance HTTP/HTTPS and v1.2.0 security env vars', () => {
    const httpCfg = loadRuntimeConfig({
      NPM_URL: 'http://192.168.1.50:81/api/',
      NPM_EMAIL: 'agent@example.com',
      NPM_PASSWORD: 'secret-value',
      NPM_PROTECTED_DOMAINS: 'npm.example.com, *.core.example.com',
      NPM_TOTP_SECRET: 'JBSWY3DPEHPK3PXP',
      CF_ACCESS_CLIENT_ID: 'cf-id',
      CF_ACCESS_CLIENT_SECRET: 'cf-sec',
      NPM_TLS_CA_FILE: '/etc/ssl/ca.pem',
      NPM_TLS_FINGERPRINT_SHA256: 'aa:'.repeat(31) + 'bb',
      NPM_LOG_DIR: '/var/log/npm',
      NPM_OUTPUT_DIR: '/tmp/npm-out',
      NPM_BASELINE_PUBKEY_PATH: '/etc/npm/baseline.pub.pem',
      NPM_PLAN_SIGNING_SECRET: 's'.repeat(40),
      NPM_TIMEOUT_MS: '20000',
    });
    const inst = httpCfg.instances.get('default')!;
    expect(inst.url).toBe('http://192.168.1.50:81');
    expect(inst.protectedDomains).toEqual([
      '192.168.1.50',
      'npm.example.com',
      '*.core.example.com',
    ]);
    expect(inst.tlsFingerprintSha256).toBe('aa'.repeat(31) + 'bb');
    expect(inst.cfAccessClientId).toBe('cf-id');
    expect(inst.totpSecret).toBe('JBSWY3DPEHPK3PXP');
    expect(inst.logDir).toBe('/var/log/npm');
    expect(inst.timeoutMs).toBe(20000);
    expect(httpCfg.allowWrites).toBe(false);
    expect(httpCfg.toolsetProfile).toBe('sre-ro');
    expect(httpCfg.protectedDomainsExplicit).toBe(true);
    expect(httpCfg.outputDir).toBe('/tmp/npm-out');
    expect(httpCfg.baselinePubkeyPath).toBe('/etc/npm/baseline.pub.pem');
    expect(httpCfg.planSigningSecret).toBe('s'.repeat(40));

    const warnings: string[] = [];
    const httpsCfg = loadRuntimeConfig(
      {
        NPM_URL: 'https://npm.prod.example.com',
        NPM_EMAIL: 'agent@example.com',
        NPM_PASSWORD: 'secret-value',
        NPM_TOOLSET_PROFILE: 'full',
        NPM_APPROVAL_MODE: 'code-only',
        NPM_ALLOW_WRITES: 'true',
        NPM_ALLOW_ADVANCED_CONFIG: 'yes',
        NPM_ALLOW_ACCOUNT_MUTATION: '1',
        NPM_ALLOW_CERT_EXPORT: 'on',
        NPM_ALLOW_PROTECTED_DOMAIN_OVERRIDE: 'true',
        NPM_OFFLINE: '0',
        NPM_TOOLS_ALLOW: 'npm_list_*',
        NPM_TOOLS_DENY: 'npm_delete_*',
      },
      (m) => warnings.push(m)
    );
    expect(httpsCfg.instances.get('default')!.url).toBe('https://npm.prod.example.com');
    expect(httpsCfg.toolsetProfile).toBe('full');
    expect(httpsCfg.approvalMode).toBe('code-only');
    expect(httpsCfg.allowWrites).toBe(true);
    expect(httpsCfg.allowAdvancedConfig).toBe(true);
    expect(httpsCfg.allowAccountMutation).toBe(true);
    expect(httpsCfg.allowCertExport).toBe(true);
    expect(httpsCfg.allowProtectedDomainOverride).toBe(true);
    expect(httpsCfg.toolsAllow).toEqual(['npm_list_*']);
    expect(httpsCfg.toolsDeny).toEqual(['npm_delete_*']);
    expect(warnings).toEqual([]);

    // Deprecated alias emits stderr warning
    const deprecatedWarnings: string[] = [];
    const deprecatedCfg = loadRuntimeConfig(
      {
        NPM_URL: 'http://127.0.0.1:81',
        NPM_EMAIL: 'a@b.com',
        NPM_PASSWORD: 'p',
        NPM_ALLOW_SELF_MUTATION: 'true',
      },
      (m) => deprecatedWarnings.push(m)
    );
    expect(deprecatedCfg.allowProtectedDomainOverride).toBe(true);
    expect(deprecatedWarnings.join('\n')).toMatch(/deprecated/i);

    // Weak NPM_PLAN_SIGNING_SECRET (< 32 chars) fails closed with NpmSecurityError
    expect(() =>
      loadRuntimeConfig({
        NPM_URL: 'http://127.0.0.1:81',
        NPM_EMAIL: 'a@b.com',
        NPM_PASSWORD: 'p',
        NPM_PLAN_SIGNING_SECRET: 'short-secret',
      })
    ).toThrow(NpmSecurityError);
  });

  it('REQ-001 loads chmod 0600 multi-instance YAML inventory with split *_env refs', () => {
    const dir = makeTempDir();
    const invPath = path.join(dir, 'fleet.yaml');
    fs.writeFileSync(
      invPath,
      [
        'default_instance: prod',
        'instances:',
        '  homelab:',
        '    url: http://10.0.0.10:81',
        '    email: lab@example.com',
        '    password_env: LAB_PASS',
        '    allow_writes: false',
        '    log_dir: /data/logs',
        '  prod:',
        '    url: https://npm.corp.example.com',
        '    email: prod@example.com',
        '    password_env: PROD_PASS',
        '    totp_secret_env: PROD_TOTP',
        '    cf_access_client_id_env: CF_ID',
        '    cf_access_client_secret_env: CF_SEC',
        '    tls_ca_file: /etc/ssl/corp-ca.pem',
        '    tls_fingerprint_sha256: ' + 'ab'.repeat(32),
        '    timeout_ms: 25000',
        '    allow_writes: true',
        '    protected_domains:',
        '      - gateway.corp.example.com',
        '    proxy_defaults:',
        '      caching_enabled: true',
      ].join('\n'),
      { mode: 0o600 }
    );

    const cfg = loadRuntimeConfig({
      NPM_INVENTORY_FILE: invPath,
      LAB_PASS: 'lab-pass',
      PROD_PASS: 'prod-pass',
      PROD_TOTP: 'JBSWY3DPEHPK3PXP',
      CF_ID: 'cf-client-id',
      CF_SEC: 'cf-client-sec',
    });
    expect(cfg.defaultInstanceId).toBe('prod');
    expect(cfg.instances.size).toBe(2);
    expect(cfg.protectedDomainsExplicit).toBe(true);
    const prod = cfg.instances.get('prod')!;
    expect(prod.allowWrites).toBe(true);
    expect(prod.proxyDefaults.caching_enabled).toBe(true);
    expect(prod.proxyDefaults.block_exploits).toBe(DEFAULT_PROXY_DEFAULTS.block_exploits);
    expect(prod.protectedDomains).toEqual(['npm.corp.example.com', 'gateway.corp.example.com']);
    expect(cfg.instances.get('homelab')!.logDir).toBe('/data/logs');
  });

  it('REQ-002 fails closed with exit code 6 on 0644 inventory or cleartext secret fields', () => {
    const dir = makeTempDir();
    const widePath = path.join(dir, 'wide.yaml');
    fs.writeFileSync(widePath, 'instances: {}\n', { mode: 0o644 });
    fs.chmodSync(widePath, 0o644);
    try {
      loadRuntimeConfig({ NPM_INVENTORY_FILE: widePath });
      expect.unreachable('should fail on 0644');
    } catch (err) {
      expect(err).toBeInstanceOf(NpmSecurityError);
      expect((err as NpmSecurityError).exitCode).toBe(EXIT_SECURITY);
    }

    const clearPath = path.join(dir, 'cleartext.yaml');
    fs.writeFileSync(
      clearPath,
      'instances:\n  a:\n    url: http://127.0.0.1:81\n    email: a@b.com\n    password: leaked\n',
      { mode: 0o600 }
    );
    expect(() => loadRuntimeConfig({ NPM_INVENTORY_FILE: clearPath })).toThrow(NpmSecurityError);

    const rootClear = path.join(dir, 'root-clear.yaml');
    fs.writeFileSync(rootClear, 'token: leaked\ninstances: {}\n', { mode: 0o600 });
    expect(() => loadRuntimeConfig({ NPM_INVENTORY_FILE: rootClear })).toThrow(NpmSecurityError);

    for (const secretKey of [
      'api_key',
      'apikey',
      'access_token',
      'refresh_token',
      'npm_password',
      'cf-access-client-secret',
    ]) {
      const p = path.join(dir, `clear-${secretKey}.yaml`);
      fs.writeFileSync(
        p,
        `instances:\n  a:\n    url: http://127.0.0.1:81\n    email: a@b.com\n    ${secretKey}: leaked\n`,
        { mode: 0o600 }
      );
      expect(() => loadRuntimeConfig({ NPM_INVENTORY_FILE: p }), secretKey).toThrow(
        NpmSecurityError
      );
    }
  });

  it('REQ-001 validates config edge cases and helpers', () => {
    expect(parseBoolEnv(undefined, true)).toBe(true);
    expect(parseBoolEnv('no', true)).toBe(false);
    expect(parseBoolEnv('off', true)).toBe(false);
    expect(() => parseBoolEnv('maybe', false)).toThrow(NpmConfigError);
    expect(parseCsvEnv(' a, , b ')).toEqual(['a', 'b']);
    expect(parseCsvEnv(undefined)).toEqual([]);
    expect(normalizeNpmUrl('http://127.0.0.1:81/api').baseUrl).toBe('http://127.0.0.1:81');
    expect(normalizeNpmUrl('http://[::1]:81/').host).toBe('::1');
    expect(() => normalizeNpmUrl('http://user:pass@127.0.0.1:81')).toThrow(NpmSecurityError);
    expect(() => normalizeNpmUrl('')).toThrow(NpmConfigError);
    expect(() => normalizeNpmUrl('not-a-url')).toThrow(NpmConfigError);
    expect(() => normalizeNpmUrl('ftp://host:81')).toThrow(NpmConfigError);
    expect(() => normalizeNpmUrl('http://127.0.0.1:81?foo=1')).toThrow(NpmConfigError);
    expect(() => normalizeNpmUrl('http://127.0.0.1:81#frag')).toThrow(NpmConfigError);

    expect(() =>
      loadRuntimeConfig({ NPM_URL: 'http://127.0.0.1:81', NPM_EMAIL: 'a@b.com' })
    ).toThrow(NpmConfigError);
    expect(() =>
      loadRuntimeConfig({
        NPM_URL: 'http://127.0.0.1:81',
        NPM_EMAIL: 'a@b.com',
        NPM_PASSWORD: 'p',
        NPM_TIMEOUT_MS: '50',
      })
    ).toThrow(NpmConfigError);
    expect(() =>
      loadRuntimeConfig({
        NPM_URL: 'http://127.0.0.1:81',
        NPM_EMAIL: 'a@b.com',
        NPM_PASSWORD: 'p',
        NPM_TLS_FINGERPRINT_SHA256: 'bad',
      })
    ).toThrow(NpmConfigError);
    expect(() =>
      loadRuntimeConfig({
        NPM_URL: 'http://127.0.0.1:81',
        NPM_EMAIL: 'a@b.com',
        NPM_PASSWORD: 'p',
        NPM_TOOLSET_PROFILE: 'invalid',
      })
    ).toThrow(NpmConfigError);
    expect(() =>
      loadRuntimeConfig({
        NPM_URL: 'http://127.0.0.1:81',
        NPM_EMAIL: 'a@b.com',
        NPM_PASSWORD: 'p',
        NPM_APPROVAL_MODE: 'invalid',
      })
    ).toThrow(NpmConfigError);
  });

  it('REQ-001 validates malformed inventory structures', () => {
    const dir = makeTempDir();
    const writeInv = (name: string, content: string): string => {
      const p = path.join(dir, name);
      fs.writeFileSync(p, content, { mode: 0o600 });
      return p;
    };

    expect(() => loadRuntimeConfig({ NPM_INVENTORY_FILE: writeInv('arr.yaml', '- a\n') })).toThrow(
      NpmConfigError
    );
    expect(() =>
      loadRuntimeConfig({ NPM_INVENTORY_FILE: writeInv('noinst.yaml', 'foo: bar\n') })
    ).toThrow(NpmConfigError);
    expect(() =>
      loadRuntimeConfig({ NPM_INVENTORY_FILE: writeInv('empty.yaml', 'instances: {}\n') })
    ).toThrow(NpmConfigError);
    expect(() =>
      loadRuntimeConfig({ NPM_INVENTORY_FILE: writeInv('badent.yaml', 'instances:\n  a: "str"\n') })
    ).toThrow(NpmConfigError);
    expect(() =>
      loadRuntimeConfig({
        NPM_INVENTORY_FILE: writeInv(
          'noref.yaml',
          'instances:\n  a:\n    url: http://127.0.0.1:81\n    email: a@b.com\n'
        ),
      })
    ).toThrow(NpmConfigError);
    expect(() =>
      loadRuntimeConfig({
        NPM_INVENTORY_FILE: writeInv(
          'unsetenv.yaml',
          'instances:\n  a:\n    url: http://127.0.0.1:81\n    email: a@b.com\n    password_env: MISSING_VAR\n'
        ),
      })
    ).toThrow(NpmConfigError);
    expect(() =>
      loadRuntimeConfig({
        NPM_INVENTORY_FILE: writeInv(
          'baddef.yaml',
          'default_instance: ghost\ninstances:\n  a:\n    url: http://127.0.0.1:81\n    email: a@b.com\n    password_env: OK_PASS\n'
        ),
        OK_PASS: 'pw',
      })
    ).toThrow(NpmConfigError);
    expect(() =>
      loadRuntimeConfig({
        NPM_INVENTORY_FILE: writeInv(
          'badpd.yaml',
          'instances:\n  a:\n    url: http://127.0.0.1:81\n    email: a@b.com\n    password_env: OK_PASS\n    proxy_defaults:\n      ssl_forced: "yes"\n'
        ),
        OK_PASS: 'pw',
      })
    ).toThrow(NpmConfigError);
    expect(() =>
      loadRuntimeConfig({
        NPM_INVENTORY_FILE: writeInv(
          'badto.yaml',
          'instances:\n  a:\n    url: http://127.0.0.1:81\n    email: a@b.com\n    password_env: OK_PASS\n    timeout_ms: 50\n'
        ),
        OK_PASS: 'pw',
      })
    ).toThrow(NpmConfigError);

    const autoDefault = loadRuntimeConfig({
      NPM_INVENTORY_FILE: writeInv(
        'autodef.yaml',
        [
          'instances:',
          '  first:',
          '    url: http://127.0.0.1:81',
          '    email: a@b.com',
          '    password_env: OK_PASS',
          '    totp_secret_env: BLANK_TOTP',
          '    cf_access_client_id_env: constructor',
          '    cf_access_client_secret_env: UNDEF_VAR',
        ].join('\n')
      ),
      OK_PASS: 'pw',
      BLANK_TOTP: '   ',
      UNDEF_VAR: undefined,
    });
    expect(autoDefault.defaultInstanceId).toBe('first');
    expect(autoDefault.protectedDomainsExplicit).toBe(false);
    expect(autoDefault.instances.get('first')!.totpSecret).toBeUndefined();
    expect(autoDefault.instances.get('first')!.cfAccessClientId).toBeUndefined();
    expect(autoDefault.instances.get('first')!.cfAccessClientSecret).toBeUndefined();

    // Prototype property names in password_env must be rejected via Object.hasOwn
    expect(() =>
      loadRuntimeConfig({
        NPM_INVENTORY_FILE: writeInv(
          'proto.yaml',
          'instances:\n  a:\n    url: http://127.0.0.1:81\n    email: a@b.com\n    password_env: toString\n'
        ),
      })
    ).toThrow(NpmConfigError);

    // Invalid YAML syntax throws redacted NpmConfigError (exit 2, no secret leak)
    const badYamlPath = writeInv('syntax.yaml', 'instances: [unclosed Bearer secretleak123456\n');
    try {
      loadRuntimeConfig({ NPM_INVENTORY_FILE: badYamlPath });
      expect.unreachable('expected NpmConfigError');
    } catch (err) {
      expect(err).toBeInstanceOf(NpmConfigError);
      expect((err as NpmConfigError).message).toContain('[REDACTED]');
      expect((err as NpmConfigError).message).not.toContain('secretleak123456');
    }

    // Invalid YAML instance IDs (blank, whitespace, control characters) rejected with NpmConfigError
    for (const [name, badIdYaml] of [
      ['empty-id.yaml', 'instances:\n  "":\n    url: http://127.0.0.1:81\n'],
      ['blank-id.yaml', 'instances:\n  "   ":\n    url: http://127.0.0.1:81\n'],
      ['space-id.yaml', 'instances:\n  "prod edge":\n    url: http://127.0.0.1:81\n'],
      ['ctrl-id.yaml', 'instances:\n  "prod\\x1f":\n    url: http://127.0.0.1:81\n'],
    ] as const) {
      expect(
        () => loadRuntimeConfig({ NPM_INVENTORY_FILE: writeInv(name, badIdYaml) }),
        name
      ).toThrow(NpmConfigError);
    }

    // PA-R2F-02: Strict type validation on optional inventory fields & protected_domains
    for (const [name, fieldYaml] of [
      ['pd-str.yaml', 'protected_domains: "*.critical.example.com"'],
      ['pd-num-item.yaml', 'protected_domains:\n      - 123'],
      ['pd-blank-item.yaml', 'protected_domains:\n      - "   "'],
      ['ca-num.yaml', 'tls_ca_file: 42'],
      ['fp-arr.yaml', 'tls_fingerprint_sha256: [abc]'],
      ['log-bool.yaml', 'log_dir: true'],
      ['totp-num.yaml', 'totp_secret_env: 99'],
      ['cfid-obj.yaml', 'cf_access_client_id_env: {}'],
      ['cfsec-arr.yaml', 'cf_access_client_secret_env: []'],
    ] as const) {
      const yaml = `instances:\n  a:\n    url: http://127.0.0.1:81\n    email: a@b.com\n    password_env: OK_PASS\n    ${fieldYaml}\n`;
      expect(
        () => loadRuntimeConfig({ NPM_INVENTORY_FILE: writeInv(name, yaml), OK_PASS: 'pw' }),
        name
      ).toThrow(NpmConfigError);
    }

    // Blank optional string fields normalize cleanly to undefined
    const blankExtras = loadRuntimeConfig({
      NPM_INVENTORY_FILE: writeInv(
        'blank-extras.yaml',
        'instances:\n  a:\n    url: http://127.0.0.1:81\n    email: a@b.com\n    password_env: OK_PASS\n    tls_ca_file: "   "\n    log_dir: ""\n'
      ),
      OK_PASS: 'pw',
    });
    expect(blankExtras.instances.get('a')!.tlsCaFile).toBeUndefined();
    expect(blankExtras.instances.get('a')!.logDir).toBeUndefined();
  });
});
