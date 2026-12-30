// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { describe, expect, it } from 'vitest';
import { GuardrailRefusalError } from '../../src/security/guardrails.js';
import { buildDualToolResult, buildExceptionToolResult } from '../../src/server/outputEnvelope.js';
import { isToolVisible, matchesAnyGlob } from '../../src/server/toolProfiles.js';
import { filterClientCollection } from '../../src/tools/collectionFilter.js';

describe('REQ-014 & REQ-019: Tool Profiles, Glob Filtering, Client Collection Filter & Dual Output Envelope', () => {
  it('REQ-014 evaluates glob patterns and profile/allow/deny tool visibility rules accurately', () => {
    expect(matchesAnyGlob('npm_list_proxy_hosts', ['npm_list_*'])).toBe(true);
    expect(matchesAnyGlob('npm_list_proxy_hosts', ['*_proxy_*'])).toBe(true);
    expect(matchesAnyGlob('npm_list_proxy_hosts', ['npm_*_missing_*'])).toBe(false);
    expect(matchesAnyGlob('ab_cd', ['ab*cd'])).toBe(true);
    expect(matchesAnyGlob('ab_xy', ['ab*cd'])).toBe(false);
    expect(matchesAnyGlob('xy_cd', ['ab*cd'])).toBe(false);
    expect(matchesAnyGlob('a_b_a', ['a*b*b'])).toBe(false);
    expect(matchesAnyGlob('npm_list_proxy_hosts', ['exact'])).toBe(false);
    expect(matchesAnyGlob('npm_list_proxy_hosts', ['npm_list_proxy_hosts'])).toBe(true);
    expect(matchesAnyGlob('npm_list_proxy_hosts', ['*'])).toBe(true);
    expect(matchesAnyGlob('npm_list_proxy_hosts', [])).toBe(false);

    expect(
      isToolVisible({
        name: 'npm_create_proxy_host',
        group: 'proxy-ops',
        profile: 'sre-ro',
        allow: [],
        deny: [],
      })
    ).toBe(false);
    expect(
      isToolVisible({
        name: 'npm_create_proxy_host',
        group: 'proxy-ops',
        profile: 'proxy-ops',
        allow: [],
        deny: [],
      })
    ).toBe(true);
    expect(
      isToolVisible({
        name: 'npm_request_certificate',
        group: 'tls-ops',
        profile: 'tls-ops',
        allow: [],
        deny: [],
      })
    ).toBe(true);
    expect(
      isToolVisible({
        name: 'npm_plan_destructive_change',
        group: 'full',
        profile: 'full',
        allow: [],
        deny: [],
      })
    ).toBe(true);
    expect(
      isToolVisible({
        name: 'npm_list_proxy_hosts',
        group: 'sre-ro',
        profile: 'sre-ro',
        allow: ['npm_get_*'],
        deny: [],
      })
    ).toBe(false);
    expect(
      isToolVisible({
        name: 'npm_list_proxy_hosts',
        group: 'sre-ro',
        profile: 'sre-ro',
        allow: ['npm_list_*'],
        deny: ['*proxy*'],
      })
    ).toBe(false);
    expect(
      isToolVisible({
        name: 'npm_list_proxy_hosts',
        group: 'sre-ro',
        profile: 'sre-ro',
        allow: ['npm_list_*'],
        deny: ['*cert*'],
      })
    ).toBe(true);
  });

  it('REQ-014 filters and paginates client collections with compact mode, enabled flags, and domain substring', () => {
    const items = [
      { id: 1, domain_names: ['a.example.com'], enabled: 1, advanced_config: 'x', meta: {} },
      { id: 2, domain_names: ['b.example.com'], enabled: false, forward_host: '10.0.0.2' },
      { id: 3, nice_name: 'no-domains', enabled: true },
    ];
    const domainOnly = filterClientCollection(items, { domain: 'A.EXAMPLE.COM', enabled: true });
    expect(domainOnly.total).toBe(1);
    expect(domainOnly.returned).toBe(1);
    expect(domainOnly.items[0]?.id).toBe(1);

    const disabledOnly = filterClientCollection(items, { enabled: false });
    expect(disabledOnly.total).toBe(1);
    expect(disabledOnly.items[0]?.id).toBe(2);

    const paged = filterClientCollection(items, {
      compact: true,
      compactKeys: ['id', 'domain_names'],
      limit: 1,
      offset: 1,
    });
    expect(paged.total).toBe(3);
    expect(paged.returned).toBe(1);
    expect(paged.items[0]?.id).toBe(2);
    expect(paged.items[0]?.forward_host).toBeUndefined();
  });

  it('REQ-019 builds dual content+structuredContent envelopes for OK, REFUSED, and ERROR exceptions', () => {
    const okEnv = buildDualToolResult({
      ok: true,
      tool: 'npm_test',
      status: 'OK',
      summary: 'all good',
      data: { v: 1, password: 'secret-value' },
      warnings: ['minor note'],
    });
    expect(okEnv.isError).toBeUndefined();
    expect(okEnv.content).toHaveLength(1);
    expect(okEnv.content[0]!.type).toBe('text');
    expect(JSON.parse(okEnv.content[0]!.text)).toEqual(okEnv.structuredContent);
    expect(JSON.stringify(okEnv.structuredContent)).not.toContain('secret-value');
    expect(okEnv.structuredContent.warnings).toEqual(['minor note']);

    const refEnv = buildExceptionToolResult(
      'npm_test',
      new GuardrailRefusalError({ control: 'S1', message: 'blocked', remedy: 'fix it' })
    );
    expect(refEnv.isError).toBeUndefined();
    expect(refEnv.structuredContent.ok).toBe(false);
    expect(refEnv.structuredContent.status).toBe('REFUSED');
    expect(refEnv.structuredContent.summary).toBe('blocked');
    expect(refEnv.structuredContent.data).toEqual({ control: 'S1', remedy: 'fix it' });
    expect(refEnv.structuredContent.warnings).toEqual([]);

    const errEnv = buildExceptionToolResult('npm_test', new Error('Bearer secret123456 failed'));
    expect(errEnv.isError).toBe(true);
    expect(errEnv.structuredContent.ok).toBe(false);
    expect(errEnv.structuredContent.status).toBe('ERROR');
    expect(errEnv.structuredContent.summary).toContain('[REDACTED]');
    expect(errEnv.structuredContent.summary).not.toContain('secret123456');

    const nonErr = buildExceptionToolResult('npm_test', 'raw string error');
    expect(nonErr.isError).toBe(true);
    expect(nonErr.structuredContent.ok).toBe(false);
    expect(nonErr.structuredContent.summary).toBe('raw string error');
    expect(nonErr.structuredContent.data).toEqual({ error: 'raw string error' });
    expect(nonErr.structuredContent.warnings).toEqual([]);

    // R2-PB-07: Empty Error('') / AggregateError([], '') / blank strings never fail Zod min(1)
    const emptyErr = buildExceptionToolResult('npm_test', new Error(''));
    expect(emptyErr.isError).toBe(true);
    expect(emptyErr.structuredContent.summary).toBe('Error');
    expect(emptyErr.structuredContent.data).toEqual({ error: 'Error' });

    const aggErr = buildExceptionToolResult('npm_test', new AggregateError([], ''));
    expect(aggErr.isError).toBe(true);
    expect(aggErr.structuredContent.summary).toBe('AggregateError');
    expect(aggErr.structuredContent.data).toEqual({ error: 'AggregateError' });

    const namelessErr = buildExceptionToolResult(
      'npm_test',
      Object.assign(new Error('   '), { name: '' })
    );
    expect(namelessErr.isError).toBe(true);
    expect(namelessErr.structuredContent.summary).toBe('Unexpected error');

    const emptyStr = buildExceptionToolResult('npm_test', '');
    expect(emptyStr.isError).toBe(true);
    expect(emptyStr.structuredContent.summary).toBe('Unexpected error');
  });
});
