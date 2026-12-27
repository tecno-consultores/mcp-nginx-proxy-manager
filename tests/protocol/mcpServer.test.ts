// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { ElicitRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { afterEach, describe, expect, it } from 'vitest';
import { loadRuntimeConfig } from '../../src/config/inventory.js';
import { GuardrailRefusalError } from '../../src/security/guardrails.js';
import { createNpmMcpServer } from '../../src/server/mcpServer.js';
import { buildDualToolResult, buildExceptionToolResult } from '../../src/server/outputEnvelope.js';
import { isToolVisible, matchesAnyGlob } from '../../src/server/toolProfiles.js';
import { filterClientCollection } from '../../src/tools/collectionFilter.js';
import { FakeNpmServer } from '../fakeNpmServer.js';

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-npm-proto-'));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

async function connectClient(
  fake: FakeNpmServer,
  envOverrides: Record<string, string> = {},
  extraOpts: {
    readonly principalHasMutate?: boolean;
    readonly principalHasAudit?: boolean;
    readonly omitOptionalHooks?: boolean;
    readonly customFetch?: typeof fetch;
    readonly elicitationDecision?: 'accept-true' | 'accept-false' | 'decline' | 'cancel' | 'throw';
  } = {}
) {
  const runtime = loadRuntimeConfig({
    NPM_URL: 'http://npm.protected.local:81',
    NPM_EMAIL: 'agent@example.com',
    NPM_PASSWORD: 'correct-secret',
    NPM_OFFLINE: 'true',
    ...envOverrides,
  });
  const created = createNpmMcpServer({
    runtime,
    clientDeps: { fetchFn: extraOpts.customFetch ?? fake.createFetch() },
    ...(extraOpts.omitOptionalHooks
      ? {}
      : {
          tlsProbeFn: async () => ({ authorized: true, validTo: '2026-12-30T00:00:00.000Z' }),
          cveOptions: { offlineMode: true },
          nowMs: () => Date.parse('2026-12-22T00:00:00.000Z'),
        }),
    ...(extraOpts.principalHasMutate !== undefined
      ? { principalHasMutate: extraOpts.principalHasMutate }
      : {}),
    ...(extraOpts.principalHasAudit !== undefined
      ? { principalHasAudit: extraOpts.principalHasAudit }
      : {}),
  });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await created.server.connect(serverTransport);
  const client = new Client(
    { name: 'test-client', version: '1.2.0' },
    extraOpts.elicitationDecision ? { capabilities: { elicitation: {} } } : undefined
  );
  if (extraOpts.elicitationDecision) {
    const decision = extraOpts.elicitationDecision;
    client.setRequestHandler(ElicitRequestSchema, async () => {
      if (decision === 'throw') {
        throw new Error('elicitation transport failure');
      }
      if (decision === 'accept-true') {
        return { action: 'accept', content: { confirm: true } };
      }
      if (decision === 'accept-false') {
        return { action: 'accept', content: { confirm: false } };
      }
      return { action: decision };
    });
  }
  await client.connect(clientTransport);
  return {
    client,
    created,
    close: async () => {
      await client.close();
      await created.server.close();
      await created.closeClients();
    },
  };
}

describe('REQ-014, REQ-019 & REQ-031..REQ-036: MCP SDK InMemoryTransport Protocol Contract', () => {
  it('REQ-014 filters tool visibility across 4 profiles, globs, collection filter, and output envelope errors', () => {
    expect(matchesAnyGlob('npm_list_proxy_hosts', ['npm_list_*'])).toBe(true);
    expect(matchesAnyGlob('npm_list_proxy_hosts', ['*_proxy_*'])).toBe(true);
    expect(matchesAnyGlob('npm_list_proxy_hosts', ['npm_*_missing_*'])).toBe(false);
    expect(matchesAnyGlob('ab_cd', ['ab*cd'])).toBe(true);
    expect(matchesAnyGlob('ab_xy', ['ab*cd'])).toBe(false);
    expect(matchesAnyGlob('xy_cd', ['ab*cd'])).toBe(false);
    expect(matchesAnyGlob('a_b_a', ['a*b*b'])).toBe(false);
    expect(matchesAnyGlob('npm_list_proxy_hosts', ['exact'])).toBe(false);
    expect(matchesAnyGlob('npm_list_proxy_hosts', ['npm_list_proxy_hosts'])).toBe(true);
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

    const filtered = filterClientCollection(
      [{ id: 1 }, { id: 2, domain_names: ['ok.example.com'], enabled: 1 }],
      { domain: 'ok.example.com', enabled: true }
    );
    expect(filtered.total).toBe(1);

    const okEnv = buildDualToolResult({
      ok: true,
      tool: 'npm_test',
      status: 'OK',
      summary: 'all good',
      data: { v: 1 },
      warnings: [],
    });
    expect(okEnv.isError).toBeUndefined();
    expect(okEnv.content).toHaveLength(1);
    expect(JSON.parse(okEnv.content[0]!.text)).toEqual(okEnv.structuredContent);

    const refEnv = buildExceptionToolResult(
      'npm_test',
      new GuardrailRefusalError({ control: 'S1', message: 'blocked', remedy: 'fix it' })
    );
    expect(refEnv.isError).toBeUndefined();
    expect(refEnv.structuredContent.ok).toBe(false);
    expect(refEnv.structuredContent.status).toBe('REFUSED');
    expect(refEnv.structuredContent.data).toEqual({ control: 'S1', remedy: 'fix it' });

    const nonErr = buildExceptionToolResult('npm_test', 'raw string error');
    expect(nonErr.isError).toBe(true);
    expect(nonErr.structuredContent.summary).toBe('raw string error');
  });

  it('REQ-014, REQ-019, REQ-031 & REQ-033 exercises sre-ro tools, NPM_OUTPUT_DIR confinement, npm:audit scope, resources & prompts', async () => {
    const tmp = makeTempDir();
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
    const pubPath = path.join(tmp, 'baseline.pub.pem');
    fs.writeFileSync(pubPath, publicKey.export({ type: 'spki', format: 'pem' }), { mode: 0o600 });

    const fake = new FakeNpmServer();
    const { client, created, close } = await connectClient(fake, {
      NPM_OUTPUT_DIR: tmp,
      NPM_BASELINE_PUBKEY_PATH: pubPath,
    });
    try {
      const tools = await client.listTools();
      expect(tools.tools.length).toBe(created.registeredToolNames.length);
      expect(tools.tools.length).toBe(24);
      expect(tools.tools.every((t) => !t.name.startsWith('npm_plan_'))).toBe(true);

      const inst = await client.callTool({ name: 'npm_list_instances', arguments: {} });
      expect((inst.structuredContent as Record<string, unknown>).ok).toBe(true);

      const health = await client.callTool({ name: 'npm_get_instance_health', arguments: {} });
      expect((health.structuredContent as Record<string, unknown>).ok).toBe(true);

      const listHosts = await client.callTool({
        name: 'npm_list_proxy_hosts',
        arguments: { domain: 'example', enabled: true, compact: true, limit: 10, offset: 0 },
      });
      expect(((listHosts.structuredContent as any).data.items as unknown[]).length).toBe(1);

      const getHost = await client.callTool({ name: 'npm_get_proxy_host', arguments: { id: 1 } });
      expect((getHost.structuredContent as any).data.proxy_host.id).toBe(1);

      for (const name of [
        'npm_list_redirection_hosts',
        'npm_list_dead_hosts',
        'npm_list_streams',
        'npm_list_certificates',
        'npm_list_dns_providers',
        'npm_list_access_lists',
        'npm_list_settings',
        'npm_list_audit_log',
        'npm_get_hosts_report',
        'npm_list_log_sources',
        'npm_audit_security',
        'npm_check_cves',
      ]) {
        const r = await client.callTool({ name, arguments: {} });
        expect((r.structuredContent as Record<string, unknown>).ok).toBe(true);
      }

      // Expanded access lists include redacted items & clients
      const alRes = await client.callTool({ name: 'npm_list_access_lists', arguments: {} });
      expect(JSON.stringify(alRes)).not.toContain('secret-al-password');
      expect((alRes.structuredContent as any).data.items[0].clients).toHaveLength(1);

      const certsRes = await client.callTool({ name: 'npm_list_certificates', arguments: {} });
      expect(JSON.stringify(certsRes)).not.toContain('supersecret');

      const logTail = await client.callTool({
        name: 'npm_get_logs_tail',
        arguments: { type: 'system', lines: 10 },
      });
      expect((logTail.structuredContent as Record<string, unknown>).ok).toBe(true);

      const lookup = await client.callTool({
        name: 'npm_find_host_by_domain',
        arguments: { domain: 'app.example.com' },
      });
      expect((lookup.structuredContent as Record<string, unknown>).ok).toBe(true);

      const exp = await client.callTool({
        name: 'npm_audit_expiring_certificates',
        arguments: { days: 30 },
      });
      expect((exp.structuredContent as Record<string, unknown>).ok).toBe(true);
      const expDefault = await client.callTool({
        name: 'npm_audit_expiring_certificates',
        arguments: {},
      });
      expect((expDefault.structuredContent as Record<string, unknown>).ok).toBe(true);

      const tlsCheck = await client.callTool({
        name: 'npm_verify_tls_deployment',
        arguments: {
          certificate_id: 1,
          domain: 'app.example.com',
          probe_host: '10.0.0.1',
          port: 443,
        },
      });
      expect((tlsCheck.structuredContent as any).data.status).toBe('expiry_matches');
      const tlsDefaultPort = await client.callTool({
        name: 'npm_verify_tls_deployment',
        arguments: { certificate_id: 1, domain: 'app.example.com', probe_host: '10.0.0.1' },
      });
      expect((tlsDefaultPort.structuredContent as any).data.status).toBe('expiry_matches');

      const docsSearch = await client.callTool({
        name: 'npm_search_docs',
        arguments: { query: 'advanced-config', category: 'advanced-config', max_results: 3 },
      });
      expect((docsSearch.structuredContent as any).data.total_returned).toBeGreaterThan(0);
      const docsSearchKind = await client.callTool({
        name: 'npm_search_docs',
        arguments: { query: 'certbot', kind: 'guide' },
      });
      expect((docsSearchKind.structuredContent as any).data.total_returned).toBeGreaterThan(0);

      const apiDoc = await client.callTool({
        name: 'npm_get_doc_topic',
        arguments: { doc_path_or_url: 'api:/nginx/proxy-hosts', max_characters: 2048 },
      });
      expect((apiDoc.structuredContent as Record<string, unknown>).ok).toBe(true);
      const apiDocDefault = await client.callTool({
        name: 'npm_get_doc_topic',
        arguments: { doc_path_or_url: 'api:/nginx/proxy-hosts' },
      });
      expect((apiDocDefault.structuredContent as Record<string, unknown>).ok).toBe(true);

      // REQ-031: Config diff confined inside NPM_OUTPUT_DIR + NPM_BASELINE_PUBKEY_PATH fallback
      const goldenPath = path.join(tmp, 'golden.json');
      const saveG = await client.callTool({
        name: 'npm_diff_config',
        arguments: { mode: 'save_golden', baseline_path: 'golden.json' },
      });
      expect((saveG.structuredContent as Record<string, unknown>).ok).toBe(true);
      const savedSha = (saveG.structuredContent as any).data.sha256 as string;
      const sigPath = path.join(tmp, 'golden.sig');
      fs.writeFileSync(
        sigPath,
        crypto.sign(null, fs.readFileSync(goldenPath), privateKey).toString('base64'),
        { mode: 0o600 }
      );

      // Uses NPM_BASELINE_PUBKEY_PATH when ed25519_public_key_path is omitted
      const diffG = await client.callTool({
        name: 'npm_diff_config',
        arguments: {
          mode: 'diff',
          baseline_path: 'golden.json',
          expected_sha256: savedSha,
          signature_file_path: 'golden.sig',
        },
      });
      expect((diffG.structuredContent as any).data.drifted).toBe(false);
      expect((diffG.structuredContent as any).data.signatureVerified).toBe(true);

      // Traversal outside NPM_OUTPUT_DIR fails closed
      const escapeDiff = await client.callTool({
        name: 'npm_diff_config',
        arguments: { mode: 'diff', baseline_path: '../outside.json' },
      });
      expect(escapeDiff.isError).toBe(true);

      fake.settings.set('default-site', { id: 'default-site', value: '444' });
      const diffDrifted = await client.callTool({
        name: 'npm_diff_config',
        arguments: {
          mode: 'diff',
          baseline_path: 'golden.json',
          ed25519_public_key_path: pubPath,
          signature_file_path: 'golden.sig',
        },
      });
      expect((diffDrifted.structuredContent as any).data.drifted).toBe(true);

      const auditLimited = await client.callTool({
        name: 'npm_list_audit_log',
        arguments: { limit: 1 },
      });
      expect((auditLimited.structuredContent as any).ok).toBe(true);

      // SARIF export confined inside NPM_OUTPUT_DIR (both omitted output_dir & subdir)
      const sarif = await client.callTool({
        name: 'npm_export_compliance_sarif',
        arguments: { output_dir: 'sarif-sub' },
      });
      expect((sarif.structuredContent as Record<string, unknown>).ok).toBe(true);
      const sarifDefault = await client.callTool({
        name: 'npm_export_compliance_sarif',
        arguments: {},
      });
      expect((sarifDefault.structuredContent as Record<string, unknown>).ok).toBe(true);

      const badInst = await client.callTool({
        name: 'npm_get_hosts_report',
        arguments: { instance: 'ghost' },
      });
      expect(badInst.isError).toBe(true);

      // Resources (4 npm://)
      const resources = await client.listResources();
      expect(resources.resources.length).toBe(4);
      for (const res of resources.resources) {
        const read = await client.readResource({ uri: res.uri });
        expect(read.contents.length).toBe(1);
      }

      // Prompts (4 sop_*)
      const prompts = await client.listPrompts();
      expect(prompts.prompts.length).toBe(4);
      const p1 = await client.getPrompt({
        name: 'sop_onboard_service_https',
        arguments: { domain: 'blog.example.com', upstream: '10.0.0.8:3000' },
      });
      expect(p1.messages.length).toBe(1);
      const p2 = await client.getPrompt({
        name: 'sop_certificate_renewal_triage',
        arguments: { days: '14' },
      });
      expect(p2.messages.length).toBe(1);
      const p2BadDays = await client.getPrompt({
        name: 'sop_certificate_renewal_triage',
        arguments: { days: 'invalid' },
      });
      expect(JSON.stringify(p2BadDays.messages)).toContain('window=30d');
      const p3 = await client.getPrompt({ name: 'sop_security_posture_audit', arguments: {} });
      expect(p3.messages.length).toBe(1);
      const p4 = await client.getPrompt({
        name: 'sop_npm_docs_grounding',
        arguments: { topic: 'bad\ncontrol' },
      });
      expect(JSON.stringify(p4.messages)).toContain('advanced-config');
    } finally {
      await close();
    }

    // REQ-033: principalHasAudit=false refuses all 5 audit/secops tools with RBAC_AUDIT_DENIED
    const noAudit = await connectClient(
      fake,
      { NPM_OUTPUT_DIR: tmp },
      { principalHasAudit: false }
    );
    try {
      for (const [tool, args] of [
        ['npm_audit_security', {}],
        ['npm_check_cves', {}],
        ['npm_list_audit_log', {}],
        ['npm_diff_config', { mode: 'diff', baseline_path: 'golden.json' }],
        ['npm_export_compliance_sarif', {}],
      ] as const) {
        const res = await noAudit.client.callTool({ name: tool, arguments: { ...args } });
        expect((res.structuredContent as any).status).toBe('REFUSED');
        expect((res.structuredContent as any).data.control).toBe('RBAC_AUDIT_DENIED');
      }
    } finally {
      await noAudit.close();
    }

    // REQ-031: Missing NPM_OUTPUT_DIR fails closed on local file tools
    const noOut = await connectClient(fake);
    try {
      const noOutSarif = await noOut.client.callTool({
        name: 'npm_export_compliance_sarif',
        arguments: {},
      });
      expect(noOutSarif.isError).toBe(true);
    } finally {
      await noOut.close();
    }
  });

  it('REQ-011, REQ-012, REQ-032, REQ-035 & REQ-036 exercises full profile mutations, S1/S6/S7/S8, partial upserts, ZIP cert export, and real MCP elicitation', async () => {
    const outDir = makeTempDir();
    const fake = new FakeNpmServer();
    const { client, close } = await connectClient(fake, {
      NPM_TOOLSET_PROFILE: 'full',
      NPM_ALLOW_WRITES: 'true',
      NPM_APPROVAL_MODE: 'code-only',
      NPM_OUTPUT_DIR: outDir,
    });
    try {
      const tools = await client.listTools();
      expect(tools.tools.length).toBe(39);

      // REQ-032: S1 blocks creating proxy host, updating incoming domain, enabling protected host, or stream targeting NPM host
      const s1Create = await client.callTool({
        name: 'npm_create_proxy_host',
        arguments: {
          domain_names: ['npm.protected.local'],
          forward_scheme: 'http',
          forward_host: '10.0.0.9',
          forward_port: 8080,
        },
      });
      expect((s1Create.structuredContent as any).status).toBe('REFUSED');
      expect((s1Create.structuredContent as any).data.control).toBe('S1');

      const s1IncomingUpd = await client.callTool({
        name: 'npm_update_proxy_host',
        arguments: { id: 1, updates: { domain_names: ['npm.protected.local'] } },
      });
      expect((s1IncomingUpd.structuredContent as any).status).toBe('REFUSED');

      const s1Enable = await client.callTool({
        name: 'npm_enable_host',
        arguments: { family: 'proxy-hosts', id: 2 },
      });
      expect((s1Enable.structuredContent as any).status).toBe('REFUSED');

      const s1Stream = await client.callTool({
        name: 'npm_upsert_stream',
        arguments: {
          incoming_port: 9000,
          forwarding_host: 'npm.protected.local',
          forwarding_port: 81,
          tcp_forwarding: true,
          udp_forwarding: false,
        },
      });
      expect((s1Stream.structuredContent as any).status).toBe('REFUSED');

      // Create proxy host dry_run + live
      const dryProxy = await client.callTool({
        name: 'npm_create_proxy_host',
        arguments: {
          domain_names: ['dry.example.com'],
          forward_scheme: 'http',
          forward_host: '10.0.0.9',
          forward_port: 8080,
          locations: [
            { path: '/api', forward_scheme: 'http', forward_host: '10.0.0.9', forward_port: 8081 },
          ],
          dry_run: true,
        },
      });
      expect((dryProxy.structuredContent as any).status).toBe('DRY_RUN');

      const liveProxy = await client.callTool({
        name: 'npm_create_proxy_host',
        arguments: {
          domain_names: ['live.example.com'],
          forward_scheme: 'http',
          forward_host: '10.0.0.9',
          forward_port: 8080,
        },
      });
      expect((liveProxy.structuredContent as any).ok).toBe(true);

      // Update proxy host: protected #2 refused (S1), #1 dry_run + live succeeds
      const s1Refused = await client.callTool({
        name: 'npm_update_proxy_host',
        arguments: { id: 2, updates: { forward_port: 9999 } },
      });
      expect((s1Refused.structuredContent as any).status).toBe('REFUSED');

      const updDry = await client.callTool({
        name: 'npm_update_proxy_host',
        arguments: { id: 1, updates: { caching_enabled: true }, dry_run: true },
      });
      expect((updDry.structuredContent as any).status).toBe('DRY_RUN');

      const updLive = await client.callTool({
        name: 'npm_update_proxy_host',
        arguments: { id: 1, updates: { caching_enabled: true } },
      });
      expect((updLive.structuredContent as any).ok).toBe(true);

      // One-shot LE, enable host, upserts (create + REQ-036 partial update preserving fields!), TLS ops
      const leDry = await client.callTool({
        name: 'npm_create_proxy_host_with_letsencrypt',
        arguments: {
          domain_names: ['tls.example.com'],
          forward_scheme: 'http',
          forward_host: '10.0.0.9',
          forward_port: 8080,
          dry_run: true,
        },
      });
      expect((leDry.structuredContent as any).status).toBe('DRY_RUN');

      expect(
        (
          (
            await client.callTool({
              name: 'npm_enable_host',
              arguments: { family: 'proxy-hosts', id: 1 },
            })
          ).structuredContent as any
        ).ok
      ).toBe(true);
      expect(
        (
          (
            await client.callTool({
              name: 'npm_upsert_redirection_host',
              arguments: {
                domain_names: ['r.example.com'],
                forward_http_code: 301,
                forward_scheme: 'https',
                forward_domain_name: 'app.example.com',
              },
            })
          ).structuredContent as any
        ).ok
      ).toBe(true);

      // REQ-036: Partial update on existing redirection host #1 preserves preserve_path & certificate_id
      const partialRedir = await client.callTool({
        name: 'npm_upsert_redirection_host',
        arguments: {
          id: 1,
          domain_names: ['old.example.com'],
          forward_http_code: 302,
          forward_scheme: 'https',
          forward_domain_name: 'app.example.com',
        },
      });
      expect((partialRedir.structuredContent as any).data.result.preserve_path).toBe(true);
      expect((partialRedir.structuredContent as any).data.result.certificate_id).toBe(1);

      expect(
        (
          (
            await client.callTool({
              name: 'npm_upsert_dead_host',
              arguments: { domain_names: ['d.example.com'] },
            })
          ).structuredContent as any
        ).ok
      ).toBe(true);
      expect(
        (
          (
            await client.callTool({
              name: 'npm_upsert_stream',
              arguments: {
                incoming_port: 6379,
                forwarding_host: '10.0.0.9',
                forwarding_port: 6379,
                tcp_forwarding: true,
                udp_forwarding: false,
              },
            })
          ).structuredContent as any
        ).ok
      ).toBe(true);
      expect(
        (
          (
            await client.callTool({
              name: 'npm_upsert_stream',
              arguments: {
                id: 1,
                incoming_port: 5433,
                forwarding_host: '10.0.0.20',
                forwarding_port: 5432,
                tcp_forwarding: true,
                udp_forwarding: false,
              },
            })
          ).structuredContent as any
        ).data.result.certificate_id
      ).toBe(1);
      expect(
        (
          (
            await client.callTool({
              name: 'npm_upsert_stream',
              arguments: {
                incoming_port: 6379,
                forwarding_host: '10.0.0.9',
                forwarding_port: 6379,
                tcp_forwarding: false,
                udp_forwarding: false,
              },
            })
          ).structuredContent as any
        ).status
      ).toBe('REFUSED');
      expect(
        (
          (
            await client.callTool({
              name: 'npm_upsert_access_list',
              arguments: { name: 'Team', clients: [{ address: '10.0.0.0/8', directive: 'allow' }] },
            })
          ).structuredContent as any
        ).ok
      ).toBe(true);

      expect(
        (
          (
            await client.callTool({
              name: 'npm_request_certificate',
              arguments: { domain_names: ['cert.example.com'], dry_run: true },
            })
          ).structuredContent as any
        ).status
      ).toBe('DRY_RUN');
      expect(
        (
          (
            await client.callTool({
              name: 'npm_request_certificate',
              arguments: { domain_names: ['cert.example.com'] },
            })
          ).structuredContent as any
        ).ok
      ).toBe(true);
      expect(
        (
          (await client.callTool({ name: 'npm_renew_certificate', arguments: { id: 1 } }))
            .structuredContent as any
        ).ok
      ).toBe(true);
      expect(
        (
          (
            await client.callTool({
              name: 'npm_test_http_challenge',
              arguments: { domains: ['app.example.com'] },
            })
          ).structuredContent as any
        ).ok
      ).toBe(true);

      // S8 cert download latched OFF
      const dlRefused = await client.callTool({
        name: 'npm_download_certificate',
        arguments: { id: 1 },
      });
      expect((dlRefused.structuredContent as any).status).toBe('REFUSED');

      // S6 setting/user mutation latched OFF
      const s6Refused = await client.callTool({
        name: 'npm_manage_account_or_setting',
        arguments: { target: 'setting', id: 'default-site', body: { value: '444' } },
      });
      expect((s6Refused.structuredContent as any).status).toBe('REFUSED');

      // REQ-035: disable forbidden on /nginx/certificates and /nginx/access-lists
      const disCert = await client.callTool({
        name: 'npm_plan_destructive_change',
        arguments: { action: 'disable', resource_path: '/nginx/certificates', target_id: 1 },
      });
      expect((disCert.structuredContent as any).status).toBe('REFUSED');
      expect((disCert.structuredContent as any).data.control).toBe('UNSUPPORTED_DISABLE');

      const disAl = await client.callTool({
        name: 'npm_plan_destructive_change',
        arguments: { action: 'disable', resource_path: '/nginx/access-lists', target_id: 1 },
      });
      expect((disAl.structuredContent as any).status).toBe('REFUSED');

      // Hybrid Safe Mode: plan disable + apply disable -> succeeds
      const planned = await client.callTool({
        name: 'npm_plan_destructive_change',
        arguments: { action: 'disable', resource_path: '/nginx/proxy-hosts', target_id: 1 },
      });
      const plan = (planned.structuredContent as any).data.plan;
      expect(plan.planId).toMatch(/^plan_/);

      const applied = await client.callTool({
        name: 'npm_apply_planned_change',
        arguments: { plan_id: plan.planId, approval_code: plan.approvalCode },
      });
      expect((applied.structuredContent as any).data.applied).toBe(true);

      // Missing plan refused
      const missingPlan = await client.callTool({
        name: 'npm_apply_planned_change',
        arguments: { plan_id: 'plan_missing' },
      });
      expect((missingPlan.structuredContent as any).status).toBe('REFUSED');

      // Cover latches open: advanced_config, binary ZIP cert export to NPM_OUTPUT_DIR, S6/S7, user_id traversal
      const liveProxyAdv = await connectClient(
        fake,
        {
          NPM_TOOLSET_PROFILE: 'full',
          NPM_ALLOW_WRITES: 'true',
          NPM_ALLOW_ADVANCED_CONFIG: 'true',
          NPM_ALLOW_CERT_EXPORT: 'true',
          NPM_ALLOW_ACCOUNT_MUTATION: 'true',
          NPM_APPROVAL_MODE: 'auto',
          NPM_OUTPUT_DIR: outDir,
        },
        { principalHasMutate: true, omitOptionalHooks: true }
      );
      try {
        const c2 = liveProxyAdv.client;
        const fleetRes = await c2.readResource({ uri: 'npm://fleet/instances' });
        expect(JSON.stringify(fleetRes.contents[0])).toContain('\\"allow_writes\\": true');

        const pAdv = await c2.callTool({
          name: 'npm_create_proxy_host',
          arguments: {
            domain_names: ['adv.example.com'],
            forward_scheme: 'http',
            forward_host: '10.0.0.9',
            forward_port: 8080,
            certificate_id: 1,
            ssl_forced: true,
            advanced_config: 'add_header X-Test 1;',
          },
        });
        expect((pAdv.structuredContent as any).ok).toBe(true);

        const pUpdAdv = await c2.callTool({
          name: 'npm_update_proxy_host',
          arguments: {
            id: 1,
            updates: {
              advanced_config: 'add_header X-Upd 1;',
              locations: [{ path: '/a', advanced_config: 'add_header X-Loc 1;' }],
            },
          },
        });
        expect((pUpdAdv.structuredContent as any).ok).toBe(true);

        const leLive = await c2.callTool({
          name: 'npm_create_proxy_host_with_letsencrypt',
          arguments: {
            domain_names: ['live-le.example.com'],
            forward_scheme: 'http',
            forward_host: '10.0.0.9',
            forward_port: 8080,
            email: 'ops@example.com',
            dns_challenge: false,
            access_list_id: 1,
          },
        });
        expect((leLive.structuredContent as any).ok).toBe(true);

        expect(
          (
            (
              await c2.callTool({
                name: 'npm_upsert_redirection_host',
                arguments: {
                  id: 1,
                  domain_names: ['old.example.com'],
                  forward_http_code: 301,
                  forward_scheme: 'https',
                  forward_domain_name: 'app.example.com',
                  advanced_config: 'add_header X-R 1;',
                  dry_run: true,
                },
              })
            ).structuredContent as any
          ).status
        ).toBe('DRY_RUN');
        expect(
          (
            (
              await c2.callTool({
                name: 'npm_upsert_dead_host',
                arguments: {
                  id: 1,
                  domain_names: ['dead.example.com'],
                  advanced_config: 'add_header X-D 1;',
                },
              })
            ).structuredContent as any
          ).ok
        ).toBe(true);
        expect(
          (
            (
              await c2.callTool({
                name: 'npm_upsert_access_list',
                arguments: { id: 1, name: 'Blocked by protected host #2' },
              })
            ).structuredContent as any
          ).status
        ).toBe('REFUSED');

        // REQ-031 & REQ-036: S8 binary ZIP export writes 0600 ZIP inside NPM_OUTPUT_DIR
        const dlOk = await c2.callTool({
          name: 'npm_download_certificate',
          arguments: { id: 1, output_dir: 'certs' },
        });
        expect((dlOk.structuredContent as any).ok).toBe(true);
        const zipPath = (dlOk.structuredContent as any).data.path as string;
        expect(fs.statSync(zipPath).mode & 0o777).toBe(0o600);
        expect(fs.readFileSync(zipPath).subarray(0, 4)).toEqual(
          Buffer.from([0x50, 0x4b, 0x03, 0x04])
        );
        const dlDefaultPath = await c2.callTool({
          name: 'npm_download_certificate',
          arguments: { id: 1 },
        });
        expect((dlDefaultPath.structuredContent as any).ok).toBe(true);

        // S6 open: setting dry_run + live, user #2 live, user #1 refused by S7, traversal rejected
        expect(
          (
            (
              await c2.callTool({
                name: 'npm_manage_account_or_setting',
                arguments: {
                  target: 'setting',
                  id: 'default-site',
                  body: { value: '444' },
                  dry_run: true,
                },
              })
            ).structuredContent as any
          ).status
        ).toBe('DRY_RUN');
        expect(
          (
            (
              await c2.callTool({
                name: 'npm_manage_account_or_setting',
                arguments: { target: 'setting', id: 'default-site', body: { value: '444' } },
              })
            ).structuredContent as any
          ).ok
        ).toBe(true);
        expect(
          (
            (
              await c2.callTool({
                name: 'npm_manage_account_or_setting',
                arguments: { target: 'user', id: 2, body: { name: 'Renamed' } },
              })
            ).structuredContent as any
          ).ok
        ).toBe(true);
        expect(
          (
            (
              await c2.callTool({
                name: 'npm_manage_account_or_setting',
                arguments: { target: 'user', id: 1, body: { name: 'Self' } },
              })
            ).structuredContent as any
          ).status
        ).toBe('REFUSED');
        const traversalUser = await c2.callTool({
          name: 'npm_manage_account_or_setting',
          arguments: { target: 'user', id: '../tokens', body: { name: 'x' } },
        });
        expect(traversalUser.isError).toBe(true);

        const planCert = await c2.callTool({
          name: 'npm_plan_destructive_change',
          arguments: { action: 'delete', resource_path: '/nginx/certificates', target_id: 1 },
        });
        const certPlanId = (planCert.structuredContent as any).data.plan.planId as string;
        const applyCert = await c2.callTool({
          name: 'npm_apply_planned_change',
          arguments: { plan_id: certPlanId, explicit_approved: true },
        });
        expect((applyCert.structuredContent as any).data.applied).toBe(true);
      } finally {
        await liveProxyAdv.close();
      }

      // REQ-035: Real MCP protocol elicitation (accept-true, decline, transport error, unsupported client)
      const elicitAccept = await connectClient(
        new FakeNpmServer(),
        {
          NPM_TOOLSET_PROFILE: 'full',
          NPM_ALLOW_WRITES: 'true',
          NPM_APPROVAL_MODE: 'elicitation-required',
        },
        { elicitationDecision: 'accept-true' }
      );
      try {
        const p = await elicitAccept.client.callTool({
          name: 'npm_plan_destructive_change',
          arguments: { action: 'disable', resource_path: '/nginx/proxy-hosts', target_id: 1 },
        });
        const a = await elicitAccept.client.callTool({
          name: 'npm_apply_planned_change',
          arguments: { plan_id: (p.structuredContent as any).data.plan.planId },
        });
        expect((a.structuredContent as any).data.applied).toBe(true);
      } finally {
        await elicitAccept.close();
      }

      for (const decision of ['accept-false', 'decline', 'throw'] as const) {
        const elicitReject = await connectClient(
          new FakeNpmServer(),
          {
            NPM_TOOLSET_PROFILE: 'full',
            NPM_ALLOW_WRITES: 'true',
            NPM_APPROVAL_MODE: 'elicitation-required',
          },
          { elicitationDecision: decision }
        );
        try {
          const p = await elicitReject.client.callTool({
            name: 'npm_plan_destructive_change',
            arguments: { action: 'disable', resource_path: '/nginx/proxy-hosts', target_id: 1 },
          });
          const a = await elicitReject.client.callTool({
            name: 'npm_apply_planned_change',
            arguments: { plan_id: (p.structuredContent as any).data.plan.planId },
          });
          expect(a.isError).toBe(true);
        } finally {
          await elicitReject.close();
        }
      }

      // Unsupported elicitation client in elicitation-required mode fails closed even with explicit_approved=true
      const noElicitCap = await connectClient(new FakeNpmServer(), {
        NPM_TOOLSET_PROFILE: 'full',
        NPM_ALLOW_WRITES: 'true',
        NPM_APPROVAL_MODE: 'elicitation-required',
      });
      try {
        const p = await noElicitCap.client.callTool({
          name: 'npm_plan_destructive_change',
          arguments: { action: 'disable', resource_path: '/nginx/proxy-hosts', target_id: 1 },
        });
        const a = await noElicitCap.client.callTool({
          name: 'npm_apply_planned_change',
          arguments: {
            plan_id: (p.structuredContent as any).data.plan.planId,
            explicit_approved: true,
          },
        });
        expect(a.isError).toBe(true);
      } finally {
        await noElicitCap.close();
      }

      // REQ-035: Rollback on update, disable & delete (sanitized POST passes strict FakeNpmServer!) + non-recreatable cert delete rollback
      const rbFake = new FakeNpmServer();
      const baseFetch = rbFake.createFetch();
      let failPutOnce = true;
      let failDisableOnce = true;
      let failDeleteHostOnce = true;
      let failDeleteCertOnce = true;
      const rbSession = await connectClient(
        rbFake,
        { NPM_TOOLSET_PROFILE: 'full', NPM_ALLOW_WRITES: 'true', NPM_APPROVAL_MODE: 'auto' },
        {
          customFetch: async (input, init) => {
            const u = input instanceof URL ? input.toString() : '';
            if (u.endsWith('/api/nginx/proxy-hosts/1') && init?.method === 'PUT' && failPutOnce) {
              failPutOnce = false;
              return new Response(JSON.stringify({ error: { message: 'boom' } }), { status: 500 });
            }
            if (
              u.endsWith('/api/nginx/proxy-hosts/1/disable') &&
              init?.method === 'POST' &&
              failDisableOnce
            ) {
              failDisableOnce = false;
              return new Response(JSON.stringify({ error: { message: 'boom' } }), { status: 500 });
            }
            if (
              u.endsWith('/api/nginx/proxy-hosts/1') &&
              init?.method === 'DELETE' &&
              failDeleteHostOnce
            ) {
              failDeleteHostOnce = false;
              return new Response(JSON.stringify({ error: { message: 'boom' } }), { status: 500 });
            }
            if (
              u.endsWith('/api/nginx/certificates/1') &&
              init?.method === 'DELETE' &&
              failDeleteCertOnce
            ) {
              failDeleteCertOnce = false;
              return new Response(JSON.stringify({ error: { message: 'boom' } }), { status: 500 });
            }
            return baseFetch(input, init);
          },
        }
      );
      try {
        const updRb = await rbSession.client.callTool({
          name: 'npm_update_proxy_host',
          arguments: { id: 1, updates: { caching_enabled: true } },
        });
        expect((updRb.structuredContent as any).data.rolledBack).toBe(true);

        const pDis = await rbSession.client.callTool({
          name: 'npm_plan_destructive_change',
          arguments: { action: 'disable', resource_path: '/nginx/proxy-hosts', target_id: 1 },
        });
        const aDis = await rbSession.client.callTool({
          name: 'npm_apply_planned_change',
          arguments: {
            plan_id: (pDis.structuredContent as any).data.plan.planId,
            explicit_approved: true,
          },
        });
        expect((aDis.structuredContent as any).data.rolledBack).toBe(true);

        const pDel = await rbSession.client.callTool({
          name: 'npm_plan_destructive_change',
          arguments: { action: 'delete', resource_path: '/nginx/proxy-hosts', target_id: 1 },
        });
        const aDel = await rbSession.client.callTool({
          name: 'npm_apply_planned_change',
          arguments: {
            plan_id: (pDel.structuredContent as any).data.plan.planId,
            explicit_approved: true,
          },
        });
        expect((aDel.structuredContent as any).data.rolledBack).toBe(true);

        // Non-recreatable cert rollback surfaces rollbackError cleanly
        const pDelCert = await rbSession.client.callTool({
          name: 'npm_plan_destructive_change',
          arguments: { action: 'delete', resource_path: '/nginx/certificates', target_id: 1 },
        });
        const aDelCert = await rbSession.client.callTool({
          name: 'npm_apply_planned_change',
          arguments: {
            plan_id: (pDelCert.structuredContent as any).data.plan.planId,
            explicit_approved: true,
          },
        });
        expect((aDelCert.structuredContent as any).data.rolledBack).toBe(false);
        expect((aDelCert.structuredContent as any).data.rollbackError).toContain('unsupported');
      } finally {
        await rbSession.close();
      }
    } finally {
      await close();
    }
  });
});
