// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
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
    readonly omitOptionalHooks?: boolean;
    readonly customFetch?: typeof fetch;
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
  });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await created.server.connect(serverTransport);
  const client = new Client({ name: 'test-client', version: '1.0.0' });
  await client.connect(clientTransport);
  return {
    client,
    created,
    close: async () => {
      await client.close();
      await created.server.close();
    },
  };
}

describe('REQ-014 & REQ-019: MCP SDK InMemoryTransport Protocol Contract (QA-CONTRACT-SDK-01)', () => {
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

    // Collection filter handles items without array domain_names
    const filtered = filterClientCollection(
      [{ id: 1 }, { id: 2, domain_names: ['ok.example.com'], enabled: 1 }],
      { domain: 'ok.example.com', enabled: true }
    );
    expect(filtered.total).toBe(1);

    // Output envelope verifies exact dual content/structuredContent, isError, warnings, and refusal/error payloads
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
    expect(refEnv.structuredContent.warnings).toEqual([]);

    const nonErr = buildExceptionToolResult('npm_test', 'raw string error');
    expect(nonErr.isError).toBe(true);
    expect(nonErr.structuredContent.ok).toBe(false);
    expect(nonErr.structuredContent.summary).toBe('raw string error');
    expect(nonErr.structuredContent.data).toEqual({ error: 'raw string error' });
    expect(nonErr.structuredContent.warnings).toEqual([]);
  });

  it('REQ-014 & REQ-019 exercises sre-ro profile, read tools, resources and SOP prompts over InMemoryTransport', async () => {
    const fake = new FakeNpmServer();
    const { client, created, close } = await connectClient(fake);
    try {
      const tools = await client.listTools();
      expect(tools.tools.length).toBe(created.registeredToolNames.length);
      expect(tools.tools.length).toBe(24); // sre-ro read-only catalog
      expect(tools.tools.every((t) => !t.name.startsWith('npm_plan_'))).toBe(true);

      // Call core RO tools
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

      // Redaction check on access lists & certificates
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

      // Docs grounding tools (offline guide + local /api/schema + optional args omitted & provided)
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

      // Config diff save_golden + diff (signed + drifted) & SARIF export
      const tmp = makeTempDir();
      const goldenPath = path.join(tmp, 'golden.json');
      const saveG = await client.callTool({
        name: 'npm_diff_config',
        arguments: { mode: 'save_golden', baseline_path: goldenPath },
      });
      expect((saveG.structuredContent as Record<string, unknown>).ok).toBe(true);
      const savedSha = (saveG.structuredContent as any).data.sha256 as string;
      const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
      const pubPath = path.join(tmp, 'pub.pem');
      const sigPath = path.join(tmp, 'golden.sig');
      fs.writeFileSync(pubPath, publicKey.export({ type: 'spki', format: 'pem' }), { mode: 0o600 });
      fs.writeFileSync(
        sigPath,
        crypto.sign(null, fs.readFileSync(goldenPath), privateKey).toString('base64'),
        {
          mode: 0o600,
        }
      );

      const diffG = await client.callTool({
        name: 'npm_diff_config',
        arguments: {
          mode: 'diff',
          baseline_path: goldenPath,
          expected_sha256: savedSha,
          signature_file_path: sigPath,
          ed25519_public_key_path: pubPath,
        },
      });
      expect((diffG.structuredContent as any).data.drifted).toBe(false);

      // Mutate fake state to hit drifted branch too
      fake.settings.set('default-site', { id: 'default-site', value: '444' });
      const diffDrifted = await client.callTool({
        name: 'npm_diff_config',
        arguments: { mode: 'diff', baseline_path: goldenPath },
      });
      expect((diffDrifted.structuredContent as any).data.drifted).toBe(true);

      // Audit log with explicit limit
      const auditLimited = await client.callTool({
        name: 'npm_list_audit_log',
        arguments: { limit: 1 },
      });
      expect((auditLimited.structuredContent as any).ok).toBe(true);

      const sarif = await client.callTool({
        name: 'npm_export_compliance_sarif',
        arguments: { output_dir: tmp },
      });
      expect((sarif.structuredContent as Record<string, unknown>).ok).toBe(true);

      // Unknown instance returns structured ERROR envelope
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
  });

  it('REQ-011, REQ-012 & REQ-014 exercises full profile mutations, S1/S6/S7/S8 refusals, and Hybrid Safe Mode plan->apply', async () => {
    const fake = new FakeNpmServer();
    const { client, close } = await connectClient(fake, {
      NPM_TOOLSET_PROFILE: 'full',
      NPM_ALLOW_WRITES: 'true',
      NPM_APPROVAL_MODE: 'code-only',
    });
    try {
      const tools = await client.listTools();
      expect(tools.tools.length).toBe(39);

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

      // One-shot LE, enable host, upserts, TLS ops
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

      // Cover remaining mutation branches: updates, dry_run, delete plan, cert dep scan, S6/S7/S8 latches open
      const liveProxyAdv = await connectClient(
        fake,
        {
          NPM_TOOLSET_PROFILE: 'full',
          NPM_ALLOW_WRITES: 'true',
          NPM_ALLOW_ADVANCED_CONFIG: 'true',
          NPM_ALLOW_CERT_EXPORT: 'true',
          NPM_ALLOW_ACCOUNT_MUTATION: 'true',
          NPM_APPROVAL_MODE: 'auto',
        },
        { principalHasMutate: true, omitOptionalHooks: true }
      );
      try {
        const c2 = liveProxyAdv.client;
        // Read resource with allow_writes=true
        const fleetRes = await c2.readResource({ uri: 'npm://fleet/instances' });
        expect(JSON.stringify(fleetRes.contents[0])).toContain('\\"allow_writes\\": true');

        // Create proxy host with optional fields & advanced_config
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

        // Update proxy host with locations & advanced_config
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

        // One-shot LE live with optional fields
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

        // Upsert update + dry_run paths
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

        // S8 cert export allowed when latch is open
        expect(
          (
            (await c2.callTool({ name: 'npm_download_certificate', arguments: { id: 1 } }))
              .structuredContent as any
          ).ok
        ).toBe(true);

        // S6 open: setting dry_run + live, user #2 live, user #1 still refused by S7!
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

        // Plan & delete a certificate (#1) using explicit_approved=true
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

      // Exercise rollback branches inside npm_update_proxy_host and npm_apply_planned_change (disable & delete)
      const rbFake = new FakeNpmServer();
      const baseFetch = rbFake.createFetch();
      let failPutOnce = true;
      let failDisableOnce = true;
      let failDeleteOnce = true;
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
              failDeleteOnce
            ) {
              failDeleteOnce = false;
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
      } finally {
        await rbSession.close();
      }
    } finally {
      await close();
    }
  });
});
