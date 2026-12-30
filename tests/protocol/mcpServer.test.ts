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
import { createNpmMcpServer } from '../../src/server/mcpServer.js';
import type { CveCheckOptions } from '../../src/services/cveMatcher.js';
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
    readonly elicitationCapabilities?: Record<string, unknown>;
    readonly cveOptions?: CveCheckOptions;
    readonly nowMs?: () => number;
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
          cveOptions: extraOpts.cveOptions ?? { offlineMode: true },
          nowMs: extraOpts.nowMs ?? (() => Date.parse('2026-12-22T00:00:00.000Z')),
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
  let elicitCaps: { capabilities: { elicitation: Record<string, unknown> } } | undefined;
  if (extraOpts.elicitationCapabilities) {
    elicitCaps = { capabilities: { elicitation: extraOpts.elicitationCapabilities } };
  } else if (extraOpts.elicitationDecision) {
    elicitCaps = { capabilities: { elicitation: {} } };
  }
  const client = new Client({ name: 'test-client', version: '1.2.0' }, elicitCaps);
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

describe('REQ-014, REQ-019 & REQ-033..REQ-036: MCP SDK InMemoryTransport Protocol Contract', () => {
  it('REQ-014, REQ-019, REQ-033 & REQ-034 exercises sre-ro tools, NPM_OUTPUT_DIR confinement, npm:audit scope, resources & prompts', async () => {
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

      // Verify MCP tool annotations (RO_LOCAL vs RO_OPEN_WORLD)
      const listHostsMeta = tools.tools.find((t) => t.name === 'npm_list_proxy_hosts');
      expect(listHostsMeta?.annotations).toEqual({
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      });
      const searchDocsMeta = tools.tools.find((t) => t.name === 'npm_search_docs');
      expect(searchDocsMeta?.annotations?.openWorldHint).toBe(true);
      expect(searchDocsMeta?.annotations?.readOnlyHint).toBe(true);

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

      // REQ-034: Config diff confined inside NPM_OUTPUT_DIR + NPM_BASELINE_PUBKEY_PATH fallback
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

      // R2-PB-10: Caller cannot override administrator-pinned NPM_BASELINE_PUBKEY_PATH with another key
      const attackerKey = crypto.generateKeyPairSync('ed25519');
      const attackerPubPath = path.join(tmp, 'attacker.pub.pem');
      fs.writeFileSync(
        attackerPubPath,
        attackerKey.publicKey.export({ type: 'spki', format: 'pem' }),
        { mode: 0o600 }
      );
      const overrideAttempt = await client.callTool({
        name: 'npm_diff_config',
        arguments: {
          mode: 'diff',
          baseline_path: 'golden.json',
          ed25519_public_key_path: 'attacker.pub.pem',
          signature_file_path: 'golden.sig',
        },
      });
      expect(overrideAttempt.isError).toBe(true);
      expect((overrideAttempt.structuredContent as any).summary).toContain(
        'Cannot override administrator-pinned NPM_BASELINE_PUBKEY_PATH'
      );

      // Passing exact administrator-pinned NPM_BASELINE_PUBKEY_PATH outside NPM_OUTPUT_DIR succeeds
      const extKeyDir = makeTempDir();
      const extPubPath = path.join(extKeyDir, 'pinned-ext.pub.pem');
      fs.writeFileSync(extPubPath, fs.readFileSync(pubPath), { mode: 0o600 });
      const extPinSession = await connectClient(fake, {
        NPM_OUTPUT_DIR: tmp,
        NPM_BASELINE_PUBKEY_PATH: extPubPath,
      });
      try {
        const diffExtPin = await extPinSession.client.callTool({
          name: 'npm_diff_config',
          arguments: {
            mode: 'diff',
            baseline_path: 'golden.json',
            ed25519_public_key_path: extPubPath,
            signature_file_path: 'golden.sig',
          },
        });
        expect((diffExtPin.structuredContent as any).ok).toBe(true);
        expect((diffExtPin.structuredContent as any).data.signatureVerified).toBe(true);
      } finally {
        await extPinSession.close();
      }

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
      const p2ZeroDays = await client.getPrompt({
        name: 'sop_certificate_renewal_triage',
        arguments: { days: '0' },
      });
      expect(JSON.stringify(p2ZeroDays.messages)).toContain('window=30d');
      const p2HugeDays = await client.getPrompt({
        name: 'sop_certificate_renewal_triage',
        arguments: { days: '99999' },
      });
      expect(JSON.stringify(p2HugeDays.messages)).toContain('window=30d');
      const p2ValidDays = await client.getPrompt({
        name: 'sop_certificate_renewal_triage',
        arguments: { days: '45' },
      });
      expect(JSON.stringify(p2ValidDays.messages)).toContain('window=45d');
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

    // R2-PB-10: Without NPM_BASELINE_PUBKEY_PATH, signature_file_path alone fails closed (PUBKEY_MISSING) while caller-supplied pubkey verifies
    const noPinDiff = await connectClient(fake, { NPM_OUTPUT_DIR: tmp });
    try {
      const sigWithoutKey = await noPinDiff.client.callTool({
        name: 'npm_diff_config',
        arguments: {
          mode: 'diff',
          baseline_path: 'golden.json',
          signature_file_path: 'golden.sig',
        },
      });
      expect(sigWithoutKey.isError).toBe(true);
      expect((sigWithoutKey.structuredContent as any).summary).toContain(
        'requires a configured Ed25519 public key'
      );

      const sigWithCallerKey = await noPinDiff.client.callTool({
        name: 'npm_diff_config',
        arguments: {
          mode: 'diff',
          baseline_path: 'golden.json',
          ed25519_public_key_path: 'baseline.pub.pem',
          signature_file_path: 'golden.sig',
        },
      });
      expect((sigWithCallerKey.structuredContent as any).ok).toBe(true);
      expect((sigWithCallerKey.structuredContent as any).data.signatureVerified).toBe(true);
    } finally {
      await noPinDiff.close();
    }

    // REQ-034: Missing NPM_OUTPUT_DIR fails closed on local file tools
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

    // Runtime NPM_OFFLINE=true takes strict precedence over cveOptions.offlineMode=false
    let nvdFetchCalls = 0;
    const offlineCve = await connectClient(
      fake,
      { NPM_OFFLINE: 'true' },
      {
        cveOptions: {
          offlineMode: false,
          dnsLookupFn: async () => [{ address: '104.21.10.5' }],
          fetchFn: async () => {
            nvdFetchCalls += 1;
            return new Response(JSON.stringify({ vulnerabilities: [] }), { status: 200 });
          },
        },
      }
    );
    try {
      const cveRes = await offlineCve.client.callTool({
        name: 'npm_check_cves',
        arguments: { query_nvd: true },
      });
      const cveSc = cveRes.structuredContent as {
        ok: boolean;
        data: { offlineMode: boolean; nvdQueried: boolean };
      };
      expect(cveSc.ok).toBe(true);
      expect(cveSc.data.offlineMode).toBe(true);
      expect(cveSc.data.nvdQueried).toBe(false);
      expect(nvdFetchCalls).toBe(0);
    } finally {
      await offlineCve.close();
    }
  });

  it('REQ-011, REQ-012 & REQ-034..REQ-036 exercises full profile mutations, S1/S6/S7/S8, partial upserts, ZIP cert export, and real MCP elicitation', async () => {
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
      const createProxyMeta = tools.tools.find((t) => t.name === 'npm_create_proxy_host');
      expect(createProxyMeta?.annotations).toEqual({
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: false,
        openWorldHint: false,
      });
      const applyPlanMeta = tools.tools.find((t) => t.name === 'npm_apply_planned_change');
      expect(applyPlanMeta?.annotations?.destructiveHint).toBe(true);
      const dlCertMeta = tools.tools.find((t) => t.name === 'npm_download_certificate');
      expect(dlCertMeta?.annotations?.destructiveHint).toBe(true);

      // REQ-035: S1 blocks creating proxy host, updating incoming domain, enabling protected host, or stream targeting NPM host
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

      // R3-PB-01: Direct enabled mutation via npm_update_proxy_host is refused fail-closed (must use Hybrid Safe Mode / npm_enable_host)
      for (const enabledVal of [false, 0, true]) {
        const directEnableRefused = await client.callTool({
          name: 'npm_update_proxy_host',
          arguments: { id: 1, updates: { enabled: enabledVal } },
        });
        expect((directEnableRefused.structuredContent as any).status).toBe('REFUSED');
        expect((directEnableRefused.structuredContent as any).data.control).toBe(
          'SAFE_MODE_REQUIRED'
        );
      }
      expect(fake.proxyHosts.get(1)?.enabled).toBe(true);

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

      // One-shot LE, enable host, upserts (create + REQ-035 partial update preserving fields!), TLS ops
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

      // REQ-035: True partial update on existing redirection/dead/stream/access-list omitting create-required fields!
      const partialRedir = await client.callTool({
        name: 'npm_upsert_redirection_host',
        arguments: { id: 1, ssl_forced: false },
      });
      expect((partialRedir.structuredContent as any).ok).toBe(true);
      expect((partialRedir.structuredContent as any).data.result.domain_names).toEqual([
        'old.example.com',
      ]);
      expect((partialRedir.structuredContent as any).data.result.preserve_path).toBe(true);
      expect((partialRedir.structuredContent as any).data.result.certificate_id).toBe(1);
      expect((partialRedir.structuredContent as any).data.result.ssl_forced).toBe(false);

      const partialDead = await client.callTool({
        name: 'npm_upsert_dead_host',
        arguments: { id: 1, ssl_forced: false },
      });
      expect((partialDead.structuredContent as any).ok).toBe(true);
      expect((partialDead.structuredContent as any).data.result.domain_names).toEqual([
        'dead.example.com',
      ]);
      expect((partialDead.structuredContent as any).data.result.ssl_forced).toBe(false);

      // Missing create-required fields when id is omitted fails closed with NpmValidationError
      for (const [toolName, badArgs] of [
        ['npm_upsert_redirection_host', { ssl_forced: true }],
        ['npm_upsert_dead_host', { ssl_forced: true }],
        ['npm_upsert_stream', { incoming_port: 6380 }],
        ['npm_upsert_access_list', { pass_auth: false }],
      ] as const) {
        const missingCreate = await client.callTool({ name: toolName, arguments: { ...badArgs } });
        expect(missingCreate.isError).toBe(true);
        expect((missingCreate.structuredContent as any).summary).toContain('requires field(s)');
      }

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
      // R3-PB-02: Partial stream update disabling the sole active protocol fails closed with STREAM_PROTOCOL
      const disableSoleTcp = await client.callTool({
        name: 'npm_upsert_stream',
        arguments: { id: 1, tcp_forwarding: false },
      });
      expect((disableSoleTcp.structuredContent as any).status).toBe('REFUSED');
      expect((disableSoleTcp.structuredContent as any).data.control).toBe('STREAM_PROTOCOL');

      // Swapping TCP -> UDP atomically in one partial update is permitted
      const swapTcpToUdp = await client.callTool({
        name: 'npm_upsert_stream',
        arguments: { id: 1, tcp_forwarding: false, udp_forwarding: true },
      });
      expect((swapTcpToUdp.structuredContent as any).ok).toBe(true);
      expect((swapTcpToUdp.structuredContent as any).data.result.tcp_forwarding).toBe(false);
      expect((swapTcpToUdp.structuredContent as any).data.result.udp_forwarding).toBe(true);

      // Disabling the now-sole UDP protocol fails closed too
      const disableSoleUdp = await client.callTool({
        name: 'npm_upsert_stream',
        arguments: { id: 1, udp_forwarding: false },
      });
      expect((disableSoleUdp.structuredContent as any).status).toBe('REFUSED');
      expect((disableSoleUdp.structuredContent as any).data.control).toBe('STREAM_PROTOCOL');

      // Re-enabling TCP while UDP is active, then disabling UDP while TCP stays active succeeds
      const reEnableTcp = await client.callTool({
        name: 'npm_upsert_stream',
        arguments: { id: 1, tcp_forwarding: true },
      });
      expect((reEnableTcp.structuredContent as any).ok).toBe(true);

      const partialStream = await client.callTool({
        name: 'npm_upsert_stream',
        arguments: { id: 1, udp_forwarding: true },
      });
      expect((partialStream.structuredContent as any).ok).toBe(true);
      expect((partialStream.structuredContent as any).data.result.incoming_port).toBe(5432);
      expect((partialStream.structuredContent as any).data.result.tcp_forwarding).toBe(true);
      expect((partialStream.structuredContent as any).data.result.udp_forwarding).toBe(true);
      expect((partialStream.structuredContent as any).data.result.certificate_id).toBe(1);
      const dropUdpKeepTcp = await client.callTool({
        name: 'npm_upsert_stream',
        arguments: { id: 1, udp_forwarding: false },
      });
      expect((dropUdpKeepTcp.structuredContent as any).ok).toBe(true);
      expect((dropUdpKeepTcp.structuredContent as any).data.result.tcp_forwarding).toBe(true);
      expect((dropUdpKeepTcp.structuredContent as any).data.result.udp_forwarding).toBe(false);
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
      const createdAl = await client.callTool({
        name: 'npm_upsert_access_list',
        arguments: { name: 'Team', clients: [{ address: '10.0.0.0/8', directive: 'allow' }] },
      });
      expect((createdAl.structuredContent as any).ok).toBe(true);
      const createdAlId = (createdAl.structuredContent as any).data.result.id as number;
      const partialAl = await client.callTool({
        name: 'npm_upsert_access_list',
        arguments: { id: createdAlId, pass_auth: true },
      });
      expect((partialAl.structuredContent as any).ok).toBe(true);
      expect((partialAl.structuredContent as any).data.result.name).toBe('Team');
      expect((partialAl.structuredContent as any).data.result.pass_auth).toBe(true);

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
      // R2-PB-06: Wildcard domains are rejected for HTTP-01 challenge
      const wildcardHttpTest = await client.callTool({
        name: 'npm_test_http_challenge',
        arguments: { domains: ['*.example.com'] },
      });
      expect(wildcardHttpTest.isError).toBe(true);
      expect((wildcardHttpTest.structuredContent as any).summary).toContain('wildcard');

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

      // REQ-036: disable forbidden on /nginx/certificates and /nginx/access-lists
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
              locations: [
                {
                  path: '/a',
                  forward_scheme: 'http',
                  forward_host: '10.0.0.9',
                  forward_port: 8081,
                  advanced_config: 'add_header X-Loc 1;',
                },
              ],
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

        // REQ-034: S8 binary ZIP export writes 0600 ZIP inside NPM_OUTPUT_DIR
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
        const certPlan = (planCert.structuredContent as any).data.plan as {
          planId: string;
          approvalCode: string;
        };
        // REQ-036: Self-asserted explicit_approved=true and empty approval_code='' MUST be rejected in auto mode without elicitation!
        const rejectedAutoSelf = await c2.callTool({
          name: 'npm_apply_planned_change',
          arguments: { plan_id: certPlan.planId, explicit_approved: true },
        });
        expect(rejectedAutoSelf.isError).toBe(true);
        const rejectedEmptyCode = await c2.callTool({
          name: 'npm_apply_planned_change',
          arguments: { plan_id: certPlan.planId, approval_code: '' },
        });
        expect(rejectedEmptyCode.isError).toBe(true);

        // Valid approval_code succeeds in auto mode
        const applyCert = await c2.callTool({
          name: 'npm_apply_planned_change',
          arguments: { plan_id: certPlan.planId, approval_code: certPlan.approvalCode },
        });
        expect((applyCert.structuredContent as any).data.applied).toBe(true);
      } finally {
        await liveProxyAdv.close();
      }

      // REQ-036: Real MCP protocol elicitation (accept-true, decline, transport error, unsupported client)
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

      // URL-only elicitation client (without form capability) fails closed cleanly without crashing elicitInput
      const urlOnlyElicit = await connectClient(
        new FakeNpmServer(),
        {
          NPM_TOOLSET_PROFILE: 'full',
          NPM_ALLOW_WRITES: 'true',
          NPM_APPROVAL_MODE: 'elicitation-required',
        },
        { elicitationCapabilities: { url: {} } }
      );
      try {
        const p = await urlOnlyElicit.client.callTool({
          name: 'npm_plan_destructive_change',
          arguments: { action: 'disable', resource_path: '/nginx/proxy-hosts', target_id: 1 },
        });
        const a = await urlOnlyElicit.client.callTool({
          name: 'npm_apply_planned_change',
          arguments: { plan_id: (p.structuredContent as any).data.plan.planId },
        });
        expect(a.isError).toBe(true);
        expect((a.structuredContent as any).summary).toContain(
          'Approval requirement not satisfied'
        );
        expect((a.structuredContent as any).summary).not.toContain(
          'Client does not support form elicitation'
        );
      } finally {
        await urlOnlyElicit.close();
      }

      // createPlannerFromOptions wires options.nowMs into default HybridSafeModePlanner
      let plannerClock = 2_000_000;
      const clockedSession = await connectClient(
        new FakeNpmServer(),
        {
          NPM_TOOLSET_PROFILE: 'full',
          NPM_ALLOW_WRITES: 'true',
          NPM_APPROVAL_MODE: 'code-only',
        },
        { nowMs: () => plannerClock }
      );
      try {
        const pClock = await clockedSession.client.callTool({
          name: 'npm_plan_destructive_change',
          arguments: { action: 'disable', resource_path: '/nginx/proxy-hosts', target_id: 1 },
        });
        const clockPlan = (pClock.structuredContent as any).data.plan;
        plannerClock += 301_000;
        const aExpired = await clockedSession.client.callTool({
          name: 'npm_apply_planned_change',
          arguments: { plan_id: clockPlan.planId, approval_code: clockPlan.approvalCode },
        });
        expect((aExpired.structuredContent as any).status).toBe('REFUSED');
        expect((aExpired.structuredContent as any).data.control).toBe('PLAN_NOT_FOUND');
      } finally {
        await clockedSession.close();
      }

      // REQ-036 & R2-PB-02: Rollback on update, disable (enabled vs already-disabled), & delete (exists vs 404 recreate vs probe error) + non-recreatable cert
      const rbFake = new FakeNpmServer();
      const baseFetch = rbFake.createFetch();
      let failPutOnce = true;
      let failDisableCount = 2;
      let enableCalls = 0;
      let deleteHostMode: '500-no-delete' | '500-after-delete' | '500-probe-fail' | 'off' =
        '500-no-delete';
      let failProbeGetOnce = false;
      let failDeleteCertOnce = true;
      const rbSession = await connectClient(
        rbFake,
        { NPM_TOOLSET_PROFILE: 'full', NPM_ALLOW_WRITES: 'true', NPM_APPROVAL_MODE: 'auto' },
        {
          customFetch: async (input, init) => {
            const u = input instanceof URL ? input.toString() : '';
            if (u.endsWith('/api/nginx/proxy-hosts/1/enable') && init?.method === 'POST') {
              enableCalls += 1;
            }
            if (u.endsWith('/api/nginx/proxy-hosts/1') && init?.method === 'PUT' && failPutOnce) {
              failPutOnce = false;
              return new Response(JSON.stringify({ error: { message: 'boom' } }), { status: 500 });
            }
            if (
              u.endsWith('/api/nginx/proxy-hosts/1/disable') &&
              init?.method === 'POST' &&
              failDisableCount > 0
            ) {
              failDisableCount -= 1;
              return new Response(JSON.stringify({ error: { message: 'boom' } }), { status: 500 });
            }
            if (
              u.endsWith('/api/nginx/proxy-hosts/1') &&
              (!init?.method || init.method === 'GET') &&
              failProbeGetOnce
            ) {
              failProbeGetOnce = false;
              return new Response(JSON.stringify({ error: { message: 'probe down' } }), {
                status: 500,
              });
            }
            if (
              u.endsWith('/api/nginx/proxy-hosts/1') &&
              init?.method === 'DELETE' &&
              deleteHostMode !== 'off'
            ) {
              const mode = deleteHostMode;
              deleteHostMode = 'off';
              if (mode === '500-after-delete') {
                rbFake.proxyHosts.delete(1);
              }
              if (mode === '500-probe-fail') {
                failProbeGetOnce = true;
              }
              return new Response(JSON.stringify({ error: { message: 'boom' } }), { status: 500 });
            }
            if (
              u.endsWith('/api/nginx/certificates/1') &&
              init?.method === 'DELETE' &&
              failDeleteCertOnce
            ) {
              failDeleteCertOnce = false;
              rbFake.certificates.delete(1);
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
        expect(updRb.isError).toBe(true);
        expect((updRb.structuredContent as any).ok).toBe(false);
        expect((updRb.structuredContent as any).status).toBe('ERROR');
        expect((updRb.structuredContent as any).data.applied).toBe(false);
        expect((updRb.structuredContent as any).data.rolledBack).toBe(true);

        // Disable rollback on ENABLED host #1 calls /enable
        const pDis = await rbSession.client.callTool({
          name: 'npm_plan_destructive_change',
          arguments: { action: 'disable', resource_path: '/nginx/proxy-hosts', target_id: 1 },
        });
        const disPlan = (pDis.structuredContent as any).data.plan;
        const aDis = await rbSession.client.callTool({
          name: 'npm_apply_planned_change',
          arguments: { plan_id: disPlan.planId, approval_code: disPlan.approvalCode },
        });
        expect(aDis.isError).toBe(true);
        expect((aDis.structuredContent as any).data.rolledBack).toBe(true);
        expect(enableCalls).toBe(1);

        // R2-PB-02: Disable rollback on ALREADY-DISABLED host #1 skips /enable
        rbFake.proxyHosts.get(1)!.enabled = false;
        const pDisAlready = await rbSession.client.callTool({
          name: 'npm_plan_destructive_change',
          arguments: { action: 'disable', resource_path: '/nginx/proxy-hosts', target_id: 1 },
        });
        const disAlreadyPlan = (pDisAlready.structuredContent as any).data.plan;
        const aDisAlready = await rbSession.client.callTool({
          name: 'npm_apply_planned_change',
          arguments: { plan_id: disAlreadyPlan.planId, approval_code: disAlreadyPlan.approvalCode },
        });
        expect(aDisAlready.isError).toBe(true);
        expect((aDisAlready.structuredContent as any).data.rolledBack).toBe(true);
        expect(enableCalls).toBe(1);
        rbFake.proxyHosts.get(1)!.enabled = true;

        // (a) DELETE fails with 500 WITHOUT deleting -> rollback probes GET (200), skips duplicate POST!
        const sizeBeforeNoDelete = rbFake.proxyHosts.size;
        const pDelNoDel = await rbSession.client.callTool({
          name: 'npm_plan_destructive_change',
          arguments: { action: 'delete', resource_path: '/nginx/proxy-hosts', target_id: 1 },
        });
        const delNoDelPlan = (pDelNoDel.structuredContent as any).data.plan;
        const aDelNoDel = await rbSession.client.callTool({
          name: 'npm_apply_planned_change',
          arguments: { plan_id: delNoDelPlan.planId, approval_code: delNoDelPlan.approvalCode },
        });
        expect(aDelNoDel.isError).toBe(true);
        expect((aDelNoDel.structuredContent as any).data.rolledBack).toBe(true);
        expect(rbFake.proxyHosts.size).toBe(sizeBeforeNoDelete);
        expect(rbFake.proxyHosts.has(1)).toBe(true);

        // (b) DELETE fails with 500 AND probe GET fails with 500 -> rethrows rollbackError cleanly
        deleteHostMode = '500-probe-fail';
        const pDelProbeFail = await rbSession.client.callTool({
          name: 'npm_plan_destructive_change',
          arguments: { action: 'delete', resource_path: '/nginx/proxy-hosts', target_id: 1 },
        });
        const delProbeFailPlan = (pDelProbeFail.structuredContent as any).data.plan;
        const aDelProbeFail = await rbSession.client.callTool({
          name: 'npm_apply_planned_change',
          arguments: {
            plan_id: delProbeFailPlan.planId,
            approval_code: delProbeFailPlan.approvalCode,
          },
        });
        expect(aDelProbeFail.isError).toBe(true);
        expect((aDelProbeFail.structuredContent as any).data.rolledBack).toBe(false);

        // (c) DELETE actually deletes host #1 then fails -> rollback probes GET (404) & recreates cleanly via POST!
        deleteHostMode = '500-after-delete';
        const pDel = await rbSession.client.callTool({
          name: 'npm_plan_destructive_change',
          arguments: { action: 'delete', resource_path: '/nginx/proxy-hosts', target_id: 1 },
        });
        const delPlan = (pDel.structuredContent as any).data.plan;
        const aDel = await rbSession.client.callTool({
          name: 'npm_apply_planned_change',
          arguments: { plan_id: delPlan.planId, approval_code: delPlan.approvalCode },
        });
        expect(aDel.isError).toBe(true);
        expect((aDel.structuredContent as any).ok).toBe(false);
        expect((aDel.structuredContent as any).status).toBe('ERROR');
        expect((aDel.structuredContent as any).data.rolledBack).toBe(true);
        expect(rbFake.proxyHosts.size).toBe(sizeBeforeNoDelete);
        expect(rbFake.proxyHosts.has(1)).toBe(false);

        // Non-recreatable cert deleted then failed -> probe GET (404) triggers unsupported rollbackError cleanly
        const pDelCert = await rbSession.client.callTool({
          name: 'npm_plan_destructive_change',
          arguments: { action: 'delete', resource_path: '/nginx/certificates', target_id: 1 },
        });
        const delCertPlan = (pDelCert.structuredContent as any).data.plan;
        const aDelCert = await rbSession.client.callTool({
          name: 'npm_apply_planned_change',
          arguments: { plan_id: delCertPlan.planId, approval_code: delCertPlan.approvalCode },
        });
        expect(aDelCert.isError).toBe(true);
        expect((aDelCert.structuredContent as any).ok).toBe(false);
        expect((aDelCert.structuredContent as any).status).toBe('ERROR');
        expect((aDelCert.structuredContent as any).data.rolledBack).toBe(false);
        expect((aDelCert.structuredContent as any).data.rollbackError).toContain('unsupported');
      } finally {
        await rbSession.close();
      }
    } finally {
      await close();
    }
  });

  it('REQ-011, REQ-012, REQ-014, REQ-035 & REQ-036 tests profile/glob registration, LE RBAC/error propagation, drift refusal, auto elicitation, cert S1/dry_run, enable/upsert rollback & proxy update validation', async () => {
    // 1. proxy-ops, tls-ops, and NPM_TOOLS_ALLOW / NPM_TOOLS_DENY registration
    const proxyOps = await connectClient(new FakeNpmServer(), {
      NPM_TOOLSET_PROFILE: 'proxy-ops',
    });
    try {
      const names = (await proxyOps.client.listTools()).tools.map((t) => t.name);
      expect(names).toContain('npm_create_proxy_host');
      expect(names).toContain('npm_list_proxy_hosts');
      expect(names).not.toContain('npm_request_certificate');
      expect(names).not.toContain('npm_plan_destructive_change');
    } finally {
      await proxyOps.close();
    }

    const tlsOps = await connectClient(new FakeNpmServer(), { NPM_TOOLSET_PROFILE: 'tls-ops' });
    try {
      const names = (await tlsOps.client.listTools()).tools.map((t) => t.name);
      expect(names).toContain('npm_request_certificate');
      expect(names).toContain('npm_renew_certificate');
      expect(names).not.toContain('npm_create_proxy_host');
      expect(names).not.toContain('npm_plan_destructive_change');
    } finally {
      await tlsOps.close();
    }

    const globFiltered = await connectClient(new FakeNpmServer(), {
      NPM_TOOLSET_PROFILE: 'full',
      NPM_TOOLS_ALLOW: 'npm_list_*',
      NPM_TOOLS_DENY: '*audit*',
    });
    try {
      const names = (await globFiltered.client.listTools()).tools.map((t) => t.name);
      expect(names.length).toBeGreaterThan(0);
      expect(names.every((n) => n.startsWith('npm_list_'))).toBe(true);
      expect(names).not.toContain('npm_list_audit_log');
    } finally {
      await globFiltered.close();
    }

    // 2. principalHasMutate=false refusal on npm_create_proxy_host_with_letsencrypt + inner ok:false propagation
    const noMutFake = new FakeNpmServer();
    const noMut = await connectClient(
      noMutFake,
      { NPM_TOOLSET_PROFILE: 'full', NPM_ALLOW_WRITES: 'true' },
      { principalHasMutate: false }
    );
    try {
      const leDenied = await noMut.client.callTool({
        name: 'npm_create_proxy_host_with_letsencrypt',
        arguments: {
          domain_names: ['le-rbac.example.com'],
          forward_scheme: 'http',
          forward_host: '10.0.0.9',
          forward_port: 8080,
        },
      });
      expect((leDenied.structuredContent as any).status).toBe('REFUSED');
      expect((leDenied.structuredContent as any).data.control).toBe('RBAC_MUTATE_DENIED');

      // R2-PB-06: npm_test_http_challenge enforces write/RBAC mutation gates
      const testHttpDenied = await noMut.client.callTool({
        name: 'npm_test_http_challenge',
        arguments: { domains: ['app.example.com'] },
      });
      expect((testHttpDenied.structuredContent as any).status).toBe('REFUSED');
      expect((testHttpDenied.structuredContent as any).data.control).toBe('RBAC_MUTATE_DENIED');
    } finally {
      await noMut.close();
    }

    const leFailFake = new FakeNpmServer();
    const leFailBaseFetch = leFailFake.createFetch();
    const leFailSession = await connectClient(
      leFailFake,
      { NPM_TOOLSET_PROFILE: 'full', NPM_ALLOW_WRITES: 'true' },
      {
        customFetch: async (input, init) => {
          const u = input instanceof URL ? input.toString() : '';
          if (u.endsWith('/api/nginx/certificates') && init?.method === 'POST') {
            return new Response(JSON.stringify({ error: { message: 'ACME challenge failed' } }), {
              status: 400,
            });
          }
          return leFailBaseFetch(input, init);
        },
      }
    );
    try {
      const leErr = await leFailSession.client.callTool({
        name: 'npm_create_proxy_host_with_letsencrypt',
        arguments: {
          domain_names: ['le-fail.example.com'],
          forward_scheme: 'http',
          forward_host: '10.0.0.9',
          forward_port: 8080,
        },
      });
      expect(leErr.isError).toBe(true);
      expect((leErr.structuredContent as any).ok).toBe(false);
      expect((leErr.structuredContent as any).status).toBe('ERROR');
      expect((leErr.structuredContent as any).data.failed_step).toBe('create_certificate');
    } finally {
      await leFailSession.close();
    }

    // 3. End-to-end PLAN_SNAPSHOT_DRIFT refusal + approvalMode=auto real elicitation (accept & empty approval_code)
    const driftFake = new FakeNpmServer();
    const autoElicit = await connectClient(
      driftFake,
      {
        NPM_TOOLSET_PROFILE: 'full',
        NPM_ALLOW_WRITES: 'true',
        NPM_APPROVAL_MODE: 'auto',
      },
      { elicitationDecision: 'accept-true' }
    );
    try {
      // Plan -> mutate host #1 -> apply must fail with PLAN_SNAPSHOT_DRIFT
      const pDrift = await autoElicit.client.callTool({
        name: 'npm_plan_destructive_change',
        arguments: { action: 'disable', resource_path: '/nginx/proxy-hosts', target_id: 1 },
      });
      const driftPlan = (pDrift.structuredContent as any).data.plan;
      await autoElicit.client.callTool({
        name: 'npm_update_proxy_host',
        arguments: { id: 1, updates: { caching_enabled: true } },
      });
      const applyDrifted = await autoElicit.client.callTool({
        name: 'npm_apply_planned_change',
        arguments: { plan_id: driftPlan.planId, approval_code: driftPlan.approvalCode },
      });
      expect(applyDrifted.isError).toBe(true);
      expect(JSON.stringify(applyDrifted)).toContain('changed after destructive plan creation');

      // Fresh plan in auto mode with empty approval_code='' falls through to real elicitation and succeeds!
      const pAuto = await autoElicit.client.callTool({
        name: 'npm_plan_destructive_change',
        arguments: { action: 'disable', resource_path: '/nginx/proxy-hosts', target_id: 1 },
      });
      const autoPlan = (pAuto.structuredContent as any).data.plan;
      const applyAuto = await autoElicit.client.callTool({
        name: 'npm_apply_planned_change',
        arguments: { plan_id: autoPlan.planId, approval_code: '   ' },
      });
      expect((applyAuto.structuredContent as any).ok).toBe(true);
      expect((applyAuto.structuredContent as any).data.applied).toBe(true);
    } finally {
      await autoElicit.close();
    }

    // 4. S1 on npm_request_certificate & npm_renew_certificate (protected dep, unattached protected cert, missing domain_names, dry_run & override)
    const certFake = new FakeNpmServer();
    certFake.certificates.set(3, {
      id: 3,
      provider: 'letsencrypt',
      domain_names: ['npm.protected.local'],
      expires_on: '2027-06-01T00:00:00.000Z',
    });
    certFake.certificates.set(4, { id: 4, provider: 'letsencrypt' });
    const certSession = await connectClient(certFake, {
      NPM_TOOLSET_PROFILE: 'full',
      NPM_ALLOW_WRITES: 'true',
    });
    try {
      const reqS1 = await certSession.client.callTool({
        name: 'npm_request_certificate',
        arguments: { domain_names: ['npm.protected.local'], dry_run: true },
      });
      expect((reqS1.structuredContent as any).status).toBe('REFUSED');
      expect((reqS1.structuredContent as any).data.control).toBe('S1');

      const renewDepS1 = await certSession.client.callTool({
        name: 'npm_renew_certificate',
        arguments: { id: 2 },
      });
      expect((renewDepS1.structuredContent as any).status).toBe('REFUSED');
      expect((renewDepS1.structuredContent as any).data.control).toBe('S1');

      const renewDomainS1 = await certSession.client.callTool({
        name: 'npm_renew_certificate',
        arguments: { id: 3 },
      });
      expect((renewDomainS1.structuredContent as any).status).toBe('REFUSED');
      expect((renewDomainS1.structuredContent as any).data.control).toBe('S1');

      const renewMalformedS1 = await certSession.client.callTool({
        name: 'npm_renew_certificate',
        arguments: { id: 4 },
      });
      expect((renewMalformedS1.structuredContent as any).status).toBe('REFUSED');
      expect((renewMalformedS1.structuredContent as any).data.control).toBe('S1');

      const renewDry = await certSession.client.callTool({
        name: 'npm_renew_certificate',
        arguments: { id: 1, dry_run: true },
      });
      expect((renewDry.structuredContent as any).status).toBe('DRY_RUN');

      // R2-PB-01: Destructive plan & apply refuse unattached protected certs (#3) and malformed certs without domain_names (#4) fail-closed under S1
      const planUnattachedProtCert = await certSession.client.callTool({
        name: 'npm_plan_destructive_change',
        arguments: { action: 'delete', resource_path: '/nginx/certificates', target_id: 3 },
      });
      expect((planUnattachedProtCert.structuredContent as any).status).toBe('REFUSED');
      expect((planUnattachedProtCert.structuredContent as any).data.control).toBe('S1');

      const planMalformedCert = await certSession.client.callTool({
        name: 'npm_plan_destructive_change',
        arguments: { action: 'delete', resource_path: '/nginx/certificates', target_id: 4 },
      });
      expect((planMalformedCert.structuredContent as any).status).toBe('REFUSED');
      expect((planMalformedCert.structuredContent as any).data.control).toBe('S1');

      // Apply-time S1 re-check: cert #1 planned safely, then mutated to cover protected domain -> apply refused!
      const safeCertPlanRes = await certSession.client.callTool({
        name: 'npm_plan_destructive_change',
        arguments: { action: 'delete', resource_path: '/nginx/certificates', target_id: 1 },
      });
      const safeCertPlan = (safeCertPlanRes.structuredContent as any).data.plan;
      certFake.certificates.set(1, {
        ...certFake.certificates.get(1)!,
        domain_names: ['npm.protected.local'],
      });
      const applyMutatedProtCert = await certSession.client.callTool({
        name: 'npm_apply_planned_change',
        arguments: { plan_id: safeCertPlan.planId, approval_code: safeCertPlan.approvalCode },
      });
      expect((applyMutatedProtCert.structuredContent as any).status).toBe('REFUSED');
      expect((applyMutatedProtCert.structuredContent as any).data.control).toBe('S1');
    } finally {
      await certSession.close();
    }

    const certOverrideSession = await connectClient(certFake, {
      NPM_TOOLSET_PROFILE: 'full',
      NPM_ALLOW_WRITES: 'true',
      NPM_ALLOW_PROTECTED_DOMAIN_OVERRIDE: 'true',
    });
    try {
      const renewOverridden = await certOverrideSession.client.callTool({
        name: 'npm_renew_certificate',
        arguments: { id: 2, dry_run: true },
      });
      expect((renewOverridden.structuredContent as any).status).toBe('DRY_RUN');
    } finally {
      await certOverrideSession.close();
    }

    // 5. npm_enable_host dry_run + prior-state rollback & finishResourceUpsert rollback (redirection-hosts & access-lists)
    const opsFake = new FakeNpmServer();
    opsFake.accessLists.set(2, {
      id: 2,
      name: 'Unattached Team',
      satisfy_any: false,
      pass_auth: false,
      items: [{ username: 'u1', password: 'pw1' }],
      clients: [{ address: '10.1.0.0/16', directive: 'allow' }],
    });
    opsFake.proxyHosts.get(1)!.enabled = false;
    const opsBaseFetch = opsFake.createFetch();
    let disableCalls = 0;
    let failEnableCount = 2;
    let failRedirPutOnce = true;
    let failAlPutOnce = true;
    const opsSession = await connectClient(
      opsFake,
      { NPM_TOOLSET_PROFILE: 'full', NPM_ALLOW_WRITES: 'true' },
      {
        customFetch: async (input, init) => {
          const u = input instanceof URL ? input.toString() : '';
          if (u.endsWith('/api/nginx/proxy-hosts/1/disable') && init?.method === 'POST') {
            disableCalls += 1;
          }
          if (
            u.endsWith('/api/nginx/proxy-hosts/1/enable') &&
            init?.method === 'POST' &&
            failEnableCount > 0
          ) {
            failEnableCount -= 1;
            return new Response(JSON.stringify({ error: { message: 'enable fault' } }), {
              status: 500,
            });
          }
          if (
            u.endsWith('/api/nginx/redirection-hosts/1') &&
            init?.method === 'PUT' &&
            failRedirPutOnce
          ) {
            failRedirPutOnce = false;
            return new Response(JSON.stringify({ error: { message: 'redir put fault' } }), {
              status: 500,
            });
          }
          if (u.endsWith('/api/nginx/access-lists/2') && init?.method === 'PUT' && failAlPutOnce) {
            failAlPutOnce = false;
            return new Response(JSON.stringify({ error: { message: 'al put fault' } }), {
              status: 500,
            });
          }
          return opsBaseFetch(input, init);
        },
      }
    );
    try {
      const enDry = await opsSession.client.callTool({
        name: 'npm_enable_host',
        arguments: { family: 'proxy-hosts', id: 1, dry_run: true },
      });
      expect((enDry.structuredContent as any).status).toBe('DRY_RUN');

      // Disabled host #1 -> failed enable triggers /disable rollback
      const enRbDisabled = await opsSession.client.callTool({
        name: 'npm_enable_host',
        arguments: { family: 'proxy-hosts', id: 1 },
      });
      expect(enRbDisabled.isError).toBe(true);
      expect((enRbDisabled.structuredContent as any).ok).toBe(false);
      expect((enRbDisabled.structuredContent as any).status).toBe('ERROR');
      expect((enRbDisabled.structuredContent as any).data.rolledBack).toBe(true);
      expect(disableCalls).toBe(1);

      // Already-enabled host #1 -> failed enable does NOT wrongly call /disable
      opsFake.proxyHosts.get(1)!.enabled = true;
      const enRbEnabled = await opsSession.client.callTool({
        name: 'npm_enable_host',
        arguments: { family: 'proxy-hosts', id: 1 },
      });
      expect(enRbEnabled.isError).toBe(true);
      expect((enRbEnabled.structuredContent as any).data.rolledBack).toBe(true);
      expect(disableCalls).toBe(1);

      // finishResourceUpsert rollback on redirection-hosts
      const redirRb = await opsSession.client.callTool({
        name: 'npm_upsert_redirection_host',
        arguments: {
          id: 1,
          domain_names: ['old.example.com'],
          forward_http_code: 302,
          forward_scheme: 'https',
          forward_domain_name: 'app.example.com',
        },
      });
      expect(redirRb.isError).toBe(true);
      expect((redirRb.structuredContent as any).ok).toBe(false);
      expect((redirRb.structuredContent as any).status).toBe('ERROR');
      expect((redirRb.structuredContent as any).data.rolledBack).toBe(true);

      // Destructive plan for unattached access-list #2 inspects with expand=items,clients
      const planAlDel = await opsSession.client.callTool({
        name: 'npm_plan_destructive_change',
        arguments: { action: 'delete', resource_path: '/nginx/access-lists', target_id: 2 },
      });
      expect((planAlDel.structuredContent as any).ok).toBe(true);
      expect((planAlDel.structuredContent as any).data.preview.clients).toHaveLength(1);

      // finishResourceUpsert rollback on access-lists (fetches ?expand=items,clients & restores them!)
      const alRb = await opsSession.client.callTool({
        name: 'npm_upsert_access_list',
        arguments: { id: 2, name: 'Should Rollback' },
      });
      expect(alRb.isError).toBe(true);
      expect((alRb.structuredContent as any).ok).toBe(false);
      expect((alRb.structuredContent as any).status).toBe('ERROR');
      expect((alRb.structuredContent as any).data.rolledBack).toBe(true);
      expect((opsFake.accessLists.get(2)?.clients as unknown[]).length).toBe(1);

      // 6. Strict npm_update_proxy_host validation for domain_names, forward_*, advanced_config & locations
      const invalidUpdatesList: Record<string, unknown>[] = [
        { domain_names: 'not-an-array' },
        { domain_names: [123] },
        { forward_scheme: 123 },
        { forward_scheme: 'ftp' },
        { forward_host: 123 },
        { forward_port: '8080' },
        { advanced_config: 123 },
        { locations: [null] },
        { locations: 'bad' },
        {
          locations: [
            {
              path: '/../etc/passwd',
              forward_scheme: 'http',
              forward_host: '10.0.0.1',
              forward_port: 80,
            },
          ],
        },
      ];
      for (const badUpdates of invalidUpdatesList) {
        const res = await opsSession.client.callTool({
          name: 'npm_update_proxy_host',
          arguments: { id: 1, updates: badUpdates },
        });
        expect(res.isError).toBe(true);
        expect((res.structuredContent as any).status).toBe('ERROR');
      }

      // Valid forward_* update succeeds
      const validUpd = await opsSession.client.callTool({
        name: 'npm_update_proxy_host',
        arguments: {
          id: 1,
          updates: {
            forward_scheme: 'https',
            forward_host: '10.0.0.9',
            forward_port: 8443,
          },
        },
      });
      expect((validUpd.structuredContent as any).ok).toBe(true);
    } finally {
      await opsSession.close();
    }
  });
});
