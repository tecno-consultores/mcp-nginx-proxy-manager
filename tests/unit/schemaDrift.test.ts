// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { parse as parseYaml } from 'yaml';
import { loadRuntimeConfig } from '../../src/config/inventory.js';
import { createNpmMcpServer } from '../../src/server/mcpServer.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from '../../src/version.js';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');

describe('REQ-025, REQ-026, REQ-039 & REQ-041: Manifest Parity, Docker/Pack Contracts, Governance & OpenAPI Guard', () => {
  it('REQ-026, REQ-041 & REQ-046 maintains exact version, CALM v3.30, Stryker >=24 modules, and QA-11X governance parity', () => {
    const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8')) as {
      name: string;
      version: string;
      mcpName: string;
    };
    const srv = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'server.json'), 'utf8')) as {
      name: string;
      version: string;
      packages: Array<{ identifier: string; version: string }>;
    };
    const calm = JSON.parse(
      fs.readFileSync(
        path.join(REPO_ROOT, 'architecture/mcp-nginx-proxy-manager.calm.json'),
        'utf8'
      )
    ) as {
      metadata: Array<{ 'qa-11x'?: { version: string; standard: string } }>;
      nodes: Array<{ 'unique-id': string }>;
    };
    const stryker = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, 'stryker.config.json'), 'utf8')
    ) as { mutate: string[]; thresholds: { break: number } };

    expect(pkg.name).toBe(PACKAGE_NAME);
    expect(pkg.version).toBe(PACKAGE_VERSION);
    expect(srv.name).toBe(pkg.mcpName);
    expect(srv.version).toBe(pkg.version);
    expect(srv.packages[0]?.identifier).toBe(pkg.name);
    expect(srv.packages[0]?.version).toBe(pkg.version);
    expect(calm.metadata[0]?.['qa-11x']?.version).toBe(pkg.version);
    expect(calm.metadata[0]?.['qa-11x']?.standard).toBe('QA-11X v3.30');
    expect(calm.nodes.some((n) => n['unique-id'] === 'npm-registry')).toBe(true);
    expect(calm.nodes.some((n) => n['unique-id'] === 'oidc-jwks-provider')).toBe(true);
    expect(stryker.mutate.length).toBeGreaterThanOrEqual(24);
    expect(stryker.thresholds.break).toBeGreaterThanOrEqual(80);

    for (const rel of [
      'lefthook.yml',
      '.agents/boundaries.json',
      'config/npm-fleet.sample.yaml',
      'scripts/actualizar-grafos-graphify.sh',
      'tests/bats/scripts.bats',
      'tests/integration/realWorld.test.ts',
    ]) {
      expect(fs.existsSync(path.join(REPO_ROOT, rel)), `missing governance file: ${rel}`).toBe(
        true
      );
    }
  });

  it('REQ-026 enforces <20 KB SKILL.md budget, 70 pinned NPM operations, and zero /tokens oracle tools', () => {
    const skillBytes = fs.statSync(path.join(REPO_ROOT, 'assets/SKILL.md')).size;
    expect(skillBytes).toBeGreaterThan(500);
    expect(skillBytes).toBeLessThan(20_480);

    const openApi = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, 'schemas/npm-openapi-2.17.1.json'), 'utf8')
    ) as { operations: unknown[] };
    expect(openApi.operations.length).toBe(70);

    const runtime = loadRuntimeConfig({
      NPM_URL: 'http://127.0.0.1:81',
      NPM_EMAIL: 'agent@example.com',
      NPM_PASSWORD: 'secret',
      NPM_TOOLSET_PROFILE: 'full',
    });
    const created = createNpmMcpServer({ runtime });
    expect(created.registeredToolNames).toHaveLength(40);
    expect(created.registeredToolNames.some((n) => n.includes('token'))).toBe(false);
  });

  it('REQ-039 validates config/npm-fleet.sample.yaml via loadRuntimeConfig on a 0600 copy', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-npm-sample-'));
    try {
      const sampleSrc = path.join(REPO_ROOT, 'config/npm-fleet.sample.yaml');
      const tmpFleet = path.join(tmpDir, 'npm-fleet.yaml');
      fs.copyFileSync(sampleSrc, tmpFleet);
      fs.chmodSync(tmpFleet, 0o600);

      const runtime = loadRuntimeConfig({
        NPM_INVENTORY_FILE: tmpFleet,
        NPM_HOMELAB_PASSWORD: 'sample-homelab-password',
        NPM_PROD_PASSWORD: 'sample-prod-password',
      });

      expect(runtime.defaultInstanceId).toBe('homelab');
      expect(runtime.allowWrites).toBe(false);
      expect(runtime.toolsetProfile).toBe('sre-ro');
      expect(runtime.instances.size).toBe(2);

      const homelab = runtime.instances.get('homelab');
      const prod = runtime.instances.get('prod');
      expect(homelab?.url).toBe('http://127.0.0.1:81');
      expect(homelab?.allowWrites).toBe(false);
      expect(homelab?.protectedDomains).toContain('npm.homelab.local');
      expect(prod?.url).toBe('https://npm.prod.example.com');
      expect(prod?.allowWrites).toBe(false);
      expect(prod?.protectedDomains).toContain('*.critical.example.com');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('REQ-025 & REQ-039 verifies Dockerfile and docker-compose.yml hardening and HEALTHCHECK parity', () => {
    const dockerfile = fs.readFileSync(path.join(REPO_ROOT, 'Dockerfile'), 'utf8');
    const runtimeMarker = 'AS runtime';
    const runtimeIdx = dockerfile.indexOf(runtimeMarker);
    expect(runtimeIdx).toBeGreaterThan(-1);
    const runtimeStage = dockerfile.slice(runtimeIdx + runtimeMarker.length);
    const runtimeLines = runtimeStage.split('\n').map((line) => line.trim());

    expect(runtimeLines).toContain('USER 10001:10001');
    const runtimeCopyLines = runtimeLines.filter((line) => line.startsWith('COPY '));
    expect(runtimeCopyLines.length).toBeGreaterThanOrEqual(5);
    expect(runtimeCopyLines.some((line) => line.includes('--chown='))).toBe(false);

    const outputRunIdx = runtimeStage.indexOf(
      'RUN mkdir -p /app/output && chown 10001:10001 /app/output && chmod 700 /app/output'
    );
    const userIdx = runtimeStage.indexOf('USER 10001:10001');
    expect(outputRunIdx).toBeGreaterThan(-1);
    expect(userIdx).toBeGreaterThan(outputRunIdx);

    const hcIdx = runtimeStage.indexOf('HEALTHCHECK ');
    const entrypointIdx = runtimeStage.indexOf('ENTRYPOINT ', hcIdx);
    expect(hcIdx).toBeGreaterThan(-1);
    expect(entrypointIdx).toBeGreaterThan(hcIdx);
    const hcSection = runtimeStage.slice(hcIdx, entrypointIdx);
    expect(hcSection).toContain('process.env.MCP_HTTP_PORT');
    expect(hcSection).toContain("'3000'");
    expect(hcSection).toContain('/healthz');

    const compose = parseYaml(
      fs.readFileSync(path.join(REPO_ROOT, 'docker-compose.yml'), 'utf8')
    ) as {
      services: {
        'mcp-nginx-proxy-manager': {
          read_only: boolean;
          user: string;
          cap_drop: string[];
          security_opt: string[];
          environment: Record<string, string>;
          healthcheck: { test: string[] };
        };
      };
    };
    const svc = compose.services['mcp-nginx-proxy-manager'];
    expect(svc.read_only).toBe(true);
    expect(svc.user).toContain('10001');
    expect(svc.cap_drop).toContain('ALL');
    expect(svc.security_opt).toContain('no-new-privileges:true');
    expect(svc.environment.NPM_ALLOW_WRITES).toBe('false');
    expect(svc.environment.NPM_URL).toBe('${NPM_URL:-}');
    expect(svc.environment.NPM_EMAIL).toBe('${NPM_EMAIL:-}');
    expect(svc.environment.NPM_PASSWORD).toBe('${NPM_PASSWORD:-}');
    expect(svc.environment.MCP_HTTP_PORT).toBe('3000');

    const composeHealthCmd = svc.healthcheck.test.join(' ');
    expect(composeHealthCmd).toContain('process.env.MCP_HTTP_PORT');
    expect(composeHealthCmd).toContain("'3000'");
    expect(composeHealthCmd).toContain('/healthz');
  });
});
