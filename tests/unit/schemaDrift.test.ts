// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { loadRuntimeConfig } from '../../src/config/inventory.js';
import { createNpmMcpServer } from '../../src/server/mcpServer.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from '../../src/version.js';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');

describe('REQ-026 & REQ-041: Manifest Parity, SKILL.md Size Budget, Governance & OpenAPI Contract Guard', () => {
  it('REQ-026 & REQ-041 maintains exact version, CALM v3.27, Stryker >=20 modules, and QA-11X governance parity', () => {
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
    expect(calm.metadata[0]?.['qa-11x']?.standard).toBe('QA-11X v3.27');
    expect(calm.nodes.some((n) => n['unique-id'] === 'npm-registry')).toBe(true);
    expect(stryker.mutate.length).toBeGreaterThanOrEqual(20);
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
    expect(created.registeredToolNames).toHaveLength(39);
    expect(created.registeredToolNames.some((n) => n.includes('token'))).toBe(false);
  });
});
