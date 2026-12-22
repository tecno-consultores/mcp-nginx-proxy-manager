// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { redactOutbound } from '../security/redactor.js';
import { auditExpiringCertificates } from '../services/diagnose.js';
import type { ToolRuntimeContext } from '../tools/readTools.js';

function loadEmbeddedSkillMarkdown(): string {
  const currentDir = path.dirname(fileURLToPath(import.meta.url));
  const skillPath = path.resolve(currentDir, '../../assets/SKILL.md');
  return fs.readFileSync(skillPath, 'utf8');
}

function jsonResource(uri: string, payload: unknown) {
  return {
    contents: [
      {
        uri,
        mimeType: 'application/json',
        text: JSON.stringify(redactOutbound(payload), null, 2),
      },
    ],
  };
}

export function registerNpmResources(server: McpServer, ctx: ToolRuntimeContext): void {
  server.registerResource(
    'npm-fleet-instances',
    'npm://fleet/instances',
    {
      title: 'NPM Fleet Instances',
      description:
        'Configured Nginx Proxy Manager instances and circuit breaker states (0 secrets).',
      mimeType: 'application/json',
    },
    () =>
      jsonResource(
        'npm://fleet/instances',
        ctx.listClients().map((c) => ({
          id: c.config.id,
          url: c.config.url,
          allow_writes: ctx.runtime.allowWrites && c.config.allowWrites,
          circuit_state: c.circuitBreaker.getState(),
        }))
      )
  );

  server.registerResource(
    'npm-hosts-summary',
    'npm://hosts/summary',
    {
      title: 'NPM Hosts Summary',
      description:
        'Compact summary of proxy hosts and redirection hosts on the default NPM instance.',
      mimeType: 'application/json',
    },
    async () => {
      const client = ctx.getClient();
      const [proxyHosts, redirectionHosts] = await Promise.all([
        client.get<Record<string, unknown>[]>('/nginx/proxy-hosts'),
        client.get<Record<string, unknown>[]>('/nginx/redirection-hosts'),
      ]);
      return jsonResource('npm://hosts/summary', {
        instance: client.config.id,
        proxy_host_count: proxyHosts.length,
        redirection_host_count: redirectionHosts.length,
        proxy_hosts: proxyHosts.map((h) => ({
          id: h.id,
          domain_names: h.domain_names,
          enabled: h.enabled,
        })),
      });
    }
  );

  server.registerResource(
    'npm-certs-expiring',
    'npm://certs/expiring',
    {
      title: 'NPM Expiring Certificates (30d)',
      description:
        'Expired certificates and certificates expiring within 30 days on the default NPM instance.',
      mimeType: 'application/json',
    },
    async () => {
      const certs = await auditExpiringCertificates(ctx.getClient(), 30, ctx.nowMs());
      return jsonResource('npm://certs/expiring', { certificates: certs });
    }
  );

  server.registerResource(
    'npm-operator-skill',
    'npm://skill/npm-operator',
    {
      title: 'NPM Zero-Trust Operator Skill',
      description: 'Embedded <20 KB zero-trust operational runbook for AI agents managing NPM.',
      mimeType: 'text/markdown',
    },
    () => ({
      contents: [
        {
          uri: 'npm://skill/npm-operator',
          mimeType: 'text/markdown',
          text: loadEmbeddedSkillMarkdown(),
        },
      ],
    })
  );
}
