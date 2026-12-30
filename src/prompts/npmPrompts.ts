// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { hasControlCharacters } from '../security/validators.js';

function sanitizePromptArg(value: string | undefined, fallback: string): string {
  const normalized = (value ?? fallback).normalize('NFKC').trim();
  if (normalized.length === 0 || hasControlCharacters(normalized)) {
    return fallback;
  }
  return normalized.slice(0, 128);
}

function sanitizePromptDays(value: string | undefined): string {
  const rawDays = sanitizePromptArg(value, '30');
  if (!/^\d+$/.test(rawDays)) {
    return '30';
  }
  const parsed = Number(rawDays);
  return parsed >= 1 && parsed <= 3650 ? String(parsed) : '30';
}

function userPromptMessage(text: string) {
  return {
    messages: [{ role: 'user' as const, content: { type: 'text' as const, text } }],
  };
}

export function registerNpmPrompts(server: McpServer): void {
  server.registerPrompt(
    'sop_onboard_service_https',
    {
      title: 'SOP: Onboard Service with HTTPS',
      description:
        "Guided zero-downtime onboarding workflow: check domain collisions, test HTTP-01, dry_run, create Let's Encrypt proxy host, and verify live TLS.",
      argsSchema: {
        domain: z.string().min(1).describe('Public FQDN to onboard.'),
        upstream: z.string().min(1).describe('Upstream host:port (e.g. 10.0.0.5:8080).'),
      },
    },
    (args) => {
      const domain = sanitizePromptArg(args.domain, 'app.example.com');
      const upstream = sanitizePromptArg(args.upstream, '127.0.0.1:8080');
      return userPromptMessage(
        `Onboard ${domain} -> ${upstream} in Nginx Proxy Manager:\n` +
          `1. Call npm_find_host_by_domain("${domain}") to verify no collision.\n` +
          `2. Call npm_test_http_challenge(["${domain}"]) (or choose DNS-01 for wildcards).\n` +
          `3. Run npm_create_proxy_host_with_letsencrypt with dry_run=true first, review, then execute.\n` +
          `4. Verify live leaf certificate expiry via npm_verify_tls_deployment.`
      );
    }
  );

  server.registerPrompt(
    'sop_certificate_renewal_triage',
    {
      title: 'SOP: Certificate Renewal Triage',
      description:
        'Identify expiring TLS certificates, inspect used_by hosts, validate HTTP-01/DNS-01, and safely renew.',
      argsSchema: {
        days: z.string().optional().describe('Expiry window in days (default 30).'),
      },
    },
    (args) => {
      const days = sanitizePromptDays(args.days);
      return userPromptMessage(
        `Run certificate renewal triage (window=${days}d):\n` +
          `1. Call npm_audit_expiring_certificates(days=${days}).\n` +
          `2. For each certificate with active used_by hosts, verify HTTP-01 via npm_test_http_challenge or review DNS-01 docs with npm_search_docs("certbot").\n` +
          `3. Renew expiring certificates with npm_renew_certificate and verify served leaf via npm_verify_tls_deployment.`
      );
    }
  );

  server.registerPrompt(
    'sop_security_posture_audit',
    {
      title: 'SOP: Security Posture & CVE Audit',
      description:
        'Execute the 21-control security audit, CVE check, and optional SARIF 2.1.0 export.',
      argsSchema: {
        instance: z.string().optional().describe('Target NPM instance ID.'),
      },
    },
    (args) => {
      const instance = sanitizePromptArg(args.instance, 'default');
      return userPromptMessage(
        `Perform a read-only security audit on NPM instance "${instance}":\n` +
          `1. Call npm_audit_security and npm_check_cves.\n` +
          `2. Group findings by CRITICAL -> HIGH -> MEDIUM -> LOW.\n` +
          `3. Offer concrete remediation steps without mutating protected domains (S1).`
      );
    }
  );

  server.registerPrompt(
    'sop_npm_docs_grounding',
    {
      title: 'SOP: Official Nginx Proxy Manager Docs Grounding',
      description:
        'Ground architectural advice, custom Nginx directives, Certbot plugins, or DB setup in official https://nginxproxymanager.com/ docs and /api/schema.',
      argsSchema: {
        topic: z.string().min(1).describe('Topic to research in official NPM docs.'),
      },
    },
    (args) => {
      const topic = sanitizePromptArg(args.topic, 'advanced-config');
      return userPromptMessage(
        `Research "${topic}" strictly from official Nginx Proxy Manager documentation:\n` +
          `1. Call npm_search_docs(query="${topic}", kind="all").\n` +
          `2. Fetch the top matching official page or api:<path> with npm_get_doc_topic.\n` +
          `3. Cite canonical https://nginxproxymanager.com/ URLs and verify compatibility against the connected NPM version.`
      );
    }
  );
}
