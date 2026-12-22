// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { redactOutbound } from '../security/redactor.js';
import { PACKAGE_NAME, PACKAGE_VERSION } from '../version.js';
import type { AuditSeverity, SecurityAuditReport, SecurityCheckResult } from './securityAudit.js';

export interface SarifExportResult {
  readonly sarifPath: string;
  readonly sarifSha256Path: string;
  readonly sarifSha256: string;
  readonly findingCount: number;
}

function mapSarifLevel(severity: AuditSeverity): 'error' | 'warning' | 'note' {
  if (severity === 'CRITICAL' || severity === 'HIGH') {
    return 'error';
  }
  return severity === 'MEDIUM' ? 'warning' : 'note';
}

function fingerprintFinding(instanceId: string, finding: SecurityCheckResult): string {
  return crypto
    .createHash('sha256')
    .update(`${instanceId}:${finding.id}:${finding.affectedIds.join(',')}`, 'utf8')
    .digest('hex');
}

function toSarifResult(instanceId: string, finding: SecurityCheckResult): Record<string, unknown> {
  return {
    ruleId: finding.id,
    level: mapSarifLevel(finding.severity),
    message: { text: `${finding.title}: ${finding.reason}` },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: `npm://${instanceId}/${finding.domain.toLowerCase()}` },
        },
      },
    ],
    partialFingerprints: {
      primaryLocationLineHash: fingerprintFinding(instanceId, finding),
    },
    properties: {
      severity: finding.severity,
      domain: finding.domain,
      affectedIds: finding.affectedIds,
    },
  };
}

export function buildSarif210Report(report: SecurityAuditReport): Record<string, unknown> {
  const failures = report.results.filter((r) => r.status === 'FAIL');
  const raw = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: PACKAGE_NAME,
            version: PACKAGE_VERSION,
            rules: report.results.map((r) => ({
              id: r.id,
              name: r.title,
              shortDescription: { text: r.title },
              properties: { severity: r.severity, domain: r.domain },
            })),
          },
        },
        results: failures.map((f) => toSarifResult(report.instanceId, f)),
      },
    ],
  };
  return redactOutbound(raw) as Record<string, unknown>;
}

export function exportComplianceSarif0600(
  outputDir: string,
  report: SecurityAuditReport
): SarifExportResult {
  fs.mkdirSync(outputDir, { recursive: true, mode: 0o700 });
  const safeId = report.instanceId.replace(/[^a-zA-Z0-9._-]/g, '_');
  const sarifPath = path.join(outputDir, `${safeId}.sarif`);
  const sarifSha256Path = `${sarifPath}.sha256`;
  const sarifDoc = buildSarif210Report(report);
  const content = `${JSON.stringify(sarifDoc, null, 2)}\n`;
  const sha256 = crypto.createHash('sha256').update(content, 'utf8').digest('hex');

  fs.writeFileSync(sarifPath, content, { mode: 0o600 });
  fs.chmodSync(sarifPath, 0o600);
  fs.writeFileSync(sarifSha256Path, `${sha256}\n`, { mode: 0o600 });
  fs.chmodSync(sarifSha256Path, 0o600);

  return {
    sarifPath,
    sarifSha256Path,
    sarifSha256: sha256,
    findingCount: report.failedChecks,
  };
}
