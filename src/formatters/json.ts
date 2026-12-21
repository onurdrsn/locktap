import type { Report } from '../report.js';
import { SCHEMA_VERSION, VERSION } from '../version.js';

export function formatJson(report: Report): string {
  const body = {
    schemaVersion: SCHEMA_VERSION,
    tool: { name: 'locktap', version: VERSION },
    command: report.command,
    root: report.root,
    scopes: report.scopes,
    score: report.score,
    summary: { total: report.findings.length, ...report.counts },
    targets: report.targets,
    notes: report.notes,
    findings: report.findings,
  };
  return `${JSON.stringify(body, null, 2)}\n`;
}
