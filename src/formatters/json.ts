import type { Report } from '../report.js';
import { SCHEMA_VERSION, VERSION } from '../version.js';

export interface JsonOptions {
  /** Include the individual suppressed findings (always counted). */
  verbose?: boolean;
}

export function formatJson(report: Report, opts: JsonOptions = {}): string {
  const body = {
    schemaVersion: SCHEMA_VERSION,
    tool: { name: 'locktap', version: VERSION },
    command: report.command,
    root: report.root,
    scopes: report.scopes,
    score: report.score,
    summary: { total: report.findings.length, ...report.counts, suppressed: report.suppressed.length },
    targets: report.targets,
    notes: report.notes,
    findings: report.findings,
    ...(opts.verbose ? { suppressed: report.suppressed.map((s) => ({ ...s.finding, suppressedBy: s.reason })) } : {}),
  };
  return `${JSON.stringify(body, null, 2)}\n`;
}
