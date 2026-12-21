import { countBySeverity, securityScore, sortFindings } from './analyzers/index.js';
import type { Finding, Severity, SuppressedFinding, TargetCounts, TargetScope } from './types.js';

export type Command = 'scan' | 'lock' | 'verify' | 'demo';

export interface Report {
  command: Command;
  /** Display root (home-normalized by the redactor at render time). */
  root: string;
  scopes: TargetScope[];
  targets: TargetCounts;
  findings: Finding[];
  /** Findings hidden by `.locktapignore` or inline `locktap-ignore` (never scored). */
  suppressed: SuppressedFinding[];
  score: number;
  counts: Record<Severity, number>;
  /** Informational lines (lockfile written, probe warnings, ...). */
  notes: string[];
}

export type ReportInput = Omit<Report, 'score' | 'counts' | 'suppressed'> & { suppressed?: SuppressedFinding[] };

export function buildReport(input: ReportInput): Report {
  const findings = sortFindings(input.findings);
  return {
    ...input,
    findings,
    suppressed: input.suppressed ?? [],
    score: securityScore(findings),
    counts: countBySeverity(findings),
  };
}
