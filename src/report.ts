import { countBySeverity, securityScore, sortFindings } from './analyzers/index.js';
import type { Finding, Severity, TargetCounts, TargetScope } from './types.js';

export type Command = 'scan' | 'lock' | 'verify' | 'demo';

export interface Report {
  command: Command;
  /** Display root (home-normalized by the redactor at render time). */
  root: string;
  scopes: TargetScope[];
  targets: TargetCounts;
  findings: Finding[];
  score: number;
  counts: Record<Severity, number>;
  /** Informational lines (lockfile written, probe warnings, ...). */
  notes: string[];
}

export function buildReport(input: Omit<Report, 'score' | 'counts'>): Report {
  const findings = sortFindings(input.findings);
  return { ...input, findings, score: securityScore(findings), counts: countBySeverity(findings) };
}
