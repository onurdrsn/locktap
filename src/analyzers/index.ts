/**
 * Analyzer entry point. Browser-safe: no Node.js imports.
 */
import { SEVERITY_RANK, type Finding, type Severity, type Workspace } from '../types.js';
import { analyzeInjection } from './injection.js';
import { analyzePrivileges } from './privileges.js';
import { analyzeSecrets } from './secrets.js';
import { analyzeSupplyChain } from './supply-chain.js';
import { analyzeUnicode } from './unicode.js';
import type { AnalyzerContext } from './util.js';

export type { AnalyzerContext } from './util.js';
export { analyzeInjection, analyzePrivileges, analyzeSecrets, analyzeSupplyChain, analyzeUnicode };

export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) =>
    SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
    a.file.localeCompare(b.file) ||
    (a.line ?? 0) - (b.line ?? 0) ||
    a.ruleId.localeCompare(b.ruleId));
}

export function dedupeFindings(findings: Finding[]): Finding[] {
  const seen = new Set<string>();
  return findings.filter((f) => {
    const key = `${f.ruleId}|${f.file}|${f.line ?? ''}|${f.message}|${f.evidence ?? ''}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

export function analyzeWorkspace(ws: Workspace, ctx: AnalyzerContext = {}): Finding[] {
  return sortFindings(dedupeFindings([
    ...analyzeSecrets(ws),
    ...analyzeUnicode(ws),
    ...analyzeInjection(ws),
    ...analyzeSupplyChain(ws),
    ...analyzePrivileges(ws, ctx),
  ]));
}

const DEDUCTION: Readonly<Record<Severity, number>> = { critical: 25, high: 15, medium: 7, low: 3, info: 0 };

/** 0–100 security score: start at 100 and deduct per finding by severity. */
export function securityScore(findings: Finding[]): number {
  const total = findings.reduce((sum, f) => sum + DEDUCTION[f.severity], 0);
  return Math.max(0, Math.min(100, 100 - total));
}

export function countBySeverity(findings: Finding[]): Record<Severity, number> {
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity]++;
  return counts;
}
