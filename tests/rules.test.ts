import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { analyzeWorkspace, securityScore } from '../src/analyzers/index.js';
import { runDemo } from '../src/demo.js';
import { docsUrl, makeFinding, RULES } from '../src/rules.js';
import type { RuleId } from '../src/types.js';
import { VERSION } from '../src/version.js';

describe('rule catalog', () => {
  it('has every rule id with docsUrl format', () => {
    const ids = Object.keys(RULES) as RuleId[];
    expect(ids).toHaveLength(14);
    for (const id of ids) {
      expect(RULES[id].id).toBe(id);
      expect(docsUrl(id)).toBe(`https://locktap.onurd.com.tr/rules/${id.toLowerCase()}`);
    }
  });

  it('findings carry all required fields', () => {
    const f = makeFinding('LT-SUP-001', { message: 'm', file: 'a', line: 3, evidence: 'e' });
    expect(f).toMatchObject({ ruleId: 'LT-SUP-001', severity: 'medium', file: 'a', line: 3, evidence: 'e', docsUrl: 'https://locktap.onurd.com.tr/rules/lt-sup-001' });
    expect(f.remediation.length).toBeGreaterThan(10);
  });

  it('score is clamped 0..100', () => {
    expect(securityScore([])).toBe(100);
    expect(securityScore([makeFinding('LT-SUP-001', { message: '', file: '' })])).toBe(93);
    expect(securityScore(Array.from({ length: 10 }, () => makeFinding('LT-SEC-001', { message: '', file: '' })))).toBe(0);
  });

  it('VERSION matches package.json', () => {
    const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version: string };
    expect(VERSION).toBe(pkg.version);
  });
});

describe('demo', () => {
  it('covers secrets, unicode, unpinned npx, shell hooks, injection and drift', () => {
    const { report } = runDemo();
    const ids = new Set(report.findings.map((f) => f.ruleId));
    for (const id of ['LT-SEC-001', 'LT-SEC-002', 'LT-UNI-001', 'LT-UNI-002', 'LT-INJ-001', 'LT-INJ-002', 'LT-SUP-001', 'LT-SUP-002', 'LT-SUP-003', 'LT-PRV-001', 'LT-PRV-002', 'LT-DRF-001']) {
      expect(ids, id).toContain(id);
    }
    for (const f of report.findings) {
      expect(f.docsUrl).toBe(docsUrl(f.ruleId));
      expect(f.remediation).toBeTruthy();
    }
  });

  it('analyzeWorkspace output is sorted by severity', () => {
    const { workspace } = runDemo();
    const sev = analyzeWorkspace(workspace).map((f) => f.severity);
    const order = ['critical', 'high', 'medium', 'low', 'info'];
    expect(sev).toEqual([...sev].sort((a, b) => order.indexOf(a) - order.indexOf(b)));
  });
});
