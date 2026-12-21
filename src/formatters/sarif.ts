import { RULES } from '../rules.js';
import type { Report } from '../report.js';
import type { RuleId, Severity } from '../types.js';
import { VERSION } from '../version.js';

const LEVEL: Readonly<Record<Severity, 'error' | 'warning' | 'note'>> = {
  critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note',
};

const SECURITY_SEVERITY: Readonly<Record<Severity, string>> = {
  critical: '9.5', high: '8.0', medium: '5.5', low: '3.0', info: '0.0',
};

export function formatSarif(report: Report): string {
  const ruleIds = Object.keys(RULES) as RuleId[];
  const rules = ruleIds.map((id) => {
    const r = RULES[id];
    return {
      id,
      name: r.title.replace(/[^A-Za-z0-9]+/g, ' ').trim().split(' ').map((w) => w.charAt(0).toUpperCase() + w.slice(1)).join(''),
      shortDescription: { text: r.title },
      fullDescription: { text: r.description },
      help: { text: r.remediation, markdown: `${r.remediation}\n\n[Documentation](https://locktap.onurd.com.tr/rules/${id.toLowerCase()})` },
      helpUri: `https://locktap.onurd.com.tr/rules/${id.toLowerCase()}`,
      defaultConfiguration: { level: LEVEL[r.severity] },
      properties: { 'security-severity': SECURITY_SEVERITY[r.severity], tags: ['security'], precision: 'high' },
    };
  });
  const toResult = (f: Report['findings'][number], suppression?: string) => {
    const region = f.line !== undefined ? { region: { startLine: f.line } } : {};
    return {
      ruleId: f.ruleId,
      ruleIndex: ruleIds.indexOf(f.ruleId),
      level: LEVEL[f.severity],
      message: { text: f.evidence ? `${f.message} Evidence: ${f.evidence}` : f.message },
      locations: [{ physicalLocation: { artifactLocation: { uri: f.file.replace(/^~\//, ''), ...(f.file.startsWith('~/') ? { uriBaseId: 'HOME' } : { uriBaseId: '%SRCROOT%' }) }, ...region } }],
      properties: { severity: f.severity, docsUrl: f.docsUrl },
      // SARIF-native suppression: code scanning shows these as dismissed, not open.
      ...(suppression !== undefined ? { suppressions: [{ kind: suppression.startsWith('inline') ? 'inSource' : 'external', justification: suppression }] } : {}),
    };
  };
  const results = [...report.findings.map((f) => toResult(f)), ...report.suppressed.map((s) => toResult(s.finding, s.reason))];
  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'locktap',
          version: VERSION,
          semanticVersion: VERSION,
          informationUri: 'https://locktap.onurd.com.tr',
          rules,
        },
      },
      results,
    }],
  };
  return `${JSON.stringify(sarif, null, 2)}\n`;
}
