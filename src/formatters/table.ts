import type { Report } from '../report.js';
import { SEVERITIES, type Severity } from '../types.js';
import { VERSION } from '../version.js';

export interface Colors {
  enabled: boolean;
  /** List suppressed findings individually. */
  verbose?: boolean;
}

const CODES: Readonly<Record<string, [number, number]>> = {
  bold: [1, 22], dim: [2, 22], red: [31, 39], yellow: [33, 39], blue: [34, 39],
  magenta: [35, 39], cyan: [36, 39], green: [32, 39], gray: [90, 39], bgRed: [41, 49],
};

function paint(c: Colors, style: keyof typeof CODES & string, s: string): string {
  const code = CODES[style];
  return c.enabled && code ? `\u001b[${code[0]}m${s}\u001b[${code[1]}m` : s;
}

const SEV_STYLE: Readonly<Record<Severity, string>> = {
  critical: 'bgRed', high: 'red', medium: 'yellow', low: 'blue', info: 'gray',
};

/** Visible width (strip ANSI escapes). */
function width(s: string): number {
  return [...s.replace(/\u001b\[[0-9;]*m/g, '')].length;
}

function pad(s: string, n: number): string {
  return s + ' '.repeat(Math.max(0, n - width(s)));
}

function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? '' : 's'}`;
}

export function formatTable(report: Report, colors: Colors): string {
  const score = report.score;
  const scoreStyle = score >= 80 ? 'green' : score >= 50 ? 'yellow' : 'red';
  const filled = Math.round(score / 5);
  const bar = `${'█'.repeat(filled)}${'░'.repeat(20 - filled)}`;
  const t = report.targets;
  const targetLine = [
    plural(t.mcpServers, 'MCP server'), plural(t.rules, 'rule file'), plural(t.skills, 'skill'),
    plural(t.scripts, 'script'), plural(t.hooks, 'hook'),
    ...(t.tools > 0 ? [plural(t.tools, 'tool')] : []),
  ].join(' · ');
  const sevLine = SEVERITIES.filter((s) => s !== 'info' || report.counts.info > 0)
    .map((s) => {
      const style = report.counts[s] === 0 ? 'gray' : s === 'critical' ? 'red' : SEV_STYLE[s];
      return paint(colors, style, `${report.counts[s]} ${s}`);
    })
    .join(' · ') + (report.suppressed.length > 0 ? paint(colors, 'gray', ` · ${report.suppressed.length} suppressed`) : '');

  const lines = [
    `${paint(colors, 'bold', `locktap ${VERSION}`)} ${paint(colors, 'dim', `· ${report.command} · ${report.root} · scope: ${report.scopes.join('+')}`)}`,
    `Security Score  ${paint(colors, scoreStyle, `${score}/100`)}  ${paint(colors, scoreStyle, bar)}`,
    `Targets         ${targetLine}`,
    `Findings        ${sevLine}`,
  ];
  const inner = Math.max(...lines.map(width)) + 2;
  const out: string[] = [];
  out.push(`╭${'─'.repeat(inner)}╮`);
  for (const l of lines) out.push(`│ ${pad(l, inner - 2)} │`);
  out.push(`╰${'─'.repeat(inner)}╯`);

  for (const note of report.notes) out.push(paint(colors, 'cyan', `ℹ ${note}`));

  const suppressedList = (): void => {
    if (!colors.verbose || report.suppressed.length === 0) return;
    out.push('', paint(colors, 'bold', `SUPPRESSED (${report.suppressed.length})`));
    for (const s of report.suppressed) {
      const f = s.finding;
      out.push(`  ${paint(colors, 'gray', `${f.ruleId}  ${f.file}${f.line !== undefined ? `:${f.line}` : ''}`)}  ${f.message} ${paint(colors, 'dim', `— ${s.reason}`)}`);
    }
  };

  if (report.findings.length === 0) {
    out.push('', paint(colors, 'green', '✔ No findings.'));
    suppressedList();
    return `${out.join('\n')}\n`;
  }

  for (const sev of SEVERITIES) {
    const group = report.findings.filter((f) => f.severity === sev);
    if (group.length === 0) continue;
    out.push('', paint(colors, 'bold', `${sev.toUpperCase()} (${group.length})`));
    const locW = Math.min(48, Math.max(...group.map((f) => width(`${f.file}${f.line !== undefined ? `:${f.line}` : ''}`))));
    for (const f of group) {
      const badge = paint(colors, SEV_STYLE[sev] ?? 'gray', ` ${sev.toUpperCase().padEnd(8)} `);
      const loc = `${f.file}${f.line !== undefined ? `:${f.line}` : ''}`;
      out.push(`${badge} ${paint(colors, 'bold', f.ruleId)}  ${pad(paint(colors, 'cyan', loc), locW)}  ${f.message}`);
      if (f.evidence) out.push(`           ${paint(colors, 'dim', 'evidence')} ${f.evidence}`);
      out.push(`           ${paint(colors, 'dim', 'fix')}      ${f.remediation}`);
      out.push(`           ${paint(colors, 'dim', 'docs')}     ${paint(colors, 'gray', f.docsUrl)}`);
    }
  }
  suppressedList();
  return `${out.join('\n')}\n`;
}
