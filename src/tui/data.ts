/**
 * Report + Workspace -> TuiData. This is the redaction boundary for the TUI:
 * every string is passed through `redact` here, so state/render only ever see
 * redacted, `~`-normalized, invisible-char-escaped text. No Node.js imports.
 */
import type { Report } from '../report.js';
import { SEVERITY_RANK, type Finding, type Severity, type Workspace } from '../types.js';
import { VERSION } from '../version.js';
import type { Column, DetailLine, TuiData, TuiRow, TuiTab } from './state.js';

export type RedactFn = (text: string) => string;

function worst(findings: readonly Finding[]): Severity | undefined {
  let best: Severity | undefined;
  for (const f of findings) if (!best || SEVERITY_RANK[f.severity] > SEVERITY_RANK[best]) best = f.severity;
  return best;
}

function issuesCell(findings: readonly Finding[]): string {
  const w = worst(findings);
  return w ? `${findings.length} · ${w}` : '—';
}

function loc(file: string, line?: number): string {
  return line !== undefined ? `${file}:${line}` : file;
}

function findingLines(findings: readonly Finding[]): DetailLine[] {
  if (findings.length === 0) return [{ label: 'Findings', text: 'none' }];
  return findings.map((f, i) => ({
    label: i === 0 ? 'Findings' : '',
    text: `${f.ruleId} ${f.severity} — ${f.message}${f.line !== undefined ? ` (line ${f.line})` : ''}`,
    severity: f.severity,
  }));
}

function row(redact: RedactFn, cells: string[], detail: DetailLine[], extraSearch: string[], severity?: Severity): TuiRow {
  const rc = cells.map(redact);
  const rd = detail.map((d) => {
    const line: DetailLine = { text: redact(d.text) };
    if (d.label !== undefined) line.label = d.label;
    if (d.severity !== undefined) line.severity = d.severity;
    return line;
  });
  const haystack = [...rc, ...rd.map((d) => d.text), ...extraSearch.map(redact)].join('\n').toLowerCase();
  const out: TuiRow = { cells: rc, haystack, detail: rd };
  if (severity !== undefined) out.severity = severity;
  return out;
}

const FINDING_COLUMNS: readonly Column[] = [
  { title: 'SEV', width: 8, severityColor: true },
  { title: 'RULE', width: 10 },
  { path: true, title: 'LOCATION', weight: 2, min: 12, max: 48 },
  { title: 'SUMMARY', weight: 3, min: 10 },
];
const SERVER_COLUMNS: readonly Column[] = [
  { title: 'NAME', weight: 2, min: 8, max: 32 },
  { title: 'TRANSPORT', width: 15 },
  { path: true, title: 'SOURCE', weight: 3, min: 10 },
  { title: 'ISSUES', width: 13, severityColor: true },
];
const SKILL_COLUMNS: readonly Column[] = [
  { title: 'NAME', weight: 2, min: 8, max: 32 },
  { title: 'SCRIPTS', width: 7 },
  { path: true, title: 'PATH', weight: 3, min: 10 },
  { title: 'ISSUES', width: 13, severityColor: true },
];
const RULE_COLUMNS: readonly Column[] = [
  { title: 'TYPE', width: 10 },
  { title: 'NAME / EVENT', weight: 2, min: 10, max: 32 },
  { path: true, title: 'PATH', weight: 3, min: 10 },
  { title: 'ISSUES', width: 13, severityColor: true },
];

export function buildTuiData(report: Report, ws: Workspace, redact: RedactFn): TuiData {
  const findings = report.findings;

  const findingRows = findings.map((f) => row(redact,
    [f.severity.toUpperCase(), f.ruleId, loc(f.file, f.line), f.message],
    [
      { label: 'Rule', text: `${f.ruleId} · ${f.severity} · ${f.title}`, severity: f.severity },
      { label: 'Location', text: loc(f.file, f.line) },
      { label: 'Message', text: f.message },
      ...(f.evidence !== undefined ? [{ label: 'Evidence', text: f.evidence }] : []),
      { label: 'Fix', text: f.remediation },
      { label: 'Docs', text: f.docsUrl },
    ],
    [f.severity, f.title],
    f.severity));

  const serverRows = ws.servers.map((s) => {
    const related = findings.filter((f) => f.file === s.file && f.message.includes(`"${s.name}"`));
    const target = s.url ?? [s.command ?? '', ...s.args].join(' ').trim();
    const envKeys = Object.keys(s.env);
    const headerKeys = Object.keys(s.headers);
    return row(redact,
      [s.name, `${s.transport}/${s.client}`, loc(s.file, s.line), issuesCell(related)],
      [
        { label: 'Server', text: `${s.name} · ${s.transport} · ${s.client} · ${s.scope} scope` },
        { label: 'Source', text: loc(s.file, s.line) },
        { label: s.url ? 'URL' : 'Command', text: target || '(none)' },
        ...(envKeys.length ? [{ label: 'Env', text: envKeys.join(', ') }] : []),
        ...(headerKeys.length ? [{ label: 'Headers', text: headerKeys.join(', ') }] : []),
        ...findingLines(related),
      ],
      [],
      worst(related));
  });

  const scripts = ws.docs.filter((d) => d.kind === 'script');
  const skillRows = ws.docs.filter((d) => d.kind === 'skill').map((d) => {
    const dir = d.file.slice(0, d.file.lastIndexOf('/'));
    const name = dir.slice(dir.lastIndexOf('/') + 1) || d.file;
    const own = scripts.filter((s) => s.file.startsWith(`${dir}/`));
    const related = findings.filter((f) => f.file === d.file || f.file.startsWith(`${dir}/`));
    return row(redact,
      [name, String(own.length), d.file, issuesCell(related)],
      [
        { label: 'Skill', text: `${name} · ${d.scope} scope` },
        { label: 'Path', text: d.file },
        { label: 'Scripts', text: own.length ? own.map((s) => s.file.slice(dir.length + 1)).join(', ') : 'none' },
        ...findingLines(related),
      ],
      [],
      worst(related));
  });

  const ruleRows: TuiRow[] = [
    ...ws.docs.filter((d) => d.kind === 'rule').map((d) => {
      const related = findings.filter((f) => f.file === d.file);
      return row(redact,
        ['rule', d.file.slice(d.file.lastIndexOf('/') + 1), d.file, issuesCell(related)],
        [{ label: 'Rule file', text: `${d.file} · ${d.scope} scope` }, ...findingLines(related)],
        [], worst(related));
    }),
    ...ws.hooks.map((h) => {
      const related = findings.filter((f) => f.file === h.file && h.line !== undefined && f.line === h.line);
      const name = `${h.event}${h.matcher ? ` [${h.matcher}]` : ''}`;
      return row(redact,
        ['hook', name, loc(h.file, h.line), issuesCell(related)],
        [
          { label: 'Hook', text: `${name} · ${h.scope} scope` },
          { label: 'Source', text: loc(h.file, h.line) },
          { label: 'Command', text: h.command },
          ...findingLines(related),
        ],
        [], worst(related));
    }),
    ...ws.permissions.map((p) => {
      const related = findings.filter((f) => f.file === p.file && p.line !== undefined && f.line === p.line);
      return row(redact,
        ['permission', p.rule, loc(p.file, p.line), issuesCell(related)],
        [{ label: 'Permission', text: `${p.rule} · ${p.scope} scope` }, { label: 'Source', text: loc(p.file, p.line) }, ...findingLines(related)],
        [], worst(related));
    }),
  ];

  const tabs: TuiTab[] = [
    { id: 'findings', title: 'Findings', columns: FINDING_COLUMNS, rows: findingRows },
    { id: 'servers', title: 'MCP Servers', columns: SERVER_COLUMNS, rows: serverRows },
    { id: 'skills', title: 'Skills', columns: SKILL_COLUMNS, rows: skillRows },
    { id: 'rules', title: 'Rules & Hooks', columns: RULE_COLUMNS, rows: ruleRows },
  ];
  return {
    version: VERSION,
    command: report.command,
    root: redact(report.root),
    scopes: report.scopes.join('+'),
    score: report.score,
    counts: { ...report.counts },
    tabs,
    suppressed: report.suppressed.map((s) => ({
      ruleId: s.finding.ruleId,
      severity: s.finding.severity,
      location: redact(loc(s.finding.file, s.finding.line)),
      message: redact(s.finding.message),
      reason: redact(s.reason),
    })),
  };
}
