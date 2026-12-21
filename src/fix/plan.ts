/**
 * Deterministic, offline remediation planner. Pure: operates on file text and
 * findings; the caller decides whether to write anything.
 */
import { findSecrets, isEnvReference, looksLikePlaceholder, SENSITIVE_KEY } from '../analyzers/secret-patterns.js';
import { isInsecureRemoteUrl } from '../analyzers/supply-chain.js';
import { parseJsonLoose } from '../discovery/parse.js';
import { previewSecret } from '../redact.js';
import type { Finding, McpServer, RuleId, Workspace } from '../types.js';

export const AUTO_FIXABLE: readonly RuleId[] = ['LT-UNI-001', 'LT-UNI-002', 'LT-SEC-001', 'LT-SEC-002', 'LT-SUP-002'];

/** Project JSON MCP configs whose env values can be rewritten safely. */
const JSON_CONFIGS: Readonly<Record<string, (key: string) => string>> = {
  '.mcp.json': (k) => `\${${k}}`,
  '.cursor/mcp.json': (k) => `\${env:${k}}`,
  '.vscode/mcp.json': (k) => `\${env:${k}}`,
};

export interface FileEdit {
  /** Project-relative display path. */
  file: string;
  before: string;
  after: string;
  rules: RuleId[];
  /** Human-readable change descriptions (never contain removed values). */
  changes: string[];
  /** Raw values removed by this edit; every rendering of the diff must mask them. */
  removedSecrets: string[];
}

export interface FixPlan {
  edits: FileEdit[];
  /** Findings that will be resolved by the edits. */
  fixed: Finding[];
  /** Findings that need a human. */
  manual: Finding[];
}

// Hidden characters removed by the Unicode fix (mirrors LT-UNI-001/002 detection).
const BIDI = /[\u202A-\u202E\u2066-\u2069]/gu;
const TAGS = /[\u{E0000}-\u{E007F}]/gu;
const ZW_RUN = /[\u200B-\u200D\u2060-\u2064\uFEFF]{2,}/gu;
const ZW_STRICT = /[\u200B\u2060-\u2064]/gu;

export function stripHiddenUnicode(text: string): string {
  const bom = text.startsWith('\uFEFF') ? '\uFEFF' : '';
  const body = bom ? text.slice(1) : text;
  return bom + body.replace(BIDI, '').replace(TAGS, '').replace(ZW_RUN, '').replace(ZW_STRICT, '').replace(/\uFEFF/g, '');
}

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function jsonInner(s: string): string {
  return JSON.stringify(s).slice(1, -1);
}

function isFixableEnv(key: string, value: string): boolean {
  if (findSecrets(value).length > 0) return true;
  return SENSITIVE_KEY.test(key) && !isEnvReference(value) && !looksLikePlaceholder(value);
}

function serverFindings(findings: readonly Finding[], s: McpServer, rule: RuleId): Finding[] {
  return findings.filter((f) => f.ruleId === rule && f.file === s.file && f.line === s.line && f.message.includes(`"${s.name}"`));
}

export interface PlanInput {
  workspace: Workspace;
  findings: readonly Finding[];
  /** Current text of a project-relative file, or undefined. */
  readText: (file: string) => string | undefined;
}

export function planFixes(input: PlanInput): FixPlan {
  const { workspace: ws, findings } = input;
  const texts = new Map<string, string>();
  const original = new Map<string, string>();
  const rulesByFile = new Map<string, Set<RuleId>>();
  const changes = new Map<string, string[]>();
  const removed = new Map<string, string[]>();
  const fixed = new Set<Finding>();

  const current = (file: string): string | undefined => {
    if (!texts.has(file)) {
      const t = input.readText(file);
      if (t === undefined) return undefined;
      texts.set(file, t);
      original.set(file, t);
    }
    return texts.get(file);
  };
  const record = (file: string, next: string, rule: RuleId, change: string, resolved: Finding[]): void => {
    texts.set(file, next);
    (rulesByFile.get(file) ?? rulesByFile.set(file, new Set()).get(file))?.add(rule);
    (changes.get(file) ?? changes.set(file, []).get(file))?.push(change);
    for (const f of resolved) fixed.add(f);
  };

  // 1. Hidden Unicode in project rule / skill files.
  for (const d of ws.docs) {
    if (d.scope !== 'project' || (d.kind !== 'rule' && d.kind !== 'skill')) continue;
    const uni = findings.filter((f) => f.file === d.file && (f.ruleId === 'LT-UNI-001' || f.ruleId === 'LT-UNI-002'));
    if (uni.length === 0) continue;
    const text = current(d.file);
    if (text === undefined) continue;
    const next = stripHiddenUnicode(text);
    if (next === text || next.split('\n').length !== text.split('\n').length) continue;
    const removed = [...text].length - [...next].length;
    for (const rule of new Set(uni.map((f) => f.ruleId))) record(d.file, next, rule, `removed ${removed} hidden Unicode character(s)`, uni.filter((f) => f.ruleId === rule));
  }

  // 2. Hardcoded env secrets + 3. insecure URLs in project JSON MCP configs.
  for (const s of ws.servers) {
    const placeholder = JSON_CONFIGS[s.file];
    if (s.scope !== 'project' || !placeholder) continue;

    for (const [key, value] of Object.entries(s.env)) {
      if (!isFixableEnv(key, value)) continue;
      const text = current(s.file);
      if (text === undefined) continue;
      const re = new RegExp(`("${escapeRe(jsonInner(key))}"\\s*:\\s*)"${escapeRe(jsonInner(value))}"`, 'g');
      const next = text.replace(re, (_m, prefix: string) => `${prefix}${JSON.stringify(placeholder(key))}`);
      if (next === text || parseJsonLoose(next) === undefined) continue;
      const resolved = [...serverFindings(findings, s, 'LT-SEC-001'), ...serverFindings(findings, s, 'LT-SEC-002')]
        .filter((f) => f.evidence?.startsWith(`env.${key}:`) || f.evidence?.startsWith(`${key}=`));
      const rule: RuleId = resolved.some((f) => f.ruleId === 'LT-SEC-001') ? 'LT-SEC-001' : 'LT-SEC-002';
      (removed.get(s.file) ?? removed.set(s.file, []).get(s.file))?.push(value);
      record(s.file, next, rule, `server "${s.name}": env.${key} literal -> ${placeholder(key)} (set ${key} in your environment)`, resolved);
    }

    if (s.url && isInsecureRemoteUrl(s.url)) {
      const text = current(s.file);
      if (text === undefined) continue;
      const https = s.url.replace(/^http:/i, 'https:');
      const next = text.split(JSON.stringify(s.url)).join(JSON.stringify(https));
      if (next !== text && parseJsonLoose(next) !== undefined) {
        record(s.file, next, 'LT-SUP-002', `server "${s.name}": upgraded url to https://`, serverFindings(findings, s, 'LT-SUP-002'));
      }
    }
  }

  const edits: FileEdit[] = [];
  for (const [file, after] of texts) {
    const before = original.get(file) ?? '';
    if (after === before) continue;
    edits.push({ file, before, after, rules: [...(rulesByFile.get(file) ?? [])].sort(), changes: changes.get(file) ?? [], removedSecrets: removed.get(file) ?? [] });
  }
  edits.sort((a, b) => a.file.localeCompare(b.file));
  return { edits, fixed: findings.filter((f) => fixed.has(f)), manual: findings.filter((f) => !fixed.has(f)) };
}

/** Diff for an edit with every removed secret masked (any length), as raw and JSON-escaped text. */
export function maskedDiff(edit: FileEdit, diff: (file: string, before: string, after: string) => string): string {
  let text = diff(edit.file, edit.before, edit.after);
  for (const secret of [...edit.removedSecrets].sort((a, b) => b.length - a.length)) {
    for (const form of new Set([secret, jsonInner(secret)])) {
      if (form) text = text.split(form).join(previewSecret(secret));
    }
  }
  return text;
}
