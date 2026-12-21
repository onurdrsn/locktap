/**
 * Suppression matching for `.locktapignore` and inline `locktap-ignore` comments.
 * Pure and browser-safe: no Node.js imports. Discovery reads the files; this
 * module only interprets text.
 */
import type { Finding, SuppressedFinding } from '../types.js';

export interface IgnoreRule {
  /** Restrict to one rule id (`LT-SUP-001:.mcp.json`); undefined = all rules. */
  ruleId?: string;
  pattern: string;
  regex: RegExp;
  /** 1-based line in .locktapignore. */
  line: number;
}

const RULE_PREFIX = /^(LT-[A-Z]{3}-\d{3}):(.+)$/;

function escapeRe(s: string): string {
  return s.replace(/[.+^${}()|[\]\\]/g, '\\$&');
}

/**
 * gitignore-like glob -> RegExp over POSIX display paths.
 * - `*` matches within a segment, `**` across segments, `?` one char
 * - a pattern without `/` (other than a trailing one) matches at any depth
 * - a leading `/` anchors to the project root; a trailing `/` matches a directory's contents
 */
export function globToRegExp(glob: string): RegExp {
  let g = glob.trim().replace(/\\/g, '/');
  const dirOnly = g.endsWith('/');
  if (dirOnly) g = g.slice(0, -1);
  const anchored = g.startsWith('/') || g.slice(0, -1).includes('/') || g.startsWith('~/');
  if (g.startsWith('/')) g = g.slice(1);
  let re = '';
  for (let i = 0; i < g.length; i++) {
    const ch = g[i] ?? '';
    if (ch === '*') {
      if (g[i + 1] === '*') {
        const slash = g[i + 2] === '/';
        re += slash ? '(?:.*/)?' : '.*';
        i += slash ? 2 : 1;
      } else {
        re += '[^/]*';
      }
    } else if (ch === '?') {
      re += '[^/]';
    } else {
      re += escapeRe(ch);
    }
  }
  const prefix = anchored ? '^' : '^(?:.*/)?';
  // A match on a directory also covers everything below it.
  return new RegExp(`${prefix}${re}${dirOnly ? '/.*' : '(?:/.*)?'}$`);
}

export function parseIgnoreFile(text: string): IgnoreRule[] {
  const rules: IgnoreRule[] = [];
  text.split(/\r?\n/).forEach((raw, i) => {
    const line = raw.trim();
    if (!line || line.startsWith('#')) return;
    const m = RULE_PREFIX.exec(line);
    const pattern = (m ? m[2] ?? '' : line).trim();
    if (!pattern) return;
    const rule: IgnoreRule = { pattern, regex: globToRegExp(pattern), line: i + 1 };
    if (m?.[1]) rule.ruleId = m[1];
    rules.push(rule);
  });
  return rules;
}

/** Strip a trailing `:line` and normalize to a POSIX relative path. */
function normPath(file: string): string {
  return file.replace(/\\/g, '/').replace(/^\.\//, '');
}

const INLINE = /locktap-ignore(?![-\w])((?:[\s,:]+LT-[A-Z]{3}-\d{3})*)/;

/** Inline directives per 1-based line: `'all'` or the listed rule ids. */
export function inlineDirectives(content: string): Map<number, 'all' | Set<string>> {
  const out = new Map<number, 'all' | Set<string>>();
  content.split(/\r?\n/).forEach((text, i) => {
    const m = INLINE.exec(text);
    if (!m) return;
    const ids = (m[1] ?? '').match(/LT-[A-Z]{3}-\d{3}/g);
    out.set(i + 1, ids && ids.length > 0 ? new Set(ids) : 'all');
  });
  return out;
}

function directiveCovers(d: 'all' | Set<string> | undefined, ruleId: string): boolean {
  return d === 'all' || (d !== undefined && d.has(ruleId));
}

export interface SuppressionInput {
  /** Parsed `.locktapignore` rules. */
  rules: readonly IgnoreRule[];
  /** File contents by display path, for inline directives. */
  texts: Readonly<Record<string, string>>;
}

export interface SuppressionResult {
  kept: Finding[];
  suppressed: SuppressedFinding[];
}

export function applySuppressions(findings: readonly Finding[], input: SuppressionInput): SuppressionResult {
  const kept: Finding[] = [];
  const suppressed: SuppressedFinding[] = [];
  const inlineCache = new Map<string, Map<number, 'all' | Set<string>>>();
  const inlineFor = (file: string): Map<number, 'all' | Set<string>> | undefined => {
    if (!inlineCache.has(file)) {
      const text = input.texts[file];
      inlineCache.set(file, text === undefined ? new Map() : inlineDirectives(text));
    }
    return inlineCache.get(file);
  };

  for (const f of findings) {
    const path = normPath(f.file);
    const rule = input.rules.find((r) => (r.ruleId === undefined || r.ruleId === f.ruleId) && r.regex.test(path));
    if (rule) {
      suppressed.push({ finding: f, reason: `.locktapignore:${rule.line} (${rule.ruleId ? `${rule.ruleId}:` : ''}${rule.pattern})` });
      continue;
    }
    if (f.line !== undefined) {
      const directives = inlineFor(f.file);
      const at = directives?.get(f.line);
      const before = directives?.get(f.line - 1);
      if (directiveCovers(at, f.ruleId) || directiveCovers(before, f.ruleId)) {
        suppressed.push({ finding: f, reason: `inline locktap-ignore (${f.file}:${directiveCovers(at, f.ruleId) ? f.line : f.line - 1})` });
        continue;
      }
    }
    kept.push(f);
  }
  return { kept, suppressed };
}
