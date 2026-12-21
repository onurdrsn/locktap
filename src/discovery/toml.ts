/**
 * Lightweight TOML subset parser for Codex `config.toml` MCP server blocks.
 * Supports tables, dotted/quoted table names, strings, literal strings, numbers,
 * booleans, (multi-line) arrays and inline tables. Never throws.
 */
import { isRecord } from '../types.js';

export interface TomlTable {
  values: Record<string, unknown>;
  line: number;
}

class Cursor {
  i = 0;
  constructor(readonly s: string) {}
  ws(): void {
    for (;;) {
      while (this.i < this.s.length && /[ \t\r\n,]/.test(this.s[this.i] ?? '')) this.i++;
      if (this.s[this.i] === '#') {
        while (this.i < this.s.length && this.s[this.i] !== '\n') this.i++;
        continue;
      }
      return;
    }
  }
}

function parseString(c: Cursor): string | undefined {
  const q = c.s[c.i];
  if (q !== '"' && q !== "'") return undefined;
  const triple = c.s.startsWith(q.repeat(3), c.i);
  c.i += triple ? 3 : 1;
  let out = '';
  while (c.i < c.s.length) {
    if (triple ? c.s.startsWith(q.repeat(3), c.i) : c.s[c.i] === q) {
      c.i += triple ? 3 : 1;
      return out;
    }
    const ch = c.s[c.i] ?? '';
    if (q === '"' && ch === '\\') {
      const e = c.s[c.i + 1] ?? '';
      const map: Record<string, string> = { n: '\n', t: '\t', r: '\r', '"': '"', '\\': '\\', b: '\b', f: '\f' };
      if (e === 'u' || e === 'U') {
        const len = e === 'u' ? 4 : 8;
        const hex = c.s.slice(c.i + 2, c.i + 2 + len);
        const cp = Number.parseInt(hex, 16);
        out += Number.isFinite(cp) ? String.fromCodePoint(cp) : '';
        c.i += 2 + len;
        continue;
      }
      out += map[e] ?? e;
      c.i += 2;
      continue;
    }
    if (!triple && ch === '\n') return undefined;
    out += ch;
    c.i++;
  }
  return undefined;
}

function parseValue(c: Cursor, depth = 0): unknown {
  if (depth > 20) return undefined;
  c.ws();
  const ch = c.s[c.i];
  if (ch === '"' || ch === "'") return parseString(c);
  if (ch === '[') {
    c.i++;
    const arr: unknown[] = [];
    for (;;) {
      c.ws();
      if (c.i >= c.s.length) return arr;
      if (c.s[c.i] === ']') { c.i++; return arr; }
      const start = c.i;
      arr.push(parseValue(c, depth + 1));
      if (c.i === start) c.i++;
    }
  }
  if (ch === '{') {
    c.i++;
    const obj: Record<string, unknown> = {};
    for (;;) {
      c.ws();
      if (c.i >= c.s.length) return obj;
      if (c.s[c.i] === '}') { c.i++; return obj; }
      const key = parseKey(c);
      c.ws();
      if (key === undefined || c.s[c.i] !== '=') { c.i++; continue; }
      c.i++;
      setPath(obj, key, parseValue(c, depth + 1));
    }
  }
  const m = /^[^\s,\]}#]+/.exec(c.s.slice(c.i));
  if (!m) return undefined;
  c.i += m[0].length;
  if (m[0] === 'true') return true;
  if (m[0] === 'false') return false;
  const n = Number(m[0].replace(/_/g, ''));
  return Number.isFinite(n) ? n : m[0];
}

function parseKey(c: Cursor): string[] | undefined {
  const parts: string[] = [];
  for (;;) {
    while (c.s[c.i] === ' ' || c.s[c.i] === '\t') c.i++;
    const ch = c.s[c.i];
    if (ch === '"' || ch === "'") {
      const s = parseString(c);
      if (s === undefined) return undefined;
      parts.push(s);
    } else {
      const m = /^[A-Za-z0-9_-]+/.exec(c.s.slice(c.i));
      if (!m) return parts.length ? parts : undefined;
      parts.push(m[0]);
      c.i += m[0].length;
    }
    while (c.s[c.i] === ' ' || c.s[c.i] === '\t') c.i++;
    if (c.s[c.i] !== '.') return parts;
    c.i++;
  }
}

function setPath(obj: Record<string, unknown>, path: string[], value: unknown): void {
  let cur = obj;
  path.forEach((p, idx) => {
    if (idx === path.length - 1) {
      cur[p] = value;
      return;
    }
    const next = cur[p];
    if (isRecord(next)) cur = next;
    else {
      const fresh: Record<string, unknown> = {};
      cur[p] = fresh;
      cur = fresh;
    }
  });
}

export interface TomlDocument {
  root: Record<string, unknown>;
  /** Line where each table header (dotted path joined with \u0000) was declared. */
  tableLines: Map<string, number>;
}

export function parseToml(src: string): TomlDocument {
  const root: Record<string, unknown> = {};
  const tableLines = new Map<string, number>();
  const c = new Cursor(src);
  let current: string[] = [];
  let line = 1;
  const lineOf = (pos: number): number => {
    for (let j = lastPos; j < pos; j++) if (src.charCodeAt(j) === 10) line++;
    lastPos = Math.max(lastPos, pos);
    return line;
  };
  let lastPos = 0;
  while (c.i < src.length) {
    c.ws();
    if (c.i >= src.length) break;
    const start = c.i;
    if (src[c.i] === '[') {
      const isArrayTable = src[c.i + 1] === '[';
      c.i += isArrayTable ? 2 : 1;
      const key = parseKey(c) ?? [];
      while (c.i < src.length && src[c.i] !== '\n') c.i++;
      current = key;
      if (!isArrayTable) {
        tableLines.set(key.join('\u0000'), lineOf(start));
        setPath(root, key, getPath(root, key) ?? {});
      }
      continue;
    }
    const key = parseKey(c);
    while (src[c.i] === ' ' || src[c.i] === '\t') c.i++;
    if (key === undefined || src[c.i] !== '=') {
      while (c.i < src.length && src[c.i] !== '\n') c.i++;
      continue;
    }
    c.i++;
    const value = parseValue(c);
    const table = getPath(root, current);
    if (isRecord(table)) setPath(table, key, value);
    if (c.i === start) c.i++;
  }
  return { root, tableLines };
}

function getPath(obj: Record<string, unknown>, path: string[]): unknown {
  let cur: unknown = obj;
  for (const p of path) {
    if (!isRecord(cur)) return undefined;
    cur = cur[p];
  }
  return cur;
}
