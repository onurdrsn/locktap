/**
 * Central redactor. Browser-safe: no Node.js imports — the home directory is injected.
 */
import { findSecrets, isEnvReference } from './analyzers/secret-patterns.js';
import type { Workspace } from './types.js';

/** `sk-ant-api03-abcd...9f21` -> `sk-a…9f21`. Short values are fully masked. */
export function previewSecret(value: string): string {
  const v = value.trim();
  if (v.length < 12) return '****';
  return `${v.slice(0, 4)}…${v.slice(-4)}`;
}

// Bidi controls, zero-width, Unicode tags, C0/C1 controls (except \t \n \r), BOM.
const INVISIBLE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u00AD\u061C\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u206F\uFEFF]|[\u{E0000}-\u{E007F}]/gu;

export function codepointLabel(ch: string): string {
  const cp = ch.codePointAt(0) ?? 0;
  return `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`;
}

/** Replace invisible / control characters with a visible `<U+XXXX>` marker. */
export function escapeInvisible(text: string): string {
  return text.replace(INVISIBLE, (ch) => `<${codepointLabel(ch)}>`);
}

function escapeRegex(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** Replace an absolute home directory prefix with `~` (POSIX and Windows separators). */
export function normalizeHome(text: string, home: string | undefined): string {
  if (!home) return text;
  const trimmed = home.replace(/[\\/]+$/, '');
  if (trimmed.length < 2) return text;
  const variants = new Set([trimmed, trimmed.replace(/\\/g, '/'), trimmed.replace(/\//g, '\\')]);
  let out = text;
  for (const v of variants) {
    const re = new RegExp(`${escapeRegex(v)}(?=[\\\\/"'\\s:,)\\]}]|$)`, 'g');
    out = out.replace(re, '~');
  }
  return out;
}

export class Redactor {
  private readonly values = new Set<string>();

  constructor(private readonly home?: string) {}

  /** Register a raw sensitive value that must never appear in output. */
  add(value: string): void {
    const v = value.trim();
    if (v.length >= 6) this.values.add(v);
  }

  /** Register every secret-looking token in a text blob. */
  addFromText(text: string): void {
    for (const m of findSecrets(text)) this.add(m.value);
  }

  /** Register env/header values and secret-looking tokens from a whole workspace. */
  addWorkspace(ws: Workspace): void {
    for (const s of ws.servers) {
      for (const v of Object.values(s.env)) if (!isEnvReference(v)) this.add(v);
      for (const v of Object.values(s.headers)) if (!isEnvReference(v)) this.add(v);
      for (const a of s.args) this.addFromText(a);
      if (s.url) this.addFromText(s.url);
    }
    for (const d of ws.docs) this.addFromText(d.content);
    for (const h of ws.hooks) this.addFromText(h.command);
    for (const t of ws.tools) this.addFromText(t.description);
  }

  /** Apply all redactions to an already-rendered string. */
  apply(text: string): string {
    let out = text;
    const sorted = [...this.values].sort((a, b) => b.length - a.length);
    for (const v of sorted) {
      if (out.includes(v)) out = out.split(v).join(previewSecret(v));
    }
    // Catch-all for secrets that were never registered.
    for (const m of findSecrets(out)) {
      if (out.includes(m.value)) out = out.split(m.value).join(previewSecret(m.value));
    }
    out = normalizeHome(out, this.home);
    return escapeInvisible(out);
  }
}
