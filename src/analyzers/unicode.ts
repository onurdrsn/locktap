/**
 * LT-UNI-001 / LT-UNI-002. Browser-safe: no Node.js imports.
 */
import { codepointLabel } from '../redact.js';
import { makeFinding } from '../rules.js';
import type { Finding, Workspace } from '../types.js';
import { snippet, splitLines } from './util.js';

const BIDI = /[\u202A-\u202E\u2066-\u2069]/gu;
const TAGS = /[\u{E0000}-\u{E007F}]+/gu;
// Zero-width chars that have no legitimate use inside agent instructions.
const ZW_STRICT = /[\u200B\u2060-\u2064\uFEFF]/u;
// Runs of 2+ zero-width chars (incl. ZWJ/ZWNJ) are a common steganography carrier.
const ZW_RUN = /[\u200B-\u200D\u2060-\u2064\uFEFF]{2,}/u;

export interface TextTarget {
  file: string;
  content: string;
  /** Line of the containing config entry, for texts that are not files themselves. */
  line?: number | undefined;
  label?: string;
  /** Text has no meaningful file line (e.g. a probed tool description). */
  noLine?: boolean;
}

function decodeTags(run: string): string {
  let out = '';
  for (const ch of run) {
    const cp = (ch.codePointAt(0) ?? 0) - 0xe0000;
    out += cp >= 0x20 && cp < 0x7f ? String.fromCharCode(cp) : '';
  }
  return out;
}

export function scanUnicode(t: TextTarget): Finding[] {
  const findings: Finding[] = [];
  const prefix = t.label ? `${t.label}: ` : '';
  splitLines(t.content).forEach((raw, i) => {
    const line = t.noLine ? undefined : t.line ?? i + 1;
    const text = i === 0 ? raw.replace(/^\uFEFF/, '') : raw;

    const bidi = [...text.matchAll(BIDI)];
    if (bidi.length > 0) {
      const cps = [...new Set(bidi.map((m) => codepointLabel(m[0])))].join(', ');
      findings.push(makeFinding('LT-UNI-001', {
        message: `${prefix}${bidi.length} bidirectional control character(s) (${cps}).`,
        file: t.file,
        line,
        evidence: snippet(text),
      }));
    }

    const tags = [...text.matchAll(TAGS)];
    if (tags.length > 0) {
      const decoded = tags.map((m) => decodeTags(m[0])).join(' ');
      findings.push(makeFinding('LT-UNI-002', {
        message: `${prefix}Hidden Unicode Tag characters encode invisible text.`,
        file: t.file,
        line,
        evidence: `decoded: "${snippet(decoded, 80)}"`,
      }));
    } else if (ZW_STRICT.test(text) || ZW_RUN.test(text)) {
      findings.push(makeFinding('LT-UNI-002', {
        message: `${prefix}Suspicious zero-width characters.`,
        file: t.file,
        line,
        evidence: snippet(text),
      }));
    }
  });
  return findings;
}

export function textTargets(ws: Workspace): TextTarget[] {
  return [
    ...ws.docs.map((d) => ({ file: d.file, content: d.content })),
    ...ws.hooks.map((h) => ({ file: h.file, content: h.command, line: h.line, label: `hook ${h.event}` })),
    ...ws.servers
      .filter((s) => s.description)
      .map((s) => ({ file: s.file, content: s.description ?? '', line: s.line, label: `MCP server "${s.name}" description` })),
    ...ws.tools.map((tool) => ({
      file: tool.file,
      content: `${tool.description}\n${JSON.stringify(tool.inputSchema ?? {})}`,
      noLine: true,
      label: `tool "${tool.server}/${tool.name}"`,
    })),
  ];
}

export function analyzeUnicode(ws: Workspace): Finding[] {
  return textTargets(ws).flatMap(scanUnicode);
}
