/**
 * LT-SEC-001 / LT-SEC-002. Browser-safe: no Node.js imports.
 */
import { makeFinding } from '../rules.js';
import { previewSecret } from '../redact.js';
import type { Finding, Workspace } from '../types.js';
import { findSecrets, isEnvReference, looksLikePlaceholder, SENSITIVE_KEY } from './secret-patterns.js';
import { lineOf } from './util.js';

export function analyzeSecrets(ws: Workspace): Finding[] {
  const findings: Finding[] = [];

  for (const s of ws.servers) {
    const flagged = new Set<string>();
    const fields: Array<[string, string]> = [
      ...Object.entries(s.env).map(([k, v]): [string, string] => [`env.${k}`, v]),
      ...Object.entries(s.headers).map(([k, v]): [string, string] => [`headers.${k}`, v]),
      ...s.args.map((a, i): [string, string] => [`args[${i}]`, a]),
    ];
    if (s.url) fields.push(['url', s.url]);
    for (const [where, value] of fields) {
      for (const m of findSecrets(value)) {
        flagged.add(where);
        findings.push(makeFinding('LT-SEC-001', {
          message: `${m.name} hardcoded in MCP server "${s.name}" (${where}).`,
          file: s.file,
          line: s.line,
          evidence: `${where}: ${previewSecret(m.value)}`,
        }));
      }
    }

    if (s.scope !== 'project') continue;
    const literal: Array<[string, string]> = [
      ...Object.entries(s.env).map(([k, v]): [string, string] => [`env.${k}`, v]),
      ...Object.entries(s.headers).map(([k, v]): [string, string] => [`headers.${k}`, v]),
    ];
    for (const [where, value] of literal) {
      const key = where.slice(where.indexOf('.') + 1);
      if (flagged.has(where) || !SENSITIVE_KEY.test(key) || isEnvReference(value) || looksLikePlaceholder(value)) continue;
      findings.push(makeFinding('LT-SEC-002', {
        message: `Sensitive ${where} of MCP server "${s.name}" has a literal value in a project-scoped config.`,
        file: s.file,
        line: s.line,
        evidence: `${key}=${previewSecret(value)}`,
      }));
    }
  }

  const texts: Array<{ file: string; content: string; baseLine?: number | undefined }> = [
    ...ws.docs.map((d) => ({ file: d.file, content: d.content })),
    ...ws.hooks.map((h) => ({ file: h.file, content: h.command, baseLine: h.line })),
  ];
  for (const t of texts) {
    for (const m of findSecrets(t.content)) {
      findings.push(makeFinding('LT-SEC-001', {
        message: `${m.name} hardcoded in file.`,
        file: t.file,
        line: t.baseLine ?? lineOf(t.content, m.index),
        evidence: previewSecret(m.value),
      }));
    }
  }
  return findings;
}
