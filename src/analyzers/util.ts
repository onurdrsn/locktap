/**
 * Analyzer helpers. Browser-safe: no Node.js imports.
 */
import { escapeInvisible } from '../redact.js';
import type { McpServer } from '../types.js';

/** 1-based line number of a character index. */
export function lineOf(text: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) if (text.charCodeAt(i) === 10) line++;
  return line;
}

export function splitLines(text: string): string[] {
  return text.split(/\r?\n/);
}

/** Visible, truncated, single-line evidence snippet. */
export function snippet(text: string, max = 120): string {
  const s = escapeInvisible(text.trim().replace(/\s+/g, ' '));
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

/** Lowercased executable basename without Windows extensions. */
export function commandBase(cmd: string): string {
  const base = cmd.split(/[\\/]/).pop() ?? cmd;
  return base.toLowerCase().replace(/\.(?:exe|cmd|bat|ps1)$/, '');
}

/** Unwrap `cmd /c <real command> ...` into the effective command + args. */
export function effectiveInvocation(server: McpServer): { cmd: string; args: string[] } | undefined {
  if (!server.command) return undefined;
  let cmd = commandBase(server.command);
  let args = [...server.args];
  // `command: "npx -y pkg"` written as a single string.
  if (args.length === 0 && /\s/.test(server.command.trim())) {
    const parts = server.command.trim().split(/\s+/);
    cmd = commandBase(parts[0] ?? '');
    args = parts.slice(1);
  }
  if (cmd === 'cmd' && args[0] && /^\/c$/i.test(args[0]) && args[1]) {
    cmd = commandBase(args[1]);
    args = args.slice(2);
  }
  return { cmd, args };
}

export interface AnalyzerContext {
  /** Absolute home directory, injected so analyzers never read the environment. */
  home?: string;
}
