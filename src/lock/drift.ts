/**
 * Lockfile drift comparison. Pure: operates on already-hashed lockfiles.
 */
import { makeFinding } from '../rules.js';
import type { Finding, RuleId } from '../types.js';
import type { EntryKind, Lockfile } from './lockfile.js';

export interface DriftOptions {
  /** Compare pinned tool schemas (only when the current lock was built with --probe). */
  compareTools: boolean;
  /** Server keys whose probe failed during verification. */
  unprobed?: ReadonlySet<string>;
}

function ruleFor(kind: EntryKind): RuleId {
  return kind === 'mcp' || kind === 'hook' ? 'LT-DRF-002' : 'LT-DRF-003';
}

function label(kind: EntryKind, name: string | undefined, file: string): string {
  switch (kind) {
    case 'mcp': return `MCP server "${name ?? '?'}"`;
    case 'hook': return `${name ?? ''} hook`.trim();
    case 'rule': return `Rule file ${file}`;
    case 'skill': return `Skill ${file}`;
    case 'script': return `Skill script ${file}`;
  }
}

function serverFileOf(key: string): string {
  const i = key.lastIndexOf('#');
  return i === -1 ? key : key.slice(0, i);
}

export function compareLockfiles(pinned: Lockfile, current: Lockfile, opts: DriftOptions): Finding[] {
  const findings: Finding[] = [];
  for (const [key, old] of Object.entries(pinned.entries)) {
    const now = current.entries[key];
    if (!now) {
      findings.push(makeFinding(ruleFor(old.kind), {
        message: `${label(old.kind, old.name, old.file)} was removed since the lockfile.`,
        file: old.file,
        evidence: `removed ${key}`,
      }));
    } else if (now.hash !== old.hash) {
      findings.push(makeFinding(ruleFor(old.kind), {
        message: `${label(old.kind, old.name, old.file)} changed since the lockfile.`,
        file: old.file,
        evidence: `${old.hash.slice(0, 19)}… -> ${now.hash.slice(0, 19)}…`,
      }));
    }
  }
  for (const [key, now] of Object.entries(current.entries)) {
    if (pinned.entries[key]) continue;
    findings.push(makeFinding(ruleFor(now.kind), {
      message: `${label(now.kind, now.name, now.file)} appeared since the lockfile (not pinned).`,
      file: now.file,
      evidence: `added ${key}`,
    }));
  }

  if (!opts.compareTools) return findings;
  for (const [server, pins] of Object.entries(pinned.tools)) {
    const file = serverFileOf(server);
    if (opts.unprobed?.has(server)) {
      findings.push(makeFinding('LT-DRF-003', {
        message: `Pinned MCP server "${server.slice(file.length + 1)}" could not be probed; its tools are unverified.`,
        file,
        evidence: server,
      }));
      continue;
    }
    const live = current.tools[server] ?? {};
    for (const [tool, pin] of Object.entries(pins)) {
      const now = live[tool];
      if (!now) {
        findings.push(makeFinding('LT-DRF-003', {
          message: `MCP tool "${tool}" disappeared from server "${server.slice(file.length + 1)}".`,
          file,
          evidence: `removed tool ${tool}`,
        }));
        continue;
      }
      const changed: string[] = [];
      if (now.description !== pin.description) changed.push('description');
      if (now.inputSchema !== pin.inputSchema) changed.push('inputSchema');
      if (changed.length > 0) {
        findings.push(makeFinding('LT-DRF-001', {
          message: `MCP tool "${tool}" on server "${server.slice(file.length + 1)}" changed its ${changed.join(' and ')} (possible rug-pull).`,
          file,
          evidence: `${tool}: ${changed.join(', ')} hash mismatch`,
        }));
      }
    }
  }
  for (const [server, live] of Object.entries(current.tools)) {
    const file = serverFileOf(server);
    const pins = pinned.tools[server] ?? {};
    for (const tool of Object.keys(live)) {
      if (pins[tool]) continue;
      findings.push(makeFinding('LT-DRF-003', {
        message: `New unpinned MCP tool "${tool}" appeared on server "${server.slice(file.length + 1)}".`,
        file,
        evidence: `added tool ${tool}`,
      }));
    }
  }
  return findings;
}
