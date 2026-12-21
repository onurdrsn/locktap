import { VERSION } from '../version.js';
import type { McpServer, ProbedTool, TargetScope, Workspace } from '../types.js';
import { isRecord } from '../types.js';
import { hashText, hashValue } from './canonical.js';

export type EntryKind = 'mcp' | 'hook' | 'rule' | 'skill' | 'script';

export interface LockEntry {
  kind: EntryKind;
  file: string;
  name?: string;
  hash: string;
}

export interface ToolPin {
  description: string;
  inputSchema: string;
}

export interface Lockfile {
  lockfileVersion: 1;
  generator: string;
  scopes: TargetScope[];
  entries: Record<string, LockEntry>;
  /** Keyed by server key (`<file>#<server>`), then tool name. */
  tools: Record<string, Record<string, ToolPin>>;
}

export function serverKey(s: { file: string; name: string }): string {
  return `${s.file}#${s.name}`;
}

export function serverFingerprint(s: McpServer): unknown {
  return {
    transport: s.transport,
    command: s.command ?? null,
    args: s.args,
    url: s.url ?? null,
    env: s.env,
    headers: s.headers,
  };
}

export function pinTool(t: ProbedTool): ToolPin {
  return { description: hashText(t.description), inputSchema: hashValue(t.inputSchema ?? null) };
}

export function buildLockfile(ws: Workspace, scopes: TargetScope[]): Lockfile {
  const entries: Record<string, LockEntry> = {};
  for (const s of ws.servers) {
    entries[`mcp:${serverKey(s)}`] = { kind: 'mcp', file: s.file, name: s.name, hash: hashValue(serverFingerprint(s)) };
  }
  const ordinal = new Map<string, number>();
  for (const h of ws.hooks) {
    const base = `hook:${h.file}#${h.event}[${h.matcher ?? '*'}]`;
    const n = ordinal.get(base) ?? 0;
    ordinal.set(base, n + 1);
    entries[`${base}#${n}`] = { kind: 'hook', file: h.file, name: h.event, hash: hashValue({ matcher: h.matcher ?? null, command: h.command }) };
  }
  for (const d of ws.docs) {
    entries[`${d.kind}:${d.file}`] = { kind: d.kind, file: d.file, hash: hashText(d.content) };
  }
  const tools: Record<string, Record<string, ToolPin>> = {};
  for (const t of ws.tools) {
    const key = serverKey({ file: t.file, name: t.server });
    (tools[key] ??= {})[t.name] = pinTool(t);
  }
  return {
    lockfileVersion: 1,
    generator: `locktap@${VERSION}`,
    scopes: [...scopes],
    entries: sortRecord(entries),
    tools: sortRecord(Object.fromEntries(Object.entries(tools).map(([k, v]) => [k, sortRecord(v)]))),
  };
}

function sortRecord<T>(r: Record<string, T>): Record<string, T> {
  return Object.fromEntries(Object.entries(r).sort(([a], [b]) => a.localeCompare(b)));
}

export function serializeLockfile(lock: Lockfile): string {
  return `${JSON.stringify(lock, null, 2)}\n`;
}

const KINDS = new Set<EntryKind>(['mcp', 'hook', 'rule', 'skill', 'script']);

function isEntryKind(v: unknown): v is EntryKind {
  return typeof v === 'string' && KINDS.has(v as EntryKind);
}

/** Parse and validate a lockfile; throws a descriptive Error on invalid input. */
export function parseLockfile(raw: string): Lockfile {
  let json: unknown;
  try {
    json = JSON.parse(raw);
  } catch {
    throw new Error('lockfile is not valid JSON');
  }
  if (!isRecord(json) || json.lockfileVersion !== 1) throw new Error('unsupported lockfile version (expected lockfileVersion 1)');
  const entries: Record<string, LockEntry> = {};
  if (isRecord(json.entries)) {
    for (const [k, v] of Object.entries(json.entries)) {
      if (!isRecord(v) || !isEntryKind(v.kind) || typeof v.file !== 'string' || typeof v.hash !== 'string') continue;
      const e: LockEntry = { kind: v.kind, file: v.file, hash: v.hash };
      if (typeof v.name === 'string') e.name = v.name;
      entries[k] = e;
    }
  }
  const tools: Record<string, Record<string, ToolPin>> = {};
  if (isRecord(json.tools)) {
    for (const [server, map] of Object.entries(json.tools)) {
      if (!isRecord(map)) continue;
      const pins: Record<string, ToolPin> = {};
      for (const [name, pin] of Object.entries(map)) {
        if (isRecord(pin) && typeof pin.description === 'string' && typeof pin.inputSchema === 'string') {
          pins[name] = { description: pin.description, inputSchema: pin.inputSchema };
        }
      }
      tools[server] = pins;
    }
  }
  const scopes = Array.isArray(json.scopes)
    ? json.scopes.filter((s): s is TargetScope => s === 'project' || s === 'user')
    : ['project' as const];
  return {
    lockfileVersion: 1,
    generator: typeof json.generator === 'string' ? json.generator : 'unknown',
    scopes,
    entries,
    tools,
  };
}
