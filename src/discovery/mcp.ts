import type { McpServer, McpTransport, TargetScope } from '../types.js';
import { isRecord, isStringArray } from '../types.js';
import { displayPath, joinPath, type DiscoveryContext } from './context.js';
import { findKeyLine, parseJsonLoose } from './parse.js';
import { parseToml } from './toml.js';

function stringRecord(value: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  if (!isRecord(value)) return out;
  for (const [k, v] of Object.entries(value)) {
    if (typeof v === 'string') out[k] = v;
    else if (typeof v === 'number' || typeof v === 'boolean') out[k] = String(v);
  }
  return out;
}

function transportOf(entry: Record<string, unknown>): McpTransport {
  const t = typeof entry.type === 'string' ? entry.type.toLowerCase() : typeof entry.transport === 'string' ? entry.transport.toLowerCase() : '';
  if (t === 'sse') return 'sse';
  if (t.includes('http')) return 'http';
  if (typeof entry.url === 'string' || typeof entry.serverUrl === 'string') return 'http';
  return 'stdio';
}

export function serverFromEntry(
  name: string,
  entry: unknown,
  meta: { file: string; scope: TargetScope; client: string; line?: number | undefined },
): McpServer | undefined {
  if (!isRecord(entry)) return undefined;
  const server: McpServer = {
    name,
    file: meta.file,
    scope: meta.scope,
    client: meta.client,
    transport: transportOf(entry),
    args: isStringArray(entry.args) ? entry.args : [],
    env: stringRecord(entry.env),
    headers: { ...stringRecord(entry.headers), ...stringRecord(entry.http_headers) },
  };
  if (meta.line !== undefined) server.line = meta.line;
  if (typeof entry.command === 'string') server.command = entry.command;
  const url = typeof entry.url === 'string' ? entry.url : typeof entry.serverUrl === 'string' ? entry.serverUrl : undefined;
  if (url !== undefined) server.url = url;
  if (typeof entry.description === 'string') server.description = entry.description;
  if (server.command === undefined && server.url === undefined) return undefined;
  return server;
}

function serversFromMap(
  map: unknown,
  raw: string,
  from: number,
  meta: { file: string; scope: TargetScope; client: string },
): McpServer[] {
  if (!isRecord(map)) return [];
  const out: McpServer[] = [];
  for (const [name, entry] of Object.entries(map)) {
    const s = serverFromEntry(name, entry, { ...meta, line: findKeyLine(raw, name, from) });
    if (s) out.push(s);
  }
  return out;
}

function readJsonConfig(ctx: DiscoveryContext, abs: string, scope: TargetScope, client: string): McpServer[] {
  const raw = ctx.fs.readText(abs);
  if (raw === undefined) return [];
  const json = parseJsonLoose(raw);
  if (!isRecord(json)) return [];
  const file = displayPath(ctx, abs, scope);
  ctx.sources[file] = raw;
  const out: McpServer[] = [];
  for (const key of ['mcpServers', 'servers'] as const) {
    if (key in json) out.push(...serversFromMap(json[key], raw, Math.max(0, raw.indexOf(`"${key}"`)), { file, scope, client }));
  }
  // ~/.claude.json keeps per-project servers under projects[<abs path>].mcpServers.
  if (isRecord(json.projects)) {
    for (const project of Object.values(json.projects)) {
      if (isRecord(project)) out.push(...serversFromMap(project.mcpServers, raw, 0, { file, scope, client }));
    }
  }
  return out;
}

function readCodexToml(ctx: DiscoveryContext, abs: string, scope: TargetScope): McpServer[] {
  const raw = ctx.fs.readText(abs);
  if (raw === undefined) return [];
  const doc = parseToml(raw);
  const servers = doc.root.mcp_servers;
  if (!isRecord(servers)) return [];
  const file = displayPath(ctx, abs, scope);
  ctx.sources[file] = raw;
  const out: McpServer[] = [];
  for (const [name, entry] of Object.entries(servers)) {
    const line = doc.tableLines.get(['mcp_servers', name].join('\u0000'));
    const s = serverFromEntry(name, entry, { file, scope, client: 'codex', line });
    if (s) out.push(s);
  }
  return out;
}

export function discoverMcp(ctx: DiscoveryContext): McpServer[] {
  const out: McpServer[] = [];
  if (ctx.scopes.has('project')) {
    out.push(...readJsonConfig(ctx, joinPath(ctx.root, '.mcp.json'), 'project', 'claude'));
    out.push(...readJsonConfig(ctx, joinPath(ctx.root, '.cursor', 'mcp.json'), 'project', 'cursor'));
    out.push(...readJsonConfig(ctx, joinPath(ctx.root, '.vscode', 'mcp.json'), 'project', 'vscode'));
  }
  if (ctx.scopes.has('user')) {
    out.push(...readJsonConfig(ctx, joinPath(ctx.home, '.claude.json'), 'user', 'claude'));
    for (const f of ['settings.json', 'settings.local.json']) {
      out.push(...readJsonConfig(ctx, joinPath(ctx.home, '.claude', f), 'user', 'claude'));
    }
    out.push(...readJsonConfig(ctx, joinPath(ctx.home, '.cursor', 'mcp.json'), 'user', 'cursor'));
    out.push(...readCodexToml(ctx, joinPath(ctx.home, '.codex', 'config.toml'), 'user'));
  }
  return out;
}
