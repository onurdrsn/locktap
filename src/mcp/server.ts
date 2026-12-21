/**
 * `locktap mcp`: a minimal, read-only MCP server over stdio
 * (newline-delimited JSON-RPC 2.0). stdout carries protocol messages only;
 * diagnostics go to stderr.
 *
 * Every tool is static and offline: nothing is executed, nothing is fetched,
 * no file is written. All results pass through the Redactor.
 */
import { isAbsolute, resolve } from 'node:path';
import { formatJson } from '../formatters/json.js';
import type { ReadonlyFs } from '../fs/types.js';
import { LockfileMissingError, runScan, runStaticVerify } from '../pipeline.js';
import { Redactor } from '../redact.js';
import type { Report } from '../report.js';
import { RULES, docsUrl } from '../rules.js';
import { isRecord, type RuleId, type TargetScope } from '../types.js';
import { VERSION } from '../version.js';

export const SUPPORTED_PROTOCOLS = ['2025-06-18', '2025-03-26', '2024-11-05'] as const;
const LATEST_PROTOCOL = SUPPORTED_PROTOCOLS[0];

export interface McpContext {
  fs: ReadonlyFs;
  home: string;
  /** Default directory for tools when `dir` is omitted. */
  cwd: string;
  /** True if `path` is an existing directory. */
  isDirectory: (path: string) => boolean;
}

export type JsonRpcId = string | number | null;

export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: JsonRpcId;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

const READ_ONLY = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false } as const;

export const TOOLS = [
  {
    name: 'scan_workspace',
    title: 'Scan workspace',
    description: 'Statically scan a directory\'s AI agent configs (MCP servers, rules, skills, hooks) for security risks. Read-only and offline: never executes servers, hooks or scripts. Secrets are redacted.',
    inputSchema: {
      type: 'object',
      properties: {
        dir: { type: 'string', description: 'Directory to scan (default: the server\'s working directory).' },
        scope: { type: 'string', enum: ['project', 'user', 'all'], default: 'project', description: 'Targets to include.' },
      },
      additionalProperties: false,
    },
    annotations: { title: 'Scan workspace', ...READ_ONLY },
  },
  {
    name: 'verify_lockfile',
    title: 'Verify lockfile',
    description: 'Compare a directory against its locktap.lock and report drift (LT-DRF-*). Static: never probes or starts MCP servers.',
    inputSchema: {
      type: 'object',
      properties: {
        dir: { type: 'string', description: 'Project directory (default: the server\'s working directory).' },
        lockfile: { type: 'string', description: 'Lockfile path, relative to dir (default: locktap.lock).' },
      },
      additionalProperties: false,
    },
    annotations: { title: 'Verify lockfile', ...READ_ONLY },
  },
  {
    name: 'list_rules',
    title: 'List rules',
    description: 'Return the locktap rule catalog (ruleId, severity, category, title, docsUrl).',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    annotations: { title: 'List rules', ...READ_ONLY },
  },
] as const;

const CATEGORY: Readonly<Record<string, string>> = {
  SEC: 'secrets', UNI: 'hidden-unicode', INJ: 'prompt-injection', SUP: 'supply-chain', PRV: 'privileges', DRF: 'drift',
};

export function ruleCatalog(): Array<{ ruleId: RuleId; severity: string; category: string; title: string; docsUrl: string }> {
  return (Object.keys(RULES) as RuleId[]).map((id) => ({
    ruleId: id,
    severity: RULES[id].severity,
    category: CATEGORY[id.slice(3, 6)] ?? 'other',
    title: RULES[id].title,
    docsUrl: docsUrl(id),
  }));
}

class ToolInputError extends Error {}

function stringArg(args: Record<string, unknown>, key: string): string | undefined {
  const v = args[key];
  if (v === undefined) return undefined;
  if (typeof v !== 'string' || v.length === 0 || v.length > 4096) throw new ToolInputError(`"${key}" must be a non-empty string`);
  return v;
}

function resolveDir(ctx: McpContext, args: Record<string, unknown>): string {
  const raw = stringArg(args, 'dir');
  const dir = raw === undefined ? ctx.cwd : resolve(ctx.cwd, raw.replace(/^~(?=$|[\\/])/, ctx.home));
  if (!ctx.isDirectory(dir)) throw new ToolInputError(`not a directory: ${raw ?? '.'}`);
  return dir;
}

function scopesOf(args: Record<string, unknown>): TargetScope[] {
  const s = stringArg(args, 'scope') ?? 'project';
  if (s === 'all') return ['project', 'user'];
  if (s === 'project' || s === 'user') return [s];
  throw new ToolInputError('"scope" must be one of project, user, all');
}

/** Redacted JSON report object (same schema as `--format json`, suppressed items included). */
function redactedReport(report: Report, redactor: Redactor): unknown {
  return JSON.parse(redactor.apply(formatJson(report, { verbose: true })));
}

function toolResult(value: unknown, isError = false): unknown {
  const text = JSON.stringify(value, null, 2);
  return { content: [{ type: 'text', text }], ...(isError ? {} : { structuredContent: value }), isError };
}

export function callTool(ctx: McpContext, name: string, args: Record<string, unknown>): unknown {
  const redactor = new Redactor(ctx.home);
  try {
    switch (name) {
      case 'list_rules':
        return toolResult({ rules: ruleCatalog() });
      case 'scan_workspace': {
        const dir = resolveDir(ctx, args);
        const { report, workspace } = runScan({ fs: ctx.fs, root: dir, home: ctx.home, scopes: scopesOf(args) });
        redactor.addWorkspace(workspace);
        return toolResult(redactedReport(report, redactor));
      }
      case 'verify_lockfile': {
        const dir = resolveDir(ctx, args);
        const lf = stringArg(args, 'lockfile') ?? 'locktap.lock';
        const lockfile = isAbsolute(lf) ? lf : resolve(dir, lf);
        const { report, workspace, drift } = runStaticVerify({ fs: ctx.fs, root: dir, home: ctx.home, scopes: ['project'], lockfile });
        redactor.addWorkspace(workspace);
        const body = redactedReport(report, redactor);
        return toolResult(isRecord(body) ? { ...body, drift: drift.length > 0 } : body);
      }
      default:
        return undefined;
    }
  } catch (err) {
    if (err instanceof ToolInputError || err instanceof LockfileMissingError || err instanceof Error) {
      return toolResult({ error: redactor.apply(err.message) }, true);
    }
    return toolResult({ error: 'unknown error' }, true);
  }
}

function errorResponse(id: JsonRpcId, code: number, message: string): JsonRpcResponse {
  return { jsonrpc: '2.0', id, error: { code, message } };
}

/**
 * Pure JSON-RPC dispatch. Returns the response, or undefined for notifications.
 */
export function handleMessage(ctx: McpContext, msg: unknown): JsonRpcResponse | undefined {
  if (!isRecord(msg) || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
    const id = isRecord(msg) && (typeof msg.id === 'string' || typeof msg.id === 'number') ? msg.id : null;
    return errorResponse(id, -32600, 'Invalid Request');
  }
  const hasId = 'id' in msg && msg.id !== undefined;
  const id: JsonRpcId = typeof msg.id === 'string' || typeof msg.id === 'number' ? msg.id : null;
  const params = isRecord(msg.params) ? msg.params : {};

  // Notifications never get a response.
  if (!hasId) return undefined;

  switch (msg.method) {
    case 'initialize': {
      const requested = typeof params.protocolVersion === 'string' ? params.protocolVersion : LATEST_PROTOCOL;
      const protocolVersion = (SUPPORTED_PROTOCOLS as readonly string[]).includes(requested) ? requested : LATEST_PROTOCOL;
      return {
        jsonrpc: '2.0', id,
        result: {
          protocolVersion,
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: 'locktap', title: 'locktap', version: VERSION },
          instructions: 'Read-only, offline security auditor for AI agent configs. Tools never execute servers, hooks or scripts and never write files.',
        },
      };
    }
    case 'ping':
      return { jsonrpc: '2.0', id, result: {} };
    case 'tools/list':
      return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
    case 'tools/call': {
      const name = params.name;
      const args = params.arguments === undefined ? {} : params.arguments;
      if (typeof name !== 'string') return errorResponse(id, -32602, 'Invalid params: "name" is required');
      if (!isRecord(args)) return errorResponse(id, -32602, 'Invalid params: "arguments" must be an object');
      const result = callTool(ctx, name, args);
      if (result === undefined) return errorResponse(id, -32602, `Unknown tool: ${name}`);
      return { jsonrpc: '2.0', id, result };
    }
    default:
      return errorResponse(id, -32601, `Method not found: ${msg.method}`);
  }
}

/** Handle one raw line; returns the serialized response line (without newline) or undefined. */
export function handleLine(ctx: McpContext, line: string): string | undefined {
  const trimmed = line.trim();
  if (!trimmed) return undefined;
  let msg: unknown;
  try {
    msg = JSON.parse(trimmed);
  } catch {
    return JSON.stringify(errorResponse(null, -32700, 'Parse error'));
  }
  if (Array.isArray(msg)) return JSON.stringify(errorResponse(null, -32600, 'Batch requests are not supported'));
  const res = handleMessage(ctx, msg);
  return res === undefined ? undefined : JSON.stringify(res);
}

export interface McpStreams {
  input: { setEncoding(e: 'utf8'): unknown; on(ev: 'data', l: (c: string) => void): unknown; on(ev: 'end', l: () => void): unknown };
  output: { write(s: string): unknown };
  log: (s: string) => void;
}

const MAX_LINE = 4 * 1024 * 1024;

/** Serve until stdin closes. */
export function serveStdio(ctx: McpContext, streams: McpStreams): Promise<void> {
  return new Promise((resolveDone) => {
    let buffer = '';
    streams.log(`locktap ${VERSION} MCP server ready on stdio (read-only, offline)\n`);
    streams.input.setEncoding('utf8');
    streams.input.on('data', (chunk) => {
      buffer += chunk;
      if (buffer.length > MAX_LINE && !buffer.includes('\n')) {
        streams.output.write(`${JSON.stringify(errorResponse(null, -32600, 'Message too large'))}\n`);
        buffer = '';
        return;
      }
      let nl: number;
      while ((nl = buffer.indexOf('\n')) !== -1) {
        const line = buffer.slice(0, nl);
        buffer = buffer.slice(nl + 1);
        try {
          const out = handleLine(ctx, line);
          if (out !== undefined) streams.output.write(`${out}\n`);
        } catch (err) {
          streams.log(`locktap mcp: internal error: ${err instanceof Error ? err.message : String(err)}\n`);
          streams.output.write(`${JSON.stringify(errorResponse(null, -32603, 'Internal error'))}\n`);
        }
      }
    });
    streams.input.on('end', () => {
      if (buffer.trim()) {
        const out = handleLine(ctx, buffer);
        if (out !== undefined) streams.output.write(`${out}\n`);
      }
      resolveDone();
    });
  });
}
