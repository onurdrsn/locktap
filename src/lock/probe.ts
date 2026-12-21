/**
 * Opt-in live MCP schema probe (`lock --probe` / `verify --probe` only).
 *
 * Spawns a stdio MCP server WITHOUT a shell, sends only `initialize`,
 * `notifications/initialized` and `tools/list` (never `tools/call`), enforces a
 * hard timeout and always tears the process (group) down.
 */
import { spawn, type ChildProcess } from 'node:child_process';
import { isRecord, type McpServer, type ProbedTool } from '../types.js';
import { VERSION } from '../version.js';

export const PROBE_METHODS = ['initialize', 'notifications/initialized', 'tools/list'] as const;
const PROTOCOL_VERSION = '2025-06-18';
const MAX_STDOUT_BYTES = 8 * 1024 * 1024;
const MAX_PAGES = 50;

export type ProbeResult =
  | { ok: true; tools: ProbedTool[] }
  | { ok: false; error: string };

export interface ProbeOptions {
  timeoutMs: number;
  cwd: string;
  /** Base environment for the child (defaults to process.env). */
  env?: Record<string, string | undefined>;
}

/** Expand `${VAR}` / `${VAR:-default}` / `${env:VAR}` from the given environment. */
export function expandEnv(value: string, env: Record<string, string | undefined>): string {
  return value.replace(/\$\{(?:env:)?([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}/g, (_m, name: string, def: string | undefined) => env[name] ?? def ?? '');
}

function terminate(child: ChildProcess): Promise<void> {
  return new Promise((resolve) => {
    if (child.exitCode !== null || child.signalCode !== null) return resolve();
    const done = (): void => { clearTimeout(hard); resolve(); };
    child.once('exit', done);
    const signal = (sig: NodeJS.Signals): void => {
      try {
        if (process.platform !== 'win32' && child.pid !== undefined) process.kill(-child.pid, sig);
        else child.kill(sig);
      } catch {
        try { child.kill(sig); } catch { /* already gone */ }
      }
    };
    try { child.stdin?.end(); } catch { /* ignore */ }
    signal('SIGTERM');
    const hard = setTimeout(() => { signal('SIGKILL'); setTimeout(resolve, 200).unref(); }, 1000);
    hard.unref();
  });
}

export async function probeServer(server: McpServer, opts: ProbeOptions): Promise<ProbeResult> {
  if (server.transport !== 'stdio' || !server.command) {
    return { ok: false, error: 'not a stdio server (remote servers are never contacted)' };
  }
  const baseEnv = opts.env ?? process.env;
  const env: Record<string, string> = {};
  for (const [k, v] of Object.entries(baseEnv)) if (v !== undefined) env[k] = v;
  for (const [k, v] of Object.entries(server.env)) env[k] = expandEnv(v, baseEnv);
  const args = server.args.map((a) => expandEnv(a, baseEnv));

  let child: ChildProcess;
  try {
    child = spawn(server.command, args, {
      cwd: opts.cwd,
      env,
      shell: false,
      stdio: ['pipe', 'pipe', 'ignore'],
      windowsHide: true,
      detached: process.platform !== 'win32',
    });
  } catch (err) {
    return { ok: false, error: `spawn failed: ${err instanceof Error ? err.message : String(err)}` };
  }

  const pending = new Map<number, { resolve: (v: unknown) => void; reject: (e: Error) => void }>();
  let buffer = '';
  let received = 0;
  let failure: Error | undefined;

  const failAll = (e: Error): void => {
    failure ??= e;
    for (const p of pending.values()) p.reject(e);
    pending.clear();
  };

  const send = (msg: Record<string, unknown>): void => {
    if (!child.stdin || child.stdin.destroyed) throw new Error('server stdin closed');
    child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', ...msg })}\n`);
  };

  const handleMessage = (msg: unknown): void => {
    if (!isRecord(msg)) return;
    const id = msg.id;
    if (typeof msg.method === 'string') {
      // Server -> client request: answer minimally, never act on it.
      if (id !== undefined && id !== null) {
        try {
          if (msg.method === 'ping') send({ id, result: {} });
          else send({ id, error: { code: -32601, message: 'Method not supported by locktap probe' } });
        } catch { /* ignore */ }
      }
      return;
    }
    if (typeof id !== 'number') return;
    const p = pending.get(id);
    if (!p) return;
    pending.delete(id);
    if (isRecord(msg.error)) p.reject(new Error(`server error: ${typeof msg.error.message === 'string' ? msg.error.message : 'unknown'}`));
    else p.resolve(msg.result);
  };

  child.stdout?.setEncoding('utf8');
  child.stdout?.on('data', (chunk: string) => {
    received += chunk.length;
    if (received > MAX_STDOUT_BYTES) { failAll(new Error('server output exceeded limit')); return; }
    buffer += chunk;
    let nl: number;
    while ((nl = buffer.indexOf('\n')) !== -1) {
      const line = buffer.slice(0, nl).trim();
      buffer = buffer.slice(nl + 1);
      if (!line.startsWith('{')) continue;
      try { handleMessage(JSON.parse(line)); } catch { /* non-JSON noise */ }
    }
  });
  child.on('error', (e) => failAll(new Error(`spawn failed: ${e.message}`)));
  child.on('exit', (code, sig) => failAll(new Error(`server exited (${sig ?? code ?? 'unknown'})`)));
  child.stdin?.on('error', () => { /* EPIPE handled via exit */ });

  let nextId = 1;
  const request = (method: (typeof PROBE_METHODS)[number], params: Record<string, unknown>): Promise<unknown> => {
    const id = nextId++;
    return new Promise((resolve, reject) => {
      if (failure) return reject(failure);
      pending.set(id, { resolve, reject });
      try { send({ id, method, params }); } catch (e) { pending.delete(id); reject(e instanceof Error ? e : new Error(String(e))); }
    });
  };

  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => reject(new Error(`timed out after ${opts.timeoutMs}ms`)), opts.timeoutMs);
  });

  const session = async (): Promise<ProbedTool[]> => {
    await request('initialize', {
      protocolVersion: PROTOCOL_VERSION,
      capabilities: {},
      clientInfo: { name: 'locktap', version: VERSION },
    });
    send({ method: 'notifications/initialized' });
    const tools: ProbedTool[] = [];
    let cursor: string | undefined;
    for (let page = 0; page < MAX_PAGES; page++) {
      const result = await request('tools/list', cursor ? { cursor } : {});
      if (!isRecord(result) || !Array.isArray(result.tools)) throw new Error('invalid tools/list response');
      for (const t of result.tools) {
        if (!isRecord(t) || typeof t.name !== 'string') continue;
        tools.push({
          server: server.name,
          file: server.file,
          name: t.name,
          description: typeof t.description === 'string' ? t.description : '',
          inputSchema: t.inputSchema ?? null,
        });
      }
      cursor = typeof result.nextCursor === 'string' && result.nextCursor ? result.nextCursor : undefined;
      if (!cursor) break;
    }
    return tools.sort((a, b) => a.name.localeCompare(b.name));
  };

  try {
    const tools = await Promise.race([session(), timeout]);
    return { ok: true, tools };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  } finally {
    if (timer) clearTimeout(timer);
    await terminate(child);
  }
}
