import { existsSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { analyzeInjection, analyzeUnicode, analyzeWorkspace } from './analyzers/index.js';
import { runDemo } from './demo.js';
import { discover } from './discovery/index.js';
import { formatJson } from './formatters/json.js';
import { formatSarif } from './formatters/sarif.js';
import { formatTable } from './formatters/table.js';
import { nodeFs } from './fs/node.js';
import { compareLockfiles } from './lock/drift.js';
import { buildLockfile, parseLockfile, serializeLockfile, serverKey } from './lock/lockfile.js';
import { probeServer } from './lock/probe.js';
import { Redactor } from './redact.js';
import { buildTuiData } from './tui/data.js';
import { runInteractive } from './tui/app.js';
import type { TuiData } from './tui/state.js';
import { buildReport, type Command, type Report } from './report.js';
import { countTargets, SEVERITY_RANK, type Finding, type ProbedTool, type Severity, type TargetScope, type Workspace } from './types.js';
import { VERSION } from './version.js';

export interface CliIo {
  stdout: (s: string) => void;
  stderr: (s: string) => void;
  cwd: string;
  env: Record<string, string | undefined>;
  /** Absolute home directory. */
  home: string;
  /** stdout is a TTY (controls default coloring). */
  isTTY: boolean;
  /** stdin AND stdout are TTYs: required for interactive mode. */
  interactiveTTY?: boolean;
  /** Launch the interactive explorer; resolves when the user quits. */
  runTui?: (data: TuiData, color: boolean) => Promise<void>;
}

type Format = 'table' | 'json' | 'sarif';
type FailOn = Severity | 'none';

class UsageError extends Error {}

export const HELP = `locktap ${VERSION} — offline security auditor & tool-poisoning drift detector for AI agent configs

Usage:
  locktap [scan] [dir]      Static scan of project and user agent configs (never executes anything)
  locktap lock [dir]        Write locktap.lock with SHA-256 pins of MCP servers, hooks, rules and skills
  locktap verify [dir]      Compare the workspace against locktap.lock and report drift
  locktap demo              Scan a built-in synthetic risky workspace (safe, in-memory)
  locktap ui [dir]          Interactive explorer (alias for \`scan -i\`)

Options:
  --scope <project|user|all>   Targets to include (default: all for scan, project for lock/verify)
  --format <table|json|sarif>  Output format (default: table)
  --fail-on <critical|high|medium|low|none>
                               Exit 1 when a finding is at or above this severity (default: high)
  -f, --lockfile <path>        Lockfile path (default: <dir>/locktap.lock)
  --probe                      lock/verify only: spawn stdio MCP servers to pin tools/list schemas
  --timeout <ms>               Probe timeout per server (default: 5000)
  -i, --interactive            scan/demo only: interactive terminal explorer (search, tabs, details);
                               falls back to the static table when not attached to a TTY
  --verbose                    Print discovered targets to stderr
  -h, --help                   Show help
  -v, --version                Show version

Exit codes: 0 clean · 1 findings at/above --fail-on or lockfile drift · 2 usage or runtime error
Docs: https://locktap.onurd.com.tr
`;

interface Options {
  command: Command;
  dir: string;
  scopes: TargetScope[];
  format: Format;
  failOn: FailOn;
  lockfile: string;
  probe: boolean;
  timeout: number;
  verbose: boolean;
  interactive: boolean;
}

function oneOf<T extends string>(value: string | undefined, allowed: readonly T[], flag: string): T | undefined {
  if (value === undefined) return undefined;
  if ((allowed as readonly string[]).includes(value)) return value as T;
  throw new UsageError(`invalid ${flag} "${value}" (expected ${allowed.join('|')})`);
}

function parse(argv: string[], io: CliIo): Options | 'help' | 'version' {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      strict: true,
      options: {
        scope: { type: 'string' },
        format: { type: 'string' },
        'fail-on': { type: 'string' },
        lockfile: { type: 'string', short: 'f' },
        probe: { type: 'boolean' },
        timeout: { type: 'string' },
        verbose: { type: 'boolean' },
        interactive: { type: 'boolean', short: 'i' },
        help: { type: 'boolean', short: 'h' },
        version: { type: 'boolean', short: 'v' },
      },
    });
  } catch (err) {
    throw new UsageError(err instanceof Error ? err.message : String(err));
  }
  const { values, positionals } = parsed;
  if (values.help) return 'help';
  if (values.version) return 'version';

  const commands: readonly Command[] = ['scan', 'lock', 'verify', 'demo'];
  let command: Command = 'scan';
  const rest = [...positionals];
  if (rest[0] === 'help') return 'help';
  let interactive = values.interactive === true;
  if (rest[0] === 'ui') {
    rest.shift();
    interactive = true;
  } else if (rest[0] !== undefined && (commands as readonly string[]).includes(rest[0])) command = rest.shift() as Command;
  if (command === 'demo' && rest.length > 0) throw new UsageError('demo takes no directory argument');
  if (rest.length > 1) throw new UsageError(`unexpected argument "${rest[1] ?? ''}"`);

  const scope = oneOf(values.scope, ['project', 'user', 'all'] as const, '--scope') ?? (command === 'scan' || command === 'demo' ? 'all' : 'project');
  const format = oneOf(values.format, ['table', 'json', 'sarif'] as const, '--format') ?? 'table';
  const failOn = oneOf(values['fail-on'], ['critical', 'high', 'medium', 'low', 'none'] as const, '--fail-on') ?? 'high';
  const probe = values.probe === true;
  if (probe && command !== 'lock' && command !== 'verify') throw new UsageError('--probe is only valid with lock or verify');
  if (interactive && command !== 'scan' && command !== 'demo') throw new UsageError('-i/--interactive is only valid with scan, demo or ui');
  if (interactive && format !== 'table') throw new UsageError('-i/--interactive cannot be combined with --format json/sarif');

  let timeout = 5000;
  if (values.timeout !== undefined) {
    if (!/^\d+$/.test(values.timeout)) throw new UsageError(`invalid --timeout "${values.timeout}"`);
    timeout = Number(values.timeout);
    if (timeout < 100 || timeout > 120000) throw new UsageError('--timeout must be between 100 and 120000 ms');
  }

  const dir = resolve(io.cwd, rest[0] ?? '.');
  if (command !== 'demo') {
    if (!existsSync(dir) || !statSync(dir).isDirectory()) throw new UsageError(`not a directory: ${rest[0] ?? '.'}`);
  }
  const lockfile = values.lockfile !== undefined ? resolve(io.cwd, values.lockfile) : resolve(dir, 'locktap.lock');
  const scopes: TargetScope[] = scope === 'all' ? ['project', 'user'] : [scope];
  return { command, dir, scopes, format, failOn, lockfile, probe, timeout, verbose: values.verbose === true, interactive };
}

function useColor(io: CliIo): boolean {
  if (io.env.NO_COLOR !== undefined && io.env.NO_COLOR !== '') return false;
  const force = io.env.FORCE_COLOR;
  if (force !== undefined) return force !== '0' && force !== 'false';
  return io.isTTY;
}

/** Redact every data string of a report (used before ANSI coloring). */
function redactReport(report: Report, redactor: Redactor): Report {
  const r = (s: string): string => redactor.apply(s);
  return {
    ...report,
    root: r(report.root),
    notes: report.notes.map(r),
    findings: report.findings.map((f) => {
      const out = { ...f, title: r(f.title), message: r(f.message), file: r(f.file), remediation: r(f.remediation) };
      if (f.evidence !== undefined) out.evidence = r(f.evidence);
      return out;
    }),
  };
}

function render(report: Report, format: Format, io: CliIo, redactor: Redactor): string {
  if (format === 'table') {
    // Data is sanitized field-by-field so our own ANSI color codes survive,
    // while escape sequences coming from scanned files are neutralized.
    return formatTable(redactReport(report, redactor), { enabled: useColor(io) });
  }
  return redactor.apply(format === 'json' ? formatJson(report) : formatSarif(report));
}

function exceeds(findings: Finding[], failOn: FailOn): boolean {
  if (failOn === 'none') return false;
  return findings.some((f) => SEVERITY_RANK[f.severity] >= SEVERITY_RANK[failOn]);
}

function verboseLog(ws: Workspace, opts: Options, io: CliIo, redactor: Redactor): void {
  if (!opts.verbose) return;
  const lines = [`[locktap] root=${opts.dir} scopes=${opts.scopes.join(',')}`];
  for (const s of ws.servers) {
    const envKeys = Object.keys(s.env);
    lines.push(`[locktap] mcp ${s.file}#${s.name} (${s.client}/${s.transport}) ${s.command ?? s.url ?? ''} ${s.args.join(' ')}${envKeys.length ? ` env=[${envKeys.join(',')}]` : ''}`);
  }
  for (const d of ws.docs) lines.push(`[locktap] ${d.kind} ${d.file}`);
  for (const h of ws.hooks) lines.push(`[locktap] hook ${h.file} ${h.event}${h.matcher ? `[${h.matcher}]` : ''}: ${h.command}`);
  for (const p of ws.permissions) lines.push(`[locktap] permission ${p.file}: ${p.rule}`);
  io.stderr(redactor.apply(`${lines.join('\n')}\n`));
}

async function probeAll(ws: Workspace, opts: Options, notes: string[]): Promise<{ tools: ProbedTool[]; failed: Set<string> }> {
  const tools: ProbedTool[] = [];
  const failed = new Set<string>();
  for (const s of ws.servers) {
    if (s.transport !== 'stdio') {
      notes.push(`Skipped remote MCP server "${s.name}" (locktap never makes network calls).`);
      continue;
    }
    const result = await probeServer(s, { timeoutMs: opts.timeout, cwd: opts.dir });
    if (result.ok) {
      tools.push(...result.tools);
      notes.push(`Probed MCP server "${s.name}": ${result.tools.length} tool(s).`);
    } else {
      failed.add(serverKey(s));
      notes.push(`Could not probe MCP server "${s.name}": ${result.error}`);
    }
  }
  return { tools, failed };
}

/** Show the interactive explorer, or fall back to the static table when not on a TTY. */
async function present(report: Report, ws: Workspace, opts: Options, io: CliIo, redactor: Redactor): Promise<void> {
  if (opts.interactive) {
    if (io.interactiveTTY && io.runTui) {
      await io.runTui(buildTuiData(report, ws, (s) => redactor.apply(s)), useColor({ ...io, isTTY: true }));
      return;
    }
    io.stderr('locktap: interactive mode needs a TTY on stdin and stdout; showing static output.\n');
  }
  io.stdout(render(report, opts.format, io, redactor));
}

async function execute(opts: Options, io: CliIo): Promise<number> {
  const redactor = new Redactor(io.home);

  if (opts.command === 'demo') {
    const { report, workspace } = runDemo();
    redactor.addWorkspace(workspace);
    await present(report, workspace, opts, io, redactor);
    return 0;
  }

  const ws = discover({ fs: nodeFs, root: opts.dir, home: io.home, scopes: opts.scopes });
  redactor.addWorkspace(ws);
  verboseLog(ws, opts, io, redactor);
  const notes: string[] = [];
  const base = { root: opts.dir, scopes: opts.scopes };

  if (opts.command === 'scan') {
    const findings = analyzeWorkspace(ws, { home: io.home });
    const report = buildReport({ ...base, command: 'scan', targets: countTargets(ws), findings, notes });
    await present(report, ws, opts, io, redactor);
    return exceeds(report.findings, opts.failOn) ? 1 : 0;
  }

  if (opts.command === 'lock') {
    if (opts.probe) ws.tools = (await probeAll(ws, opts, notes)).tools;
    redactor.addWorkspace(ws);
    const lock = buildLockfile(ws, opts.scopes);
    writeFileSync(opts.lockfile, serializeLockfile(lock), 'utf8');
    const pinnedTools = Object.values(lock.tools).reduce((n, t) => n + Object.keys(t).length, 0);
    notes.unshift(`Wrote ${opts.lockfile} (${Object.keys(lock.entries).length} entries${opts.probe ? `, ${pinnedTools} tools pinned` : ''}).`);
    const report = buildReport({ ...base, command: 'lock', targets: countTargets(ws), findings: [], notes });
    io.stdout(render(report, opts.format, io, redactor));
    return 0;
  }

  // verify
  if (!existsSync(opts.lockfile)) throw new UsageError(`lockfile not found: ${opts.lockfile} (run \`locktap lock\` first)`);
  const pinned = parseLockfile(readFileSync(opts.lockfile, 'utf8'));
  let failed = new Set<string>();
  if (opts.probe) {
    const probed = await probeAll(ws, opts, notes);
    ws.tools = probed.tools;
    failed = probed.failed;
    redactor.addWorkspace(ws);
  } else if (Object.keys(pinned.tools).length > 0) {
    notes.push('Lockfile pins MCP tool schemas; re-run with --probe to verify them.');
  }
  const current = buildLockfile(ws, opts.scopes);
  const drift = compareLockfiles(pinned, current, { compareTools: opts.probe, unprobed: failed });
  const toolFindings = opts.probe ? [...analyzeUnicode({ ...ws, docs: [], hooks: [], servers: [] }), ...analyzeInjection({ ...ws, docs: [], hooks: [], servers: [] })] : [];
  if (drift.length === 0) notes.push('No drift: workspace matches the lockfile.');
  const report = buildReport({ ...base, command: 'verify', targets: countTargets(ws), findings: [...drift, ...toolFindings], notes });
  io.stdout(render(report, opts.format, io, redactor));
  const driftFails = opts.failOn !== 'none' && drift.length > 0;
  return driftFails || exceeds(toolFindings, opts.failOn) ? 1 : 0;
}

export async function run(argv: string[], io: CliIo): Promise<number> {
  const redactor = new Redactor(io.home);
  try {
    const opts = parse(argv, io);
    if (opts === 'help') { io.stdout(HELP); return 0; }
    if (opts === 'version') { io.stdout(`${VERSION}\n`); return 0; }
    return await execute(opts, io);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (err instanceof UsageError) io.stderr(redactor.apply(`locktap: ${msg}\nRun \`locktap --help\` for usage.\n`));
    else io.stderr(redactor.apply(`locktap: error: ${msg}\n`));
    return 2;
  }
}

export function defaultIo(): CliIo {
  return {
    stdout: (s) => { process.stdout.write(s); },
    stderr: (s) => { process.stderr.write(s); },
    cwd: process.cwd(),
    env: process.env,
    home: homedir(),
    isTTY: process.stdout.isTTY === true,
    interactiveTTY: process.stdin.isTTY === true && process.stdout.isTTY === true,
    runTui: (data, color) => runInteractive(data, { input: process.stdin, output: process.stdout, color }),
  };
}
