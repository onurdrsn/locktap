import { existsSync, readFileSync, renameSync, statSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { parseArgs } from 'node:util';
import { analyzeInjection, analyzeUnicode } from './analyzers/index.js';
import { runDemo } from './demo.js';
import { discover } from './discovery/index.js';
import { maskedDiff, planFixes, type FixPlan } from './fix/plan.js';
import { unifiedDiff } from './fix/diff.js';
import { formatHtml } from './formatters/html.js';
import { formatJson } from './formatters/json.js';
import { formatSarif } from './formatters/sarif.js';
import { formatTable } from './formatters/table.js';
import { nodeFs } from './fs/node.js';
import { compareLockfiles } from './lock/drift.js';
import { buildLockfile, parseLockfile, serializeLockfile, serverKey } from './lock/lockfile.js';
import { probeServer } from './lock/probe.js';
import { serveStdio, type McpStreams } from './mcp/server.js';
import { LockfileMissingError, runScan, runStaticVerify, suppress, type PipelineOptions } from './pipeline.js';
import { Redactor } from './redact.js';
import { buildReport, type Report } from './report.js';
import { buildTuiData } from './tui/data.js';
import { runInteractive } from './tui/app.js';
import type { TuiData } from './tui/state.js';
import { countTargets, SEVERITY_RANK, type Finding, type ProbedTool, type Severity, type TargetScope, type Workspace } from './types.js';
import { SCHEMA_VERSION, VERSION } from './version.js';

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
  /** stdin, for `locktap mcp`. */
  stdin?: McpStreams['input'];
}

type CommandName = 'scan' | 'lock' | 'verify' | 'demo' | 'mcp' | 'fix';
type Format = 'table' | 'json' | 'sarif' | 'html';
type FailOn = Severity | 'none';

class UsageError extends Error {}

export const HELP = `locktap ${VERSION} — offline security auditor & tool-poisoning drift detector for AI agent configs

Usage:
  locktap [scan] [dir]      Static scan of project and user agent configs (never executes anything)
  locktap ui [dir]          Interactive explorer (alias for \`scan -i\`)
  locktap lock [dir]        Write locktap.lock with SHA-256 pins of MCP servers, hooks, rules and skills
  locktap verify [dir]      Compare the workspace against locktap.lock and report drift
  locktap fix [dir]         Preview safe offline fixes as a unified diff (writes nothing without --write)
  locktap mcp [dir]         Serve read-only tools (scan_workspace, verify_lockfile, list_rules) over stdio MCP
  locktap demo              Scan a built-in synthetic risky workspace (safe, in-memory)

Options:
  --scope <project|user|all>   Targets to include (default: all for scan, project for lock/verify/fix)
  --format <table|json|sarif|html>
                               Output format (default: table; html for scan/verify/demo; table|json for fix)
  -o, --output <path>          Write the formatted output to a file instead of stdout
  --fail-on <critical|high|medium|low|none>
                               Exit 1 when a finding is at or above this severity (default: high)
  -f, --lockfile <path>        Lockfile path (default: <dir>/locktap.lock)
  --probe                      lock/verify only: spawn stdio MCP servers to pin tools/list schemas
  --timeout <ms>               Probe timeout per server (default: 5000)
  -i, --interactive            scan/demo only: interactive terminal explorer (search, Tab / ←→ tabs, details);
                               falls back to the static table when not attached to a TTY
  --dry-run                    fix only: preview changes (the default)
  --write                      fix only: apply the previewed changes to disk
  --no-ignore                  Ignore .locktapignore and inline locktap-ignore comments
  --verbose                    Print discovered targets to stderr and list suppressed findings
  -h, --help                   Show help
  -v, --version                Show version

Suppression: .locktapignore (paths/globs, or RULE_ID:path) and inline \`locktap-ignore [LT-XXX-000, ...]\`
comments on the same or preceding line. Suppressed findings are always counted in the report.

Exit codes: 0 clean · 1 findings at/above --fail-on or lockfile drift · 2 usage or runtime error
Docs: https://locktap.onurd.com.tr
`;

interface Options {
  command: CommandName;
  dir: string;
  scopes: TargetScope[];
  format: Format;
  failOn: FailOn;
  lockfile: string;
  probe: boolean;
  timeout: number;
  verbose: boolean;
  interactive: boolean;
  output?: string;
  useIgnore: boolean;
  write: boolean;
}

function oneOf<T extends string>(value: string | undefined, allowed: readonly T[], flag: string): T | undefined {
  if (value === undefined) return undefined;
  if ((allowed as readonly string[]).includes(value)) return value as T;
  throw new UsageError(`invalid ${flag} "${value}" (expected ${allowed.join('|')})`);
}

const FORMATS_BY_COMMAND: Readonly<Record<CommandName, readonly Format[]>> = {
  scan: ['table', 'json', 'sarif', 'html'],
  verify: ['table', 'json', 'sarif', 'html'],
  demo: ['table', 'json', 'sarif', 'html'],
  lock: ['table', 'json', 'sarif'],
  fix: ['table', 'json'],
  mcp: ['table'],
};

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
        output: { type: 'string', short: 'o' },
        'fail-on': { type: 'string' },
        lockfile: { type: 'string', short: 'f' },
        probe: { type: 'boolean' },
        timeout: { type: 'string' },
        verbose: { type: 'boolean' },
        interactive: { type: 'boolean', short: 'i' },
        'dry-run': { type: 'boolean' },
        write: { type: 'boolean' },
        'no-ignore': { type: 'boolean' },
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

  const commands: readonly CommandName[] = ['scan', 'lock', 'verify', 'demo', 'mcp', 'fix'];
  let command: CommandName = 'scan';
  const rest = [...positionals];
  if (rest[0] === 'help') return 'help';
  let interactive = values.interactive === true;
  if (rest[0] === 'ui') {
    rest.shift();
    interactive = true;
  } else if (rest[0] !== undefined && (commands as readonly string[]).includes(rest[0])) command = rest.shift() as CommandName;
  if (command === 'demo' && rest.length > 0) throw new UsageError('demo takes no directory argument');
  if (rest.length > 1) throw new UsageError(`unexpected argument "${rest[1] ?? ''}"`);

  const defaultScope = command === 'scan' || command === 'demo' ? 'all' : 'project';
  const scope = oneOf(values.scope, ['project', 'user', 'all'] as const, '--scope') ?? defaultScope;
  const format = oneOf(values.format, ['table', 'json', 'sarif', 'html'] as const, '--format') ?? 'table';
  if (!FORMATS_BY_COMMAND[command].includes(format)) {
    throw new UsageError(`--format ${format} is not supported by ${command} (use ${FORMATS_BY_COMMAND[command].join('|')})`);
  }
  const failOn = oneOf(values['fail-on'], ['critical', 'high', 'medium', 'low', 'none'] as const, '--fail-on') ?? 'high';
  const probe = values.probe === true;
  if (probe && command !== 'lock' && command !== 'verify') throw new UsageError('--probe is only valid with lock or verify');
  if (interactive && command !== 'scan' && command !== 'demo') throw new UsageError('-i/--interactive is only valid with scan, demo or ui');
  if (interactive && format !== 'table') throw new UsageError('-i/--interactive cannot be combined with --format');
  if (interactive && values.output !== undefined) throw new UsageError('-i/--interactive cannot be combined with --output');
  if (values.output !== undefined && !['scan', 'verify', 'demo', 'fix'].includes(command)) throw new UsageError(`--output is not supported by ${command}`);
  if ((values['dry-run'] || values.write) && command !== 'fix') throw new UsageError('--dry-run/--write are only valid with fix');
  if (values['dry-run'] && values.write) throw new UsageError('--dry-run and --write are mutually exclusive');
  if (command === 'fix' && scope !== 'project') throw new UsageError('fix only operates on project-scoped files (--scope project)');
  if (command === 'mcp' && (values.format !== undefined || values.output !== undefined || values.scope !== undefined)) {
    throw new UsageError('mcp takes no --format/--output/--scope (tools accept their own arguments)');
  }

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
  const opts: Options = {
    command, dir, scopes, format, failOn, lockfile, probe, timeout,
    verbose: values.verbose === true,
    interactive,
    useIgnore: values['no-ignore'] !== true,
    write: values.write === true,
  };
  if (values.output !== undefined) opts.output = resolve(io.cwd, values.output);
  return opts;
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
  const finding = (f: Finding): Finding => {
    const out = { ...f, title: r(f.title), message: r(f.message), file: r(f.file), remediation: r(f.remediation) };
    if (f.evidence !== undefined) out.evidence = r(f.evidence);
    return out;
  };
  return {
    ...report,
    root: r(report.root),
    notes: report.notes.map(r),
    findings: report.findings.map(finding),
    suppressed: report.suppressed.map((s) => ({ finding: finding(s.finding), reason: r(s.reason) })),
  };
}

function render(report: Report, ws: Workspace, opts: Options, io: CliIo, redactor: Redactor): string {
  const redact = (s: string): string => redactor.apply(s);
  switch (opts.format) {
    case 'table':
      // Data is sanitized field-by-field so our own ANSI color codes survive,
      // while escape sequences coming from scanned files are neutralized.
      return formatTable(redactReport(report, redactor), { enabled: opts.output === undefined && useColor(io), verbose: opts.verbose });
    case 'json':
      return redact(formatJson(report, { verbose: opts.verbose }));
    case 'sarif':
      return redact(formatSarif(report));
    case 'html':
      return formatHtml(buildTuiData(report, ws, redact), { notes: report.notes, redact });
  }
}

/** Write to --output (atomically) or stdout. */
function emit(text: string, opts: Options, io: CliIo, redactor: Redactor): void {
  if (opts.output === undefined) {
    io.stdout(text);
    return;
  }
  const tmp = join(dirname(opts.output), `.${Date.now()}-${process.pid}.locktap.tmp`);
  writeFileSync(tmp, text, { encoding: 'utf8', mode: 0o644 });
  renameSync(tmp, opts.output);
  io.stderr(redactor.apply(`locktap: wrote ${opts.format} report to ${opts.output}\n`));
}

function exceeds(findings: Finding[], failOn: FailOn): boolean {
  if (failOn === 'none') return false;
  return findings.some((f) => SEVERITY_RANK[f.severity] >= SEVERITY_RANK[failOn]);
}

function verboseLog(ws: Workspace, opts: Options, io: CliIo, redactor: Redactor): void {
  if (!opts.verbose) return;
  const lines = [`[locktap] root=${opts.dir} scopes=${opts.scopes.join(',')} ignore=${opts.useIgnore ? 'on' : 'off'}`];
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

/** Show the interactive explorer, or fall back to static output when not on a TTY. */
async function present(report: Report, ws: Workspace, opts: Options, io: CliIo, redactor: Redactor): Promise<void> {
  if (opts.interactive) {
    if (io.interactiveTTY && io.runTui) {
      await io.runTui(buildTuiData(report, ws, (s) => redactor.apply(s)), useColor({ ...io, isTTY: true }));
      return;
    }
    io.stderr('locktap: interactive mode needs a TTY on stdin and stdout; showing static output.\n');
  }
  emit(render(report, ws, opts, io, redactor), opts, io, redactor);
}

function pipelineOptions(opts: Options, io: CliIo): PipelineOptions {
  return { fs: nodeFs, root: opts.dir, home: io.home, scopes: opts.scopes, useIgnore: opts.useIgnore };
}

async function runVerify(opts: Options, io: CliIo, redactor: Redactor): Promise<number> {
  if (!opts.probe) {
    let result;
    try {
      result = runStaticVerify({ ...pipelineOptions(opts, io), lockfile: opts.lockfile });
    } catch (err) {
      if (err instanceof LockfileMissingError) throw new UsageError(err.message);
      throw err;
    }
    redactor.addWorkspace(result.workspace);
    verboseLog(result.workspace, opts, io, redactor);
    emit(render(result.report, result.workspace, opts, io, redactor), opts, io, redactor);
    return opts.failOn !== 'none' && result.drift.length > 0 ? 1 : 0;
  }

  if (!existsSync(opts.lockfile)) throw new UsageError(`lockfile not found: ${opts.lockfile} (run \`locktap lock\` first)`);
  const pinned = parseLockfile(readFileSync(opts.lockfile, 'utf8'));
  const ws = discover({ fs: nodeFs, root: opts.dir, home: io.home, scopes: opts.scopes });
  redactor.addWorkspace(ws);
  verboseLog(ws, opts, io, redactor);
  const notes: string[] = [];
  const probed = await probeAll(ws, opts, notes);
  ws.tools = probed.tools;
  redactor.addWorkspace(ws);
  const current = buildLockfile(ws, opts.scopes);
  const toolsOnly: Workspace = { ...ws, docs: [], hooks: [], servers: [] };
  const drift = suppress(compareLockfiles(pinned, current, { compareTools: true, unprobed: probed.failed }), ws, pipelineOptions(opts, io));
  const tool = suppress([...analyzeUnicode(toolsOnly), ...analyzeInjection(toolsOnly)], ws, pipelineOptions(opts, io));
  if (drift.kept.length === 0) notes.push('No drift: workspace matches the lockfile.');
  const report = buildReport({
    command: 'verify', root: opts.dir, scopes: opts.scopes, targets: countTargets(ws),
    findings: [...drift.kept, ...tool.kept], suppressed: [...drift.suppressed, ...tool.suppressed], notes,
  });
  emit(render(report, ws, opts, io, redactor), opts, io, redactor);
  const driftFails = opts.failOn !== 'none' && drift.kept.length > 0;
  return driftFails || exceeds(tool.kept, opts.failOn) ? 1 : 0;
}

function renderFix(plan: FixPlan, opts: Options, root: string, applied: string[]): string {
  if (opts.format === 'json') {
    return `${JSON.stringify({
      schemaVersion: SCHEMA_VERSION,
      tool: { name: 'locktap', version: VERSION },
      command: 'fix',
      mode: opts.write ? 'write' : 'dry-run',
      root,
      summary: { files: plan.edits.length, fixed: plan.fixed.length, manual: plan.manual.length, written: applied.length },
      edits: plan.edits.map((e) => ({ file: e.file, rules: e.rules, changes: e.changes, diff: maskedDiff(e, unifiedDiff) })),
      manual: plan.manual,
    }, null, 2)}\n`;
  }
  const out: string[] = [`locktap ${VERSION} · fix · ${root} · ${opts.write ? 'write mode' : 'dry run (no files written)'}`, ''];
  if (plan.edits.length === 0) out.push('No automatic fixes available.', '');
  for (const e of plan.edits) {
    out.push(`# ${e.file} — ${e.rules.join(', ')}`);
    for (const c of e.changes) out.push(`#   ${c}`);
    out.push(maskedDiff(e, unifiedDiff));
  }
  out.push(`Auto-fixable: ${plan.fixed.length} finding(s) in ${plan.edits.length} file(s).`);
  if (plan.manual.length > 0) {
    out.push('', `Manual review required (${plan.manual.length}):`);
    for (const f of plan.manual) out.push(`  ${f.ruleId}  ${f.severity.padEnd(8)}  ${f.file}${f.line !== undefined ? `:${f.line}` : ''}  ${f.message}`);
  }
  out.push('');
  if (opts.write) out.push(applied.length > 0 ? `Wrote ${applied.length} file(s): ${applied.join(', ')}` : 'Nothing written.');
  else if (plan.edits.length > 0) out.push('Dry run: nothing was written. Re-run with --write to apply these changes.');
  return `${out.join('\n')}\n`;
}

function runFix(opts: Options, io: CliIo, redactor: Redactor): number {
  const root = opts.dir;
  const { report, workspace } = runScan({ ...pipelineOptions(opts, io), scopes: ['project'] });
  redactor.addWorkspace(workspace);
  verboseLog(workspace, opts, io, redactor);
  const inside = (file: string): string | undefined => {
    const abs = resolve(root, file);
    const rel = relative(root, abs);
    return rel && !rel.startsWith('..') && !rel.startsWith(sep) ? abs : undefined;
  };
  const plan = planFixes({
    workspace,
    findings: report.findings,
    readText: (file) => {
      const abs = inside(file);
      return abs ? nodeFs.readText(abs) : undefined;
    },
  });
  const applied: string[] = [];
  if (opts.write) {
    for (const e of plan.edits) {
      const abs = inside(e.file);
      // Refuse to clobber a file that changed since it was read.
      if (!abs || nodeFs.readText(abs) !== e.before) {
        io.stderr(redactor.apply(`locktap: skipped ${e.file} (changed on disk during fix)\n`));
        continue;
      }
      const tmp = `${abs}.locktap-${process.pid}.tmp`;
      writeFileSync(tmp, e.after, { encoding: 'utf8', mode: statSync(abs).mode & 0o777 });
      renameSync(tmp, abs);
      applied.push(e.file);
    }
  }
  // The diff's "-" lines contain removed secrets: the redactor replaces them with previews.
  emit(redactor.apply(renderFix(plan, opts, root, applied)), opts, io, redactor);
  return 0;
}

async function runMcp(opts: Options, io: CliIo, redactor: Redactor): Promise<number> {
  if (!io.stdin) throw new Error('stdin is not available for the MCP server');
  await serveStdio(
    {
      fs: nodeFs,
      home: io.home,
      cwd: opts.dir,
      isDirectory: (p) => {
        try { return statSync(p).isDirectory(); } catch { return false; }
      },
    },
    { input: io.stdin, output: { write: (s) => io.stdout(s) }, log: (s) => io.stderr(redactor.apply(s)) },
  );
  return 0;
}

async function execute(opts: Options, io: CliIo): Promise<number> {
  const redactor = new Redactor(io.home);

  switch (opts.command) {
    case 'demo': {
      const { report, workspace } = runDemo();
      redactor.addWorkspace(workspace);
      await present(report, workspace, opts, io, redactor);
      return 0;
    }
    case 'scan': {
      const { report, workspace } = runScan(pipelineOptions(opts, io));
      redactor.addWorkspace(workspace);
      verboseLog(workspace, opts, io, redactor);
      await present(report, workspace, opts, io, redactor);
      return exceeds(report.findings, opts.failOn) ? 1 : 0;
    }
    case 'lock': {
      const ws = discover({ fs: nodeFs, root: opts.dir, home: io.home, scopes: opts.scopes });
      redactor.addWorkspace(ws);
      verboseLog(ws, opts, io, redactor);
      const notes: string[] = [];
      if (opts.probe) ws.tools = (await probeAll(ws, opts, notes)).tools;
      redactor.addWorkspace(ws);
      const lock = buildLockfile(ws, opts.scopes);
      writeFileSync(opts.lockfile, serializeLockfile(lock), 'utf8');
      const pinnedTools = Object.values(lock.tools).reduce((n, t) => n + Object.keys(t).length, 0);
      notes.unshift(`Wrote ${opts.lockfile} (${Object.keys(lock.entries).length} entries${opts.probe ? `, ${pinnedTools} tools pinned` : ''}).`);
      const report = buildReport({ command: 'lock', root: opts.dir, scopes: opts.scopes, targets: countTargets(ws), findings: [], notes });
      emit(render(report, ws, opts, io, redactor), opts, io, redactor);
      return 0;
    }
    case 'verify':
      return runVerify(opts, io, redactor);
    case 'fix':
      return runFix(opts, io, redactor);
    case 'mcp':
      return runMcp(opts, io, redactor);
  }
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
    stdin: process.stdin,
  };
}
