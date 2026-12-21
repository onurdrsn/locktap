/**
 * Shared scan / static-verify pipeline used by the CLI, the MCP server and `fix`.
 * Static only: never executes anything, never touches the network.
 */
import { analyzeWorkspace } from './analyzers/index.js';
import { applySuppressions, parseIgnoreFile } from './analyzers/suppress.js';
import { discover, readIgnoreFile } from './discovery/index.js';
import type { ReadonlyFs } from './fs/types.js';
import { compareLockfiles } from './lock/drift.js';
import { buildLockfile, parseLockfile } from './lock/lockfile.js';
import { buildReport, type Report } from './report.js';
import { countTargets, type Finding, type SuppressedFinding, type TargetScope, type Workspace } from './types.js';

export interface PipelineOptions {
  fs: ReadonlyFs;
  /** Absolute project root. */
  root: string;
  /** Absolute home directory. */
  home: string;
  scopes: TargetScope[];
  /** Honor `.locktapignore` and inline `locktap-ignore` (default true). */
  useIgnore?: boolean;
}

/** Apply `.locktapignore` + inline directives. With `useIgnore === false` nothing is suppressed. */
export function suppress(findings: Finding[], ws: Workspace, opts: PipelineOptions): { kept: Finding[]; suppressed: SuppressedFinding[] } {
  if (opts.useIgnore === false) return { kept: findings, suppressed: [] };
  const texts: Record<string, string> = { ...ws.sources };
  for (const d of ws.docs) texts[d.file] = d.content;
  return applySuppressions(findings, { rules: parseIgnoreFile(readIgnoreFile(opts.fs, opts.root)), texts });
}

export function runScan(opts: PipelineOptions): { report: Report; workspace: Workspace } {
  const workspace = discover({ fs: opts.fs, root: opts.root, home: opts.home, scopes: opts.scopes });
  const { kept, suppressed } = suppress(analyzeWorkspace(workspace, { home: opts.home }), workspace, opts);
  const report = buildReport({ command: 'scan', root: opts.root, scopes: opts.scopes, targets: countTargets(workspace), findings: kept, suppressed, notes: [] });
  return { report, workspace };
}

export class LockfileMissingError extends Error {}

/** Static (non-probing) verify against a lockfile read through `fs`. */
export function runStaticVerify(opts: PipelineOptions & { lockfile: string }): { report: Report; workspace: Workspace; drift: Finding[] } {
  const raw = opts.fs.readText(opts.lockfile);
  if (raw === undefined) throw new LockfileMissingError(`lockfile not found: ${opts.lockfile} (run \`locktap lock\` first)`);
  const pinned = parseLockfile(raw);
  const workspace = discover({ fs: opts.fs, root: opts.root, home: opts.home, scopes: opts.scopes });
  const current = buildLockfile(workspace, opts.scopes);
  const { kept, suppressed } = suppress(compareLockfiles(pinned, current, { compareTools: false }), workspace, opts);
  const notes: string[] = [];
  if (Object.keys(pinned.tools).length > 0) notes.push('Lockfile pins MCP tool schemas; re-run with --probe to verify them.');
  if (kept.length === 0) notes.push('No drift: workspace matches the lockfile.');
  const report = buildReport({ command: 'verify', root: opts.root, scopes: opts.scopes, targets: countTargets(workspace), findings: kept, suppressed, notes });
  return { report, workspace, drift: kept };
}
