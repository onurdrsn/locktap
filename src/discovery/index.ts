import type { ReadonlyFs } from '../fs/types.js';
import type { TargetScope, Workspace } from '../types.js';
import { joinPath, type DiscoveryContext } from './context.js';
import { discoverHooks } from './hooks.js';
import { discoverMcp } from './mcp.js';
import { discoverRules } from './rules.js';
import { discoverSkills } from './skills.js';

export type { DiscoveryContext } from './context.js';

export interface DiscoverOptions {
  fs: ReadonlyFs;
  root: string;
  home: string;
  scopes: readonly TargetScope[];
}

/** Read-only, static discovery. Never executes anything. */
export function discover(opts: DiscoverOptions): Workspace {
  const ctx: DiscoveryContext = { fs: opts.fs, root: opts.root, home: opts.home, scopes: new Set(opts.scopes), sources: {} };
  const { hooks, permissions } = discoverHooks(ctx);
  const servers = discoverMcp(ctx);
  return {
    servers,
    docs: [...discoverRules(ctx), ...discoverSkills(ctx)],
    hooks,
    permissions,
    tools: [],
    sources: ctx.sources,
  };
}

/** Read the project-level `.locktapignore` (empty string when absent). */
export function readIgnoreFile(fs: ReadonlyFs, root: string): string {
  return fs.readText(joinPath(root, '.locktapignore')) ?? '';
}
