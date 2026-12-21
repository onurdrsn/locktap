import { posix, relative, resolve, sep } from 'node:path';
import type { ReadonlyFs } from '../fs/types.js';
import type { TargetScope } from '../types.js';

export interface DiscoveryContext {
  fs: ReadonlyFs;
  /** Absolute project root. */
  root: string;
  /** Absolute home directory (injected; never read from the environment here). */
  home: string;
  scopes: ReadonlySet<TargetScope>;
  /** Collected raw config texts (display path -> text) for inline suppressions. */
  sources: Record<string, string>;
}

export function joinPath(base: string, ...parts: string[]): string {
  // Keep POSIX joins for POSIX-style bases (memory fs / unix); native resolve otherwise.
  if (base.startsWith('/')) return posix.join(base, ...parts);
  return resolve(base, ...parts);
}

/** Normalized display path: project-relative for project scope, `~/...` for user scope. */
export function displayPath(ctx: DiscoveryContext, abs: string, scope: TargetScope): string {
  const base = scope === 'project' ? ctx.root : ctx.home;
  const rel = (abs.startsWith('/') && base.startsWith('/') ? posix.relative(base, abs) : relative(base, abs)).split(sep).join('/');
  if (scope === 'user') return rel.startsWith('..') ? abs : `~/${rel}`;
  return rel === '' ? '.' : rel;
}
