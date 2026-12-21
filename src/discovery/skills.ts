import { posix } from 'node:path';
import type { TargetScope, TextDoc } from '../types.js';
import { displayPath, joinPath, type DiscoveryContext } from './context.js';
import { walkFiles } from './walk.js';

const SCRIPT_EXT = /\.(?:sh|bash|zsh|py|js|mjs|cjs)$/i;

function dirOf(p: string): string {
  const norm = p.replace(/\\/g, '/');
  return norm.startsWith('/') ? posix.dirname(norm) : norm.slice(0, norm.lastIndexOf('/'));
}

function collect(ctx: DiscoveryContext, root: string, scope: TargetScope): TextDoc[] {
  const out: TextDoc[] = [];
  const files = walkFiles(ctx, root, 6);
  const skillDirs = new Set<string>();
  for (const f of files) {
    if (/(?:^|[\\/])SKILL\.md$/.test(f)) {
      const content = ctx.fs.readText(f);
      if (content === undefined) continue;
      skillDirs.add(dirOf(f));
      out.push({ kind: 'skill', file: displayPath(ctx, f, scope), scope, content });
    }
  }
  for (const f of files) {
    if (!SCRIPT_EXT.test(f)) continue;
    const fn = f.replace(/\\/g, '/');
    if (![...skillDirs].some((d) => fn.startsWith(`${d.replace(/\\/g, '/')}/`))) continue;
    const content = ctx.fs.readText(f);
    if (content === undefined) continue;
    out.push({ kind: 'script', file: displayPath(ctx, f, scope), scope, content });
  }
  return out;
}

export function discoverSkills(ctx: DiscoveryContext): TextDoc[] {
  const out: TextDoc[] = [];
  if (ctx.scopes.has('project')) {
    out.push(...collect(ctx, joinPath(ctx.root, '.claude', 'skills'), 'project'));
    out.push(...collect(ctx, joinPath(ctx.root, '.agent', 'skills'), 'project'));
  }
  if (ctx.scopes.has('user')) {
    out.push(...collect(ctx, joinPath(ctx.home, '.claude', 'skills'), 'user'));
  }
  return out;
}
