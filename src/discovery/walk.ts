import { joinPath, type DiscoveryContext } from './context.js';

const SKIP_DIRS = new Set(['node_modules', '.git', '.venv', 'venv', '__pycache__', 'dist', 'build']);

/** Bounded recursive file walk (depth + count limits guard against symlink loops). */
export function walkFiles(ctx: DiscoveryContext, dir: string, maxDepth: number, limit = 2000): string[] {
  const out: string[] = [];
  const visit = (d: string, depth: number): void => {
    if (depth > maxDepth || out.length >= limit) return;
    for (const e of ctx.fs.list(d).sort((a, b) => a.name.localeCompare(b.name))) {
      if (out.length >= limit) return;
      const p = joinPath(d, e.name);
      if (e.kind === 'file') out.push(p);
      else if (e.kind === 'dir' && !SKIP_DIRS.has(e.name)) visit(p, depth + 1);
    }
  };
  visit(dir, 0);
  return out;
}
