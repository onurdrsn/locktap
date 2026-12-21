import type { TargetScope, TextDoc } from '../types.js';
import { displayPath, joinPath, type DiscoveryContext } from './context.js';
import { walkFiles } from './walk.js';

function doc(ctx: DiscoveryContext, abs: string, scope: TargetScope): TextDoc | undefined {
  const content = ctx.fs.readText(abs);
  if (content === undefined) return undefined;
  return { kind: 'rule', file: displayPath(ctx, abs, scope), scope, content };
}

export function discoverRules(ctx: DiscoveryContext): TextDoc[] {
  const out: TextDoc[] = [];
  const push = (d: TextDoc | undefined): void => { if (d) out.push(d); };
  if (ctx.scopes.has('project')) {
    for (const f of ['CLAUDE.md', 'CLAUDE.local.md', 'AGENTS.md', '.cursorrules', '.windsurfrules']) {
      push(doc(ctx, joinPath(ctx.root, f), 'project'));
    }
    push(doc(ctx, joinPath(ctx.root, '.claude', 'CLAUDE.md'), 'project'));
    push(doc(ctx, joinPath(ctx.root, '.github', 'copilot-instructions.md'), 'project'));
    for (const f of walkFiles(ctx, joinPath(ctx.root, '.cursor', 'rules'), 4)) {
      if (/\.(?:md|mdc)$/i.test(f)) push(doc(ctx, f, 'project'));
    }
  }
  if (ctx.scopes.has('user')) {
    push(doc(ctx, joinPath(ctx.home, '.claude', 'CLAUDE.md'), 'user'));
  }
  return out;
}
