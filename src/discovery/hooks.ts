import type { Hook, PermissionGrant, TargetScope } from '../types.js';
import { isRecord } from '../types.js';
import { displayPath, joinPath, type DiscoveryContext } from './context.js';
import { findKeyLine, findStringLine, parseJsonLoose } from './parse.js';

export interface HookDiscovery {
  hooks: Hook[];
  permissions: PermissionGrant[];
}

function readSettings(ctx: DiscoveryContext, abs: string, scope: TargetScope, out: HookDiscovery): void {
  const raw = ctx.fs.readText(abs);
  if (raw === undefined) return;
  const json = parseJsonLoose(raw);
  if (!isRecord(json)) return;
  const file = displayPath(ctx, abs, scope);
  ctx.sources[file] = raw;

  if (isRecord(json.hooks)) {
    for (const [event, groups] of Object.entries(json.hooks)) {
      if (!Array.isArray(groups)) continue;
      for (const group of groups) {
        if (!isRecord(group)) continue;
        const matcher = typeof group.matcher === 'string' ? group.matcher : undefined;
        const inner = Array.isArray(group.hooks) ? group.hooks : [group];
        for (const h of inner) {
          if (!isRecord(h) || typeof h.command !== 'string') continue;
          const hook: Hook = { event, command: h.command, file, scope };
          if (matcher !== undefined) hook.matcher = matcher;
          const line = findStringLine(raw, h.command);
          if (line !== undefined) hook.line = line;
          out.hooks.push(hook);
        }
      }
    }
  }

  if (isRecord(json.permissions)) {
    const perms = json.permissions;
    if (Array.isArray(perms.allow)) {
      for (const rule of perms.allow) {
        if (typeof rule !== 'string') continue;
        const grant: PermissionGrant = { rule, file, scope };
        const line = findStringLine(raw, rule);
        if (line !== undefined) grant.line = line;
        out.permissions.push(grant);
      }
    }
    if (perms.defaultMode === 'bypassPermissions') {
      const grant: PermissionGrant = { rule: 'defaultMode:bypassPermissions', file, scope };
      const line = findKeyLine(raw, 'defaultMode');
      if (line !== undefined) grant.line = line;
      out.permissions.push(grant);
    }
  }
}

export function discoverHooks(ctx: DiscoveryContext): HookDiscovery {
  const out: HookDiscovery = { hooks: [], permissions: [] };
  for (const f of ['settings.json', 'settings.local.json']) {
    if (ctx.scopes.has('project')) readSettings(ctx, joinPath(ctx.root, '.claude', f), 'project', out);
    if (ctx.scopes.has('user')) readSettings(ctx, joinPath(ctx.home, '.claude', f), 'user', out);
  }
  return out;
}
