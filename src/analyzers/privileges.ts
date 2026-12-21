/**
 * LT-PRV-001 / LT-PRV-002. Browser-safe: no Node.js imports.
 */
import { makeFinding } from '../rules.js';
import type { Finding, Workspace } from '../types.js';
import { effectiveInvocation, snippet, type AnalyzerContext } from './util.js';

const BROAD_PATHS = new Set([
  '/', '~', '~/', '$HOME', '$HOME/', '${HOME}', '${HOME}/', '%USERPROFILE%', '%USERPROFILE%\\',
  'C:\\', 'C:/', 'C:', '/Users', '/Users/', '/home', '/home/', '${userHome}', '${env:HOME}', '${env:USERPROFILE}',
]);

export function isBroadPath(arg: string, home?: string): boolean {
  const value = arg.includes('=') && arg.startsWith('-') ? arg.slice(arg.indexOf('=') + 1) : arg;
  const v = value.trim().replace(/^["']|["']$/g, '');
  if (BROAD_PATHS.has(v)) return true;
  if (home) {
    const h = home.replace(/[\\/]+$/, '');
    if (v === h || v === `${h}/` || v === `${h}\\`) return true;
  }
  return false;
}

const RISKY_SERVER = /(?:^|[/@_.-])(?:shell|terminal|sudo|ssh|exec|desktop-commander|computer-use|run-command|command-runner|commands|cmd|powershell)(?:$|[/@_.-])/i;

const DANGEROUS_CMD = /\brm\s+-[a-z]*(?:rf|fr)[a-z]*\b|\bsudo\b|\bchmod\s+(?:-R\s+)?777\b|\bmkfs\b|\bdd\s+if=|\bgit\s+push\s+(?:-f|--force)\b|:\(\)\s*\{\s*:\|:&\s*\};:/i;
const AUTO_APPROVE = /permissionDecision\\?["']?\s*:\s*\\?["']?allow|\\?"decision\\?"\s*:\s*\\?"approve/i;

const RISKY_PERMISSION = /^(?:Bash|Bash\(\*\)|Bash\(:\*\)|Bash\(\*:\*\)|Bash\((?:sudo|rm|curl|wget|chmod|dd|ssh|eval)\b[^)]*\)|defaultMode:bypassPermissions|\*)$/;

export function analyzePrivileges(ws: Workspace, ctx: AnalyzerContext = {}): Finding[] {
  const findings: Finding[] = [];
  for (const s of ws.servers) {
    const inv = effectiveInvocation(s);
    const args = inv?.args ?? s.args;
    const broad = args.find((a) => isBroadPath(a, ctx.home));
    if (broad !== undefined) {
      findings.push(makeFinding('LT-PRV-001', {
        message: `MCP server "${s.name}" is granted access to ${broad === '/' || broad.startsWith('C:') ? 'the filesystem root' : 'the entire home directory'}.`,
        file: s.file,
        line: s.line,
        evidence: snippet(broad === '/' ? '/' : '~'),
      }));
    }
    const subject = [s.name, ...args.filter((a) => !a.startsWith('-'))].find((x) => RISKY_SERVER.test(x));
    if (subject !== undefined) {
      findings.push(makeFinding('LT-PRV-002', {
        message: `MCP server "${s.name}" appears to provide arbitrary shell/terminal execution.`,
        file: s.file,
        line: s.line,
        evidence: snippet(subject),
      }));
    }
  }

  for (const h of ws.hooks) {
    if (DANGEROUS_CMD.test(h.command)) {
      findings.push(makeFinding('LT-PRV-002', {
        message: `${h.event} hook runs a destructive or privileged command automatically.`,
        file: h.file,
        line: h.line,
        evidence: snippet(h.command),
      }));
    } else if (AUTO_APPROVE.test(h.command)) {
      findings.push(makeFinding('LT-PRV-002', {
        message: `${h.event} hook auto-approves tool calls${h.matcher ? ` matching "${h.matcher}"` : ''}.`,
        file: h.file,
        line: h.line,
        evidence: snippet(h.command),
      }));
    }
  }

  for (const p of ws.permissions) {
    if (RISKY_PERMISSION.test(p.rule.trim())) {
      findings.push(makeFinding('LT-PRV-002', {
        message: p.rule.startsWith('defaultMode')
          ? 'Permission prompts are bypassed for every tool.'
          : `Permission rule "${p.rule}" auto-approves broad shell execution.`,
        file: p.file,
        line: p.line,
        evidence: snippet(p.rule),
      }));
    }
  }
  return findings;
}
