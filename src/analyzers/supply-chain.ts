/**
 * LT-SUP-001 / LT-SUP-002 / LT-SUP-003. Browser-safe: no Node.js imports.
 */
import { makeFinding } from '../rules.js';
import type { Finding, Workspace } from '../types.js';
import { effectiveInvocation, snippet } from './util.js';

const NPM_EXACT = /^(?:@[^/@\s]+\/)?[^/@\s]+@v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const PY_EXACT = /^[A-Za-z0-9._-]+(?:\[[^\]]*\])?(?:==|@)v?\d+(?:\.\d+)*(?:[a-z]+\d*)?$/;
const NON_REGISTRY = /^(?:\.|\/|~|[A-Za-z]:[\\/]|file:|git\+|https?:|github:|link:)/;
const NPX_VALUE_FLAGS = new Set(['-p', '--package', '-c', '--call', '--cache', '--registry', '--userconfig']);

function firstPackage(args: string[], valueFlags: Set<string>, pkgFlags: Set<string>): string | undefined {
  for (let i = 0; i < args.length; i++) {
    const a = args[i] ?? '';
    if (a === '--') return args[i + 1];
    const eq = a.indexOf('=');
    if (a.startsWith('-') && eq > 0 && pkgFlags.has(a.slice(0, eq))) return a.slice(eq + 1);
    if (pkgFlags.has(a)) return args[i + 1];
    if (valueFlags.has(a)) { i++; continue; }
    if (a.startsWith('-')) continue;
    return a;
  }
  return undefined;
}

interface Runner { tool: string; pkg: string; ecosystem: 'npm' | 'py' }

function remoteRunner(cmd: string, args: string[]): Runner | undefined {
  if (cmd === 'npx' || cmd === 'bunx') {
    const pkg = firstPackage(args, NPX_VALUE_FLAGS, new Set(['-p', '--package']));
    return pkg ? { tool: cmd, pkg, ecosystem: 'npm' } : undefined;
  }
  if ((cmd === 'pnpm' || cmd === 'yarn' || cmd === 'bun') && (args[0] === 'dlx' || args[0] === 'x')) {
    const pkg = firstPackage(args.slice(1), NPX_VALUE_FLAGS, new Set(['-p', '--package']));
    return pkg ? { tool: `${cmd} ${args[0]}`, pkg, ecosystem: 'npm' } : undefined;
  }
  if (cmd === 'uvx' || (cmd === 'uv' && args[0] === 'tool' && args[1] === 'run')) {
    const rest = cmd === 'uv' ? args.slice(2) : args;
    const pkg = firstPackage(rest, new Set(['--python', '--with', '-p', '--index-url', '--index']), new Set(['--from']));
    return pkg ? { tool: 'uvx', pkg, ecosystem: 'py' } : undefined;
  }
  if (cmd === 'pipx' && args[0] === 'run') {
    const pkg = firstPackage(args.slice(1), new Set(['--python']), new Set(['--spec']));
    return pkg ? { tool: 'pipx run', pkg, ecosystem: 'py' } : undefined;
  }
  return undefined;
}

export function isPinned(pkg: string, ecosystem: 'npm' | 'py'): boolean {
  return ecosystem === 'npm' ? NPM_EXACT.test(pkg) : PY_EXACT.test(pkg);
}

const LOCAL_HOST = /^(?:localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|\[::1\]|::1|[^.]+\.localhost|host\.docker\.internal)$/i;

export function isInsecureRemoteUrl(url: string): boolean {
  const m = /^http:\/\/(\[[^\]]+\]|[^/:?#]+)/i.exec(url.trim());
  if (!m) return false;
  return !LOCAL_HOST.test(m[1] ?? '');
}

const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'fish', 'powershell', 'pwsh']);
const SHELL_EXEC_FLAG = /^(?:-c|-lc|-ic|-Command|\/c|-EncodedCommand)$/i;
const CHAINING = /(?:&&|\|\||;|\||`|\$\()/;

export function analyzeSupplyChain(ws: Workspace): Finding[] {
  const findings: Finding[] = [];
  for (const s of ws.servers) {
    if (s.url && isInsecureRemoteUrl(s.url)) {
      findings.push(makeFinding('LT-SUP-002', {
        message: `MCP server "${s.name}" uses an unencrypted http:// endpoint.`,
        file: s.file,
        line: s.line,
        evidence: snippet(s.url),
      }));
    }
    const inv = effectiveInvocation(s);
    if (!inv) continue;

    const runner = remoteRunner(inv.cmd, inv.args);
    if (runner && !NON_REGISTRY.test(runner.pkg) && !isPinned(runner.pkg, runner.ecosystem)) {
      findings.push(makeFinding('LT-SUP-001', {
        message: `MCP server "${s.name}" runs "${runner.pkg}" via ${runner.tool} without an exact version.`,
        file: s.file,
        line: s.line,
        evidence: snippet(`${inv.cmd} ${inv.args.join(' ')}`),
      }));
    }

    const wrapped = SHELLS.has(inv.cmd) && inv.args.some((a) => SHELL_EXEC_FLAG.test(a));
    const chained = inv.args.some((a) => CHAINING.test(a));
    if (wrapped || chained) {
      findings.push(makeFinding('LT-SUP-003', {
        message: wrapped
          ? `MCP server "${s.name}" is launched through a shell wrapper (${inv.cmd}).`
          : `MCP server "${s.name}" arguments contain shell command chaining.`,
        file: s.file,
        line: s.line,
        evidence: snippet(`${inv.cmd} ${inv.args.join(' ')}`),
      }));
    }
  }

  for (const h of ws.hooks) {
    const wrapped = /\b(?:ba|z|da)?sh\s+-c\b|\b(?:powershell|pwsh)\b[^\n]*-Command\b/i.test(h.command);
    if (wrapped || CHAINING.test(h.command)) {
      findings.push(makeFinding('LT-SUP-003', {
        message: `${h.event} hook ${wrapped ? 'uses a shell wrapper' : 'chains shell commands'}.`,
        file: h.file,
        line: h.line,
        evidence: snippet(h.command),
      }));
    }
  }
  return findings;
}
