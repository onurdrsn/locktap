import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { discover } from '../src/discovery/index.js';
import { parseJsonLoose } from '../src/discovery/parse.js';
import { parseToml } from '../src/discovery/toml.js';
import { nodeFs } from '../src/fs/node.js';
import { memoryFs } from '../src/fs/memory.js';
import { tempDir, writeTree } from './helpers.js';

let root: { path: string; cleanup: () => void };
let home: { path: string; cleanup: () => void };

beforeEach(() => {
  root = tempDir('locktap-proj-');
  home = tempDir('locktap-home-');
});
afterEach(() => {
  root.cleanup();
  home.cleanup();
});

describe('discovery (temp fixture dirs, fake home)', () => {
  it('discovers project MCP configs, rules, skills, scripts and hooks', () => {
    writeTree(root.path, {
      '.mcp.json': JSON.stringify({ mcpServers: { gh: { command: 'npx', args: ['-y', 'gh-mcp'], env: { A: 'b' } }, remote: { type: 'http', url: 'https://x.dev/mcp', headers: { 'X-Key': 'v' } } } }, null, 2),
      '.cursor/mcp.json': '{ // jsonc comment\n "mcpServers": { "c": { "command": "node", "args": ["c.js"], }, }, }',
      '.vscode/mcp.json': JSON.stringify({ servers: { v: { type: 'stdio', command: 'node' } } }),
      'CLAUDE.md': '# rules',
      'AGENTS.md': '# agents',
      '.cursorrules': 'rules',
      '.cursor/rules/a.mdc': 'mdc',
      '.cursor/rules/nested/b.md': 'md',
      '.cursor/rules/ignored.txt': 'x',
      '.github/copilot-instructions.md': 'copilot',
      '.claude/skills/s1/SKILL.md': '---\nname: s1\n---\n',
      '.claude/skills/s1/scripts/run.sh': 'echo hi',
      '.claude/skills/s1/scripts/tool.py': 'print(1)',
      '.claude/skills/s1/README.txt': 'not a script',
      '.agent/skills/s2/SKILL.md': 'skill 2',
      '.claude/settings.json': JSON.stringify({
        permissions: { allow: ['Bash(*)'], defaultMode: 'bypassPermissions' },
        hooks: { PreToolUse: [{ matcher: 'Bash', hooks: [{ type: 'command', command: 'echo pre' }] }], SessionStart: [{ hooks: [{ type: 'command', command: 'echo start' }] }] },
      }, null, 2),
      '.claude/settings.local.json': JSON.stringify({ hooks: { Stop: [{ hooks: [{ type: 'command', command: 'echo stop' }] }] } }),
    });
    const ws = discover({ fs: nodeFs, root: root.path, home: home.path, scopes: ['project'] });
    expect(ws.servers.map((s) => `${s.file}#${s.name}`).sort()).toEqual(['.cursor/mcp.json#c', '.mcp.json#gh', '.mcp.json#remote', '.vscode/mcp.json#v']);
    const gh = ws.servers.find((s) => s.name === 'gh');
    expect(gh?.line).toBe(3);
    expect(gh?.env).toEqual({ A: 'b' });
    expect(ws.servers.find((s) => s.name === 'remote')?.transport).toBe('http');
    expect(ws.docs.filter((d) => d.kind === 'rule').map((d) => d.file).sort()).toEqual(
      ['.cursor/rules/a.mdc', '.cursor/rules/nested/b.md', '.cursorrules', '.github/copilot-instructions.md', 'AGENTS.md', 'CLAUDE.md']);
    expect(ws.docs.filter((d) => d.kind === 'skill').map((d) => d.file).sort()).toEqual(['.agent/skills/s2/SKILL.md', '.claude/skills/s1/SKILL.md']);
    expect(ws.docs.filter((d) => d.kind === 'script').map((d) => d.file).sort()).toEqual(['.claude/skills/s1/scripts/run.sh', '.claude/skills/s1/scripts/tool.py']);
    expect(ws.hooks.map((h) => `${h.event}:${h.command}`).sort()).toEqual(['PreToolUse:echo pre', 'SessionStart:echo start', 'Stop:echo stop']);
    expect(ws.hooks.find((h) => h.event === 'PreToolUse')?.matcher).toBe('Bash');
    expect(ws.permissions.map((p) => p.rule)).toEqual(['Bash(*)', 'defaultMode:bypassPermissions']);
  });

  it('discovers user configs and normalizes paths to ~', () => {
    writeTree(home.path, {
      '.claude.json': JSON.stringify({ mcpServers: { top: { command: 'node' } }, projects: { [`${home.path}/p`]: { mcpServers: { proj: { command: 'node' } } } } }),
      '.claude/settings.json': JSON.stringify({ mcpServers: { inSettings: { command: 'node' } }, hooks: { Stop: [{ hooks: [{ type: 'command', command: 'echo u' }] }] } }),
      '.claude/CLAUDE.md': '# user rules',
      '.claude/skills/u/SKILL.md': 'user skill',
      '.codex/config.toml': '[mcp_servers.codexsrv]\ncommand = "npx"\nargs = ["-y", "codex-mcp"]\n[mcp_servers.codexsrv.env]\nTOKEN = "abc"\n',
    });
    const ws = discover({ fs: nodeFs, root: root.path, home: home.path, scopes: ['user'] });
    expect(ws.servers.map((s) => `${s.file}#${s.name}`).sort()).toEqual(['~/.claude.json#proj', '~/.claude.json#top', '~/.claude/settings.json#inSettings', '~/.codex/config.toml#codexsrv']);
    const codex = ws.servers.find((s) => s.client === 'codex');
    expect(codex?.args).toEqual(['-y', 'codex-mcp']);
    expect(codex?.env).toEqual({ TOKEN: 'abc' });
    expect(codex?.line).toBe(1);
    expect(ws.docs.map((d) => d.file).sort()).toEqual(['~/.claude/CLAUDE.md', '~/.claude/skills/u/SKILL.md']);
    expect(ws.hooks[0]?.file).toBe('~/.claude/settings.json');
    // Raw config texts (for inline suppressions) are never rendered; everything else is normalized.
    expect(Object.keys(ws.sources).every((k) => k.startsWith('~/'))).toBe(true);
    expect(JSON.stringify({ ...ws, sources: {} })).not.toContain(home.path);
  });

  it('respects scope: project scan never reads home, user scan never reads project', () => {
    writeTree(root.path, { 'CLAUDE.md': 'p' });
    writeTree(home.path, { '.claude/CLAUDE.md': 'u' });
    expect(discover({ fs: nodeFs, root: root.path, home: home.path, scopes: ['project'] }).docs.map((d) => d.file)).toEqual(['CLAUDE.md']);
    expect(discover({ fs: nodeFs, root: root.path, home: home.path, scopes: ['user'] }).docs.map((d) => d.file)).toEqual(['~/.claude/CLAUDE.md']);
  });

  it('never crashes on malformed or wrongly-typed files', () => {
    writeTree(root.path, {
      '.mcp.json': '{ not json',
      '.cursor/mcp.json': '[1,2,3]',
      '.vscode/mcp.json': JSON.stringify({ servers: { bad: 'string', nocmd: {}, num: { command: 5 } } }),
      '.claude/settings.json': JSON.stringify({ hooks: { PreToolUse: 'oops', Stop: [null, { hooks: [{ command: 3 }] }] }, permissions: { allow: 'x' } }),
    });
    writeTree(home.path, { '.codex/config.toml': '[[[ broken\nargs = [\n"a",\n' , '.claude.json': '' });
    const ws = discover({ fs: nodeFs, root: root.path, home: home.path, scopes: ['project', 'user'] });
    expect(ws.servers).toEqual([]);
    expect(ws.hooks).toEqual([]);
  });

  it('works with the in-memory filesystem', () => {
    const fs = memoryFs({ '/r/.mcp.json': '{"mcpServers":{"m":{"command":"node"}}}', '/r/.claude/skills/a/SKILL.md': 'x' });
    const ws = discover({ fs, root: '/r', home: '/h', scopes: ['project', 'user'] });
    expect(ws.servers[0]?.name).toBe('m');
    expect(ws.docs[0]?.file).toBe('.claude/skills/a/SKILL.md');
  });
});

describe('parsers', () => {
  it('parseJsonLoose handles JSONC, BOM and garbage', () => {
    expect(parseJsonLoose('\uFEFF{"a":1}')).toEqual({ a: 1 });
    expect(parseJsonLoose('{"a": "http://x//y", /* c */ "b": [1,],}')).toEqual({ a: 'http://x//y', b: [1] });
    expect(parseJsonLoose('{')).toBeUndefined();
  });

  it('parseToml handles quoted keys, inline tables, multi-line arrays and comments', () => {
    const doc = parseToml([
      '# comment',
      'model = "o3"',
      '[mcp_servers."my server"]',
      'command = \'uvx\' # trailing',
      'args = [',
      '  "pkg==1.0.0", # c',
      '  "--flag",',
      ']',
      'env = { "API_KEY" = "x", B = "y\\n" }',
      'startup_timeout_ms = 20_000',
      'enabled = true',
    ].join('\n'));
    const servers = doc.root.mcp_servers as Record<string, Record<string, unknown>>;
    expect(servers['my server']).toEqual({ command: 'uvx', args: ['pkg==1.0.0', '--flag'], env: { API_KEY: 'x', B: 'y\n' }, startup_timeout_ms: 20000, enabled: true });
    expect(doc.tableLines.get(['mcp_servers', 'my server'].join('\u0000'))).toBe(3);
  });
});
