import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import type { Hook, McpServer, PermissionGrant, ProbedTool, TextDoc, Workspace } from '../src/types.js';
import { emptyWorkspace } from '../src/types.js';

/** Fake canary credentials, assembled at runtime so repo secret scanners stay quiet. */
export const CANARY = {
  anthropic: ['sk', 'ant', 'api03', 'CANARYxCANARYxCANARYxCANARYx7f3a'].join('-'),
  openai: ['sk', 'proj', 'CANARYopenaiCANARYopenaiCANARY42ab'].join('-'),
  github: ['ghp', 'CANARY00000000000000000000000000c4n4'].join('_'),
  aws: ['AKIA', 'CANARY0000TEST12'].join(''),
  slack: ['xoxb', '000000000', 'CANARYslackTOKEN'].join('-'),
  password: ['canary', 'db', 'pass', '91c7'].join('-'),
};

export function server(partial: Partial<McpServer> & { name: string }): McpServer {
  return {
    file: '.mcp.json',
    line: 2,
    scope: 'project',
    client: 'claude',
    transport: partial.url ? 'http' : 'stdio',
    args: [],
    env: {},
    headers: {},
    ...partial,
  };
}

export function doc(content: string, partial: Partial<TextDoc> = {}): TextDoc {
  return { kind: 'rule', file: 'CLAUDE.md', scope: 'project', content, ...partial };
}

export function hook(command: string, partial: Partial<Hook> = {}): Hook {
  return { event: 'PreToolUse', command, file: '.claude/settings.json', line: 5, scope: 'project', ...partial };
}

export function ws(parts: {
  servers?: McpServer[];
  docs?: TextDoc[];
  hooks?: Hook[];
  permissions?: PermissionGrant[];
  tools?: ProbedTool[];
}): Workspace {
  return { ...emptyWorkspace(), ...parts };
}

export function tempDir(prefix = 'locktap-test-'): { path: string; cleanup: () => void } {
  const path = mkdtempSync(join(tmpdir(), prefix));
  return { path, cleanup: () => rmSync(path, { recursive: true, force: true }) };
}

export function writeTree(root: string, files: Record<string, string>): void {
  for (const [rel, content] of Object.entries(files)) {
    const abs = join(root, rel);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, content, 'utf8');
  }
}
