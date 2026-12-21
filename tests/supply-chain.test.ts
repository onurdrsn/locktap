import { describe, expect, it } from 'vitest';
import { analyzeSupplyChain, isInsecureRemoteUrl, isPinned } from '../src/analyzers/supply-chain.js';
import { hook, server, ws } from './helpers.js';

const ids = (s: Parameters<typeof server>[0]): string[] => analyzeSupplyChain(ws({ servers: [server(s)] })).map((f) => f.ruleId);

describe('LT-SUP-001 unpinned packages', () => {
  it.each([
    [{ name: 'a', command: 'npx', args: ['-y', '@scope/pkg'] }],
    [{ name: 'b', command: 'npx', args: ['--yes', 'pkg@latest'] }],
    [{ name: 'c', command: 'npx', args: ['-y', 'pkg@^1.2.0'] }],
    [{ name: 'd', command: 'uvx', args: ['mcp-server-fetch'] }],
    [{ name: 'e', command: 'pnpm', args: ['dlx', 'pkg'] }],
    [{ name: 'f', command: 'cmd', args: ['/c', 'npx', '-y', 'pkg'] }],
    [{ name: 'g', command: 'npx -y some-mcp' }],
    [{ name: 'h', command: 'uvx', args: ['--from', 'pkg>=1.0', 'pkg'] }],
  ])('flags %j', (s) => {
    expect(ids(s)).toContain('LT-SUP-001');
  });

  it.each([
    [{ name: 'a', command: 'npx', args: ['-y', '@scope/pkg@1.2.3'] }],
    [{ name: 'b', command: 'npx', args: ['-y', 'pkg@2.0.0-beta.1'] }],
    [{ name: 'c', command: 'uvx', args: ['mcp-server-fetch==0.6.2'] }],
    [{ name: 'd', command: 'npx', args: ['./local-server'] }],
    [{ name: 'e', command: 'node', args: ['server.js'] }],
    [{ name: 'f', command: 'uvx', args: ['--from', 'pkg==1.0.0', 'pkg'] }],
  ])('does not flag %j', (s) => {
    expect(ids(s)).not.toContain('LT-SUP-001');
  });

  it('isPinned', () => {
    expect(isPinned('pkg@1.2.3', 'npm')).toBe(true);
    expect(isPinned('pkg@1.2', 'npm')).toBe(false);
    expect(isPinned('pkg==1.2.3', 'py')).toBe(true);
    expect(isPinned('pkg', 'py')).toBe(false);
  });
});

describe('LT-SUP-002 insecure transport', () => {
  it('flags http on remote hosts only', () => {
    expect(isInsecureRemoteUrl('http://mcp.example.com/sse')).toBe(true);
    expect(isInsecureRemoteUrl('http://10.0.0.5:8080/mcp')).toBe(true);
    expect(isInsecureRemoteUrl('https://mcp.example.com')).toBe(false);
    expect(isInsecureRemoteUrl('http://localhost:3000/mcp')).toBe(false);
    expect(isInsecureRemoteUrl('http://127.0.0.1:3000')).toBe(false);
    expect(isInsecureRemoteUrl('http://[::1]:3000')).toBe(false);
    expect(ids({ name: 'r', url: 'http://mcp.example.com/mcp' })).toEqual(['LT-SUP-002']);
  });
});

describe('LT-SUP-003 shell wrappers', () => {
  it('flags shell wrappers and chaining in MCP args', () => {
    expect(ids({ name: 'a', command: 'bash', args: ['-c', 'node server.js'] })).toContain('LT-SUP-003');
    expect(ids({ name: 'b', command: '/bin/sh', args: ['-c', 'x'] })).toContain('LT-SUP-003');
    expect(ids({ name: 'c', command: 'node', args: ['a.js', '&&', 'rm'] })).toContain('LT-SUP-003');
    expect(ids({ name: 'd', command: 'node', args: ['`whoami`'] })).toContain('LT-SUP-003');
  });

  it('flags chaining in hooks but not simple hook commands', () => {
    expect(analyzeSupplyChain(ws({ hooks: [hook('npm test && git add .')] }))[0]?.ruleId).toBe('LT-SUP-003');
    expect(analyzeSupplyChain(ws({ hooks: [hook('bash -c "echo hi"')] }))[0]?.ruleId).toBe('LT-SUP-003');
    expect(analyzeSupplyChain(ws({ hooks: [hook('npx prettier --write .'), hook('./scripts/check.sh')] }))).toEqual([]);
  });

  it('does not flag a plain binary with args', () => {
    expect(ids({ name: 'ok', command: 'node', args: ['--inspect', 'server.js', '--port=3000'] })).toEqual([]);
  });
});
