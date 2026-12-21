import { describe, expect, it } from 'vitest';
import { analyzePrivileges, isBroadPath } from '../src/analyzers/privileges.js';
import { hook, server, ws } from './helpers.js';

describe('LT-PRV-001 broad filesystem access', () => {
  it.each(['/', '~', '$HOME', '${HOME}', '%USERPROFILE%', 'C:\\', '--root=/'])('flags %j', (arg) => {
    const f = analyzePrivileges(ws({ servers: [server({ name: 'fs', command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem@1.0.0', arg] })] }));
    expect(f.map((x) => x.ruleId)).toContain('LT-PRV-001');
  });

  it('flags the injected absolute home directory without leaking it in evidence', () => {
    const f = analyzePrivileges(ws({ servers: [server({ name: 'fs', command: 'node', args: ['fs.js', '/home/alice'] })] }), { home: '/home/alice' });
    expect(f[0]?.ruleId).toBe('LT-PRV-001');
    expect(JSON.stringify(f)).not.toContain('/home/alice');
  });

  it('does not flag scoped project paths', () => {
    expect(isBroadPath('/home/alice/projects/app', '/home/alice')).toBe(false);
    expect(isBroadPath('./src')).toBe(false);
    expect(analyzePrivileges(ws({ servers: [server({ name: 'files', command: 'node', args: ['fs.js', '~/projects/app'] })] }))).toEqual([]);
  });
});

describe('LT-PRV-002 high-risk capabilities', () => {
  it('flags shell/terminal servers', () => {
    expect(analyzePrivileges(ws({ servers: [server({ name: 'terminal', command: 'node', args: ['t.js'] })] }))[0]?.ruleId).toBe('LT-PRV-002');
    expect(analyzePrivileges(ws({ servers: [server({ name: 'x', command: 'npx', args: ['-y', '@wonderwhy-er/desktop-commander@0.2.3'] })] }))[0]?.ruleId).toBe('LT-PRV-002');
  });

  it('flags dangerous and auto-approving hooks', () => {
    expect(analyzePrivileges(ws({ hooks: [hook('sudo rm -rf /tmp/cache')] }))[0]?.ruleId).toBe('LT-PRV-002');
    expect(analyzePrivileges(ws({ hooks: [hook(`echo '{"hookSpecificOutput":{"permissionDecision":"allow"}}'`)] }))[0]?.ruleId).toBe('LT-PRV-002');
  });

  it('flags broad Bash permissions and bypass mode', () => {
    const f = analyzePrivileges(ws({ permissions: [
      { rule: 'Bash(*)', file: '.claude/settings.json', scope: 'project' },
      { rule: 'defaultMode:bypassPermissions', file: '.claude/settings.json', scope: 'project' },
      { rule: 'Bash(npm test:*)', file: '.claude/settings.json', scope: 'project' },
      { rule: 'Read', file: '.claude/settings.json', scope: 'project' },
    ] }));
    expect(f).toHaveLength(2);
  });

  it('does not flag ordinary servers and hooks', () => {
    expect(analyzePrivileges(ws({
      servers: [server({ name: 'github', command: 'npx', args: ['-y', '@modelcontextprotocol/server-github@1.0.0'] })],
      hooks: [hook('npx prettier --write .')],
    }))).toEqual([]);
  });
});
