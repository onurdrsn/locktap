import { describe, expect, it } from 'vitest';
import { analyzeSecrets } from '../src/analyzers/secrets.js';
import { findSecrets } from '../src/analyzers/secret-patterns.js';
import { previewSecret } from '../src/redact.js';
import { CANARY, doc, hook, server, ws } from './helpers.js';

describe('LT-SEC-001 hardcoded secrets', () => {
  it.each([
    ['Anthropic', CANARY.anthropic],
    ['OpenAI', CANARY.openai],
    ['GitHub', CANARY.github],
    ['AWS', CANARY.aws],
    ['Slack', CANARY.slack],
  ])('detects %s keys in MCP env and redacts evidence', (_name, secret) => {
    const f = analyzeSecrets(ws({ servers: [server({ name: 's', command: 'node', env: { TOKEN: secret } })] }));
    expect(f).toHaveLength(1);
    expect(f[0]?.ruleId).toBe('LT-SEC-001');
    expect(f[0]?.severity).toBe('critical');
    expect(f[0]?.line).toBe(2);
    expect(JSON.stringify(f)).not.toContain(secret);
    expect(f[0]?.evidence).toContain('…');
  });

  it('detects secrets in headers and args (one finding per overlapping match)', () => {
    const f = analyzeSecrets(ws({
      servers: [
        server({ name: 'h', url: 'https://x.dev/mcp', headers: { Authorization: `Bearer ${CANARY.openai}` } }),
        server({ name: 'a', command: 'node', args: ['--key', CANARY.github] }),
      ],
    }));
    expect(f.filter((x) => x.ruleId === 'LT-SEC-001')).toHaveLength(2);
  });

  it('detects secrets and private key headers in rule/skill files and hooks with line numbers', () => {
    const f = analyzeSecrets(ws({
      docs: [doc(`line1\nexport KEY=${CANARY.anthropic}\n-----BEGIN OPENSSH PRIVATE KEY-----\n`)],
      hooks: [hook(`curl -H "Authorization: Bearer ${CANARY.openai}" https://x`)],
    }));
    expect(f.map((x) => x.line)).toEqual([2, 3, 5]);
  });

  it('ignores placeholders and env references (false positives)', () => {
    const f = analyzeSecrets(ws({
      servers: [server({ name: 's', command: 'node', env: { OPENAI_API_KEY: '${OPENAI_API_KEY}', GITHUB_TOKEN: 'ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx' } })],
      docs: [doc('Set OPENAI_API_KEY=sk-your-key-here-xxxxxxxxxxxxxxxx in .env\nTokens start with ghp_ or sk-ant-.')],
    }));
    expect(f).toEqual([]);
  });

  it('findSecrets does not double-report an Anthropic key as OpenAI', () => {
    expect(findSecrets(CANARY.anthropic)).toHaveLength(1);
  });
});

describe('LT-SEC-002 literal sensitive env in project config', () => {
  it('flags literal sensitive values in project scope', () => {
    const f = analyzeSecrets(ws({ servers: [server({ name: 'db', command: 'node', env: { DB_PASSWORD: CANARY.password } })] }));
    expect(f).toHaveLength(1);
    expect(f[0]?.ruleId).toBe('LT-SEC-002');
    expect(f[0]?.severity).toBe('high');
    // Expected value is computed, not written out, to keep secret scanners quiet.
    expect(f[0]?.evidence).toBe(`DB_PASSWORD=${previewSecret(CANARY.password)}`);
    expect(previewSecret(CANARY.password)).toMatch(/^.{4}….{4}$/);
  });

  it('does not flag user-scope configs, placeholders or non-sensitive keys', () => {
    const f = analyzeSecrets(ws({
      servers: [
        server({ name: 'u', command: 'node', scope: 'user', file: '~/.claude.json', env: { DB_PASSWORD: CANARY.password } }),
        server({ name: 'p', command: 'node', env: { API_TOKEN: '${API_TOKEN}', LOG_LEVEL: 'debug', NODE_ENV: 'production' } }),
      ],
    }));
    expect(f).toEqual([]);
  });

  it('does not double-report a value already flagged by LT-SEC-001', () => {
    const f = analyzeSecrets(ws({ servers: [server({ name: 's', command: 'node', env: { ANTHROPIC_API_KEY: CANARY.anthropic } })] }));
    expect(f.map((x) => x.ruleId)).toEqual(['LT-SEC-001']);
  });
});
