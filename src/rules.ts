/**
 * Rule catalog. Browser-safe: no Node.js imports.
 */
import type { Finding, RuleId, Severity } from './types.js';

export const DOCS_BASE = 'https://locktap.onurd.com.tr/rules/';

export interface RuleMeta {
  id: RuleId;
  severity: Severity;
  title: string;
  description: string;
  remediation: string;
}

export const RULES: Readonly<Record<RuleId, RuleMeta>> = {
  'LT-SEC-001': {
    id: 'LT-SEC-001',
    severity: 'critical',
    title: 'Hardcoded secret',
    description: 'An API key, token or private key is hardcoded in an agent config, rule, skill or script.',
    remediation: 'Revoke and rotate the credential, then reference it via an environment variable (e.g. ${API_KEY}) instead of a literal.',
  },
  'LT-SEC-002': {
    id: 'LT-SEC-002',
    severity: 'high',
    title: 'Literal sensitive env value in project MCP config',
    description: 'A sensitive-looking environment variable has a literal value in a project-scoped MCP config that is likely committed to git.',
    remediation: 'Replace the literal with a ${VAR} placeholder and keep the real value in your shell environment or a git-ignored file.',
  },
  'LT-UNI-001': {
    id: 'LT-UNI-001',
    severity: 'critical',
    title: 'Bidirectional text override character',
    description: 'Bidi control characters can make text render differently than the model reads it (Trojan Source).',
    remediation: 'Remove the bidirectional control characters and review the surrounding text for hidden instructions.',
  },
  'LT-UNI-002': {
    id: 'LT-UNI-002',
    severity: 'high',
    title: 'Invisible Unicode characters',
    description: 'Unicode Tag block or zero-width characters can smuggle invisible instructions to the model.',
    remediation: 'Strip the invisible characters and inspect the decoded content for prompt injection.',
  },
  'LT-INJ-001': {
    id: 'LT-INJ-001',
    severity: 'high',
    title: 'Prompt injection directive',
    description: 'Text contains instruction-override, concealment or encoded-command directives typical of prompt injection.',
    remediation: 'Remove the directive. Agent instructions should never ask the model to ignore prior rules or hide actions from the user.',
  },
  'LT-INJ-002': {
    id: 'LT-INJ-002',
    severity: 'critical',
    title: 'Remote code execution or exfiltration pattern',
    description: 'A download-and-execute pipe or a command sending credentials/secrets to a network destination was found.',
    remediation: 'Remove the command. Pin and verify downloaded artifacts and never transmit credential files from agent tooling.',
  },
  'LT-SUP-001': {
    id: 'LT-SUP-001',
    severity: 'medium',
    title: 'Unpinned remote package execution',
    description: 'An MCP server runs a registry package (npx/uvx/dlx) without an exact version, so a malicious release runs automatically.',
    remediation: 'Pin an exact version, e.g. `npx -y pkg@1.2.3` or `uvx pkg==1.2.3`.',
  },
  'LT-SUP-002': {
    id: 'LT-SUP-002',
    severity: 'high',
    title: 'Unencrypted remote MCP endpoint',
    description: 'A remote MCP server is reached over plain http:// on a non-local host.',
    remediation: 'Use an https:// endpoint.',
  },
  'LT-SUP-003': {
    id: 'LT-SUP-003',
    severity: 'high',
    title: 'Shell wrapper or command chaining',
    description: 'An MCP server or hook command goes through a shell wrapper or chains commands, widening the injection surface.',
    remediation: 'Invoke the binary directly with an argument array, or move the logic into a reviewed script.',
  },
  'LT-PRV-001': {
    id: 'LT-PRV-001',
    severity: 'high',
    title: 'Filesystem access to root or home',
    description: 'An MCP server is granted the filesystem root or the entire home directory.',
    remediation: 'Restrict the server to the specific project directories it needs.',
  },
  'LT-PRV-002': {
    id: 'LT-PRV-002',
    severity: 'medium',
    title: 'High-risk broad capability',
    description: 'A server or hook grants arbitrary shell/terminal/sudo execution or auto-approves dangerous actions.',
    remediation: 'Remove the capability or scope it narrowly, and require manual approval for dangerous commands.',
  },
  'LT-DRF-001': {
    id: 'LT-DRF-001',
    severity: 'critical',
    title: 'MCP tool definition changed (possible tool poisoning)',
    description: 'A pinned MCP tool description or inputSchema changed since locktap.lock was generated.',
    remediation: 'Review the new tool definition. If the change is legitimate, re-run `locktap lock --probe`.',
  },
  'LT-DRF-002': {
    id: 'LT-DRF-002',
    severity: 'high',
    title: 'MCP server or hook mutated',
    description: 'An MCP server command/args/URL or hook command was added, removed or changed since the lockfile.',
    remediation: 'Review the change. If it is legitimate, re-run `locktap lock`.',
  },
  'LT-DRF-003': {
    id: 'LT-DRF-003',
    severity: 'medium',
    title: 'Rule, skill or tool set changed',
    description: 'A rule file or skill changed, or an MCP tool appeared/disappeared, since the lockfile.',
    remediation: 'Review the change. If it is legitimate, re-run `locktap lock`.',
  },
};

export function docsUrl(id: RuleId): string {
  return `${DOCS_BASE}${id.toLowerCase()}`;
}

export interface FindingInput {
  message: string;
  file: string;
  line?: number | undefined;
  evidence?: string | undefined;
}

export function makeFinding(id: RuleId, input: FindingInput): Finding {
  const meta = RULES[id];
  const finding: Finding = {
    ruleId: id,
    severity: meta.severity,
    title: meta.title,
    message: input.message,
    file: input.file,
    remediation: meta.remediation,
    docsUrl: docsUrl(id),
  };
  if (input.line !== undefined) finding.line = input.line;
  if (input.evidence !== undefined) finding.evidence = input.evidence;
  return finding;
}
