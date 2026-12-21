/**
 * Shared, browser-safe data model. No Node.js imports allowed in this module.
 */

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export const SEVERITIES: readonly Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

export const SEVERITY_RANK: Readonly<Record<Severity, number>> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

export type RuleId =
  | 'LT-SEC-001'
  | 'LT-SEC-002'
  | 'LT-UNI-001'
  | 'LT-UNI-002'
  | 'LT-INJ-001'
  | 'LT-INJ-002'
  | 'LT-SUP-001'
  | 'LT-SUP-002'
  | 'LT-SUP-003'
  | 'LT-PRV-001'
  | 'LT-PRV-002'
  | 'LT-DRF-001'
  | 'LT-DRF-002'
  | 'LT-DRF-003';

export type TargetScope = 'project' | 'user';

export interface Finding {
  ruleId: RuleId;
  severity: Severity;
  title: string;
  message: string;
  /** Normalized display path: project-relative POSIX path or `~/...`. */
  file: string;
  line?: number;
  /** Always redacted / escaped before it is placed here. */
  evidence?: string;
  remediation: string;
  docsUrl: string;
}

export type McpTransport = 'stdio' | 'http' | 'sse';

export interface McpServer {
  name: string;
  /** Normalized display path of the config file that declared the server. */
  file: string;
  line?: number;
  scope: TargetScope;
  /** Which client config format declared it (claude, cursor, vscode, codex, ...). */
  client: string;
  transport: McpTransport;
  command?: string;
  args: string[];
  env: Record<string, string>;
  url?: string;
  headers: Record<string, string>;
  /** Free-text description field some configs carry. */
  description?: string;
}

export type DocKind = 'rule' | 'skill' | 'script';

export interface TextDoc {
  kind: DocKind;
  file: string;
  scope: TargetScope;
  content: string;
}

export interface Hook {
  event: string;
  matcher?: string;
  command: string;
  file: string;
  line?: number;
  scope: TargetScope;
}

export interface PermissionGrant {
  /** e.g. `Bash(*)` from `permissions.allow`. */
  rule: string;
  file: string;
  line?: number;
  scope: TargetScope;
}

export interface ProbedTool {
  server: string;
  /** Display path of the config that declared the server. */
  file: string;
  name: string;
  description: string;
  inputSchema: unknown;
}

export interface Workspace {
  servers: McpServer[];
  docs: TextDoc[];
  hooks: Hook[];
  permissions: PermissionGrant[];
  tools: ProbedTool[];
  /**
   * Raw text of parsed config files (JSON/JSONC/TOML) keyed by display path.
   * Used only for inline `locktap-ignore` comments; never rendered.
   */
  sources: Record<string, string>;
}

export function emptyWorkspace(): Workspace {
  return { servers: [], docs: [], hooks: [], permissions: [], tools: [], sources: {} };
}

export interface SuppressedFinding {
  finding: Finding;
  /** e.g. `.locktapignore:3 (tests/fixtures/**)` or `inline locktap-ignore (CLAUDE.md:12)`. */
  reason: string;
}

export interface TargetCounts {
  mcpServers: number;
  rules: number;
  skills: number;
  scripts: number;
  hooks: number;
  tools: number;
}

export function countTargets(ws: Workspace): TargetCounts {
  return {
    mcpServers: ws.servers.length,
    rules: ws.docs.filter((d) => d.kind === 'rule').length,
    skills: ws.docs.filter((d) => d.kind === 'skill').length,
    scripts: ws.docs.filter((d) => d.kind === 'script').length,
    hooks: ws.hooks.length,
    tools: ws.tools.length,
  };
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((v) => typeof v === 'string');
}
