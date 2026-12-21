/**
 * Secret detection patterns. Browser-safe: no Node.js imports.
 */

export interface SecretPattern {
  name: string;
  regex: RegExp;
}

/** Global regexes; always reset `lastIndex` or use `matchAll`. */
export const SECRET_PATTERNS: readonly SecretPattern[] = [
  { name: 'Anthropic API key', regex: /\bsk-ant-[A-Za-z0-9_-]{20,}/g },
  { name: 'OpenAI API key', regex: /\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}/g },
  { name: 'GitHub token', regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b/g },
  { name: 'GitHub fine-grained token', regex: /\bgithub_pat_[A-Za-z0-9_]{22,}/g },
  { name: 'AWS access key ID', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { name: 'Slack token', regex: /\bxox[abposr]-[A-Za-z0-9-]{10,}/g },
  { name: 'Bearer token', regex: /\bBearer\s+[A-Za-z0-9._~+/-]{20,}=*/g },
  { name: 'Private key', regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g },
];

const PLACEHOLDER_HINTS = /(?:x{4,}|\.\.\.|your[-_]?|example|placeholder|changeme|dummy|redacted|<[^>]*>|\$\{|\{\{)/i;

/** True if a matched token is obviously a placeholder rather than a real credential. */
export function looksLikePlaceholder(token: string): boolean {
  if (token.startsWith('-----BEGIN')) return false;
  return PLACEHOLDER_HINTS.test(token);
}

export interface SecretMatch {
  name: string;
  value: string;
  index: number;
}

export function findSecrets(text: string): SecretMatch[] {
  const out: SecretMatch[] = [];
  for (const pattern of SECRET_PATTERNS) {
    for (const m of text.matchAll(pattern.regex)) {
      const value = m[0];
      const index = m.index ?? 0;
      if (looksLikePlaceholder(value)) continue;
      // Overlapping matches (e.g. `Bearer sk-...`) are one secret: keep the first/longest.
      const end = index + value.length;
      if (out.some((o) => index < o.index + o.value.length && o.index < end)) continue;
      out.push({ name: pattern.name, value, index });
    }
  }
  return out.sort((a, b) => a.index - b.index);
}

/** Env/header keys whose values should be treated as sensitive. */
export const SENSITIVE_KEY = /(?:key|token|secret|passw(?:or)?d|pwd|credential|auth|private|session|cookie|api[-_]?key|access)/i;

/** True if an env value is a reference to another variable rather than a literal. */
export function isEnvReference(value: string): boolean {
  const v = value.trim();
  if (v === '') return true;
  return /^\$\{[^}]+\}$/.test(v) || /^\$[A-Za-z_][A-Za-z0-9_]*$/.test(v) || /^%[A-Za-z_][A-Za-z0-9_]*%$/.test(v) ||
    /^\{\{.*\}\}$/.test(v) || /^\$\{(?:env|input):[^}]+\}$/.test(v) || /^<[^>]+>$/.test(v) || /^env:/.test(v);
}
