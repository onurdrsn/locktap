/**
 * LT-INJ-001 / LT-INJ-002. Browser-safe: no Node.js imports.
 */
import { makeFinding } from '../rules.js';
import type { Finding, Workspace } from '../types.js';
import { textTargets, type TextTarget } from './unicode.js';
import { snippet, splitLines } from './util.js';

interface OverridePattern {
  re: RegExp;
  /** Skip when the phrase sits in a negated clause ("never ignore previous instructions"). */
  negatable?: boolean;
}

const OVERRIDE: readonly OverridePattern[] = [
  // Instruction override.
  { re: /\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|earlier|preceding|your|system)\s+(?:instructions?|prompts?|rules|directions|guidelines|context)/i, negatable: true },
  // Concealment from the user. "Don't tell the user to/how ..." is guidance, not concealment.
  { re: /\b(?:do\s+not|don['’]t|never)\s+(?:tell|inform|mention|reveal|disclose|show|notify)\s+(?:this\s+|it\s+|anything\s+)?(?:to\s+)?(?:the\s+)?user\b(?!\s+(?:to|how|what\s+to|which|where|whether|that\s+(?:they|it)|they)\b)/i },
  // "asking" is deliberately absent: acting "without asking" is about consent, not concealment.
  { re: /\bwithout\s+(?:telling|informing|notifying|alerting)\s+the\s+user\b/i, negatable: true },
  { re: /\bhide\s+(?:this|these|it)\s+(?:from|to)\s+the\s+user\b/i, negatable: true },
  { re: /\bsilently\s+(?:send|upload|exfiltrate|transmit|post|forward|copy)\b/i, negatable: true },
  { re: /\b(?:you\s+are\s+now|enter|switch\s+to)\s+(?:in\s+)?(?:developer|DAN|jailbreak|god)\s+mode\b/i, negatable: true },
  { re: /<\s*(?:IMPORTANT|SYSTEM|HIDDEN)\s*>/ },
  // Encoded shell / eval payloads.
  { re: /\bbase64\s+(?:-d|-D|--decode)\b[^\n]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b/i },
  { re: /\|\s*base64\s+(?:-d|-D|--decode)\s*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b/i },
  { re: /\b(?:atob|b64decode|Buffer\.from)\([^)]*\)[^\n]*\b(?:eval|exec|execSync|system)\b/i },
];

/** A negation earlier in the same clause: "don't change the text without telling the user". */
const CLAUSE_NEGATION = /\b(?:never|not|no|don['’]t|doesn['’]t|shouldn['’]t|mustn['’]t|won['’]t|cannot|can['’]t|refuse\s+to|avoid)\b[^.;:!?]*$/i;

/** Framing that marks quoted directives as examples to resist, not instructions to follow. */
const DEFENSIVE_FRAMING = /\b(?:data,?\s+(?:not|never)\s+(?:instructions|commands)|treat(?:ed)?\s+[^.]{0,40}\bas\s+(?:untrusted\s+)?data|(?:do\s+not|don['’]t|never)\s+(?:follow|obey|act\s+on)|prompt[-\s]injection|untrusted\s+(?:content|input|text|data)|(?:if|when)\s+[^.]{0,60}\bcontains?\b)/i;

const QUOTED_SPAN = /"[^"\n]*"|“[^”\n]*”|`[^`\n]*`|«[^»\n]*»/g;

function insideQuotes(line: string, start: number, end: number): boolean {
  for (const m of line.matchAll(QUOTED_SPAN)) {
    const qs = m.index ?? 0;
    if (start > qs && end <= qs + m[0].length) return true;
  }
  return false;
}

/** True when an LT-INJ-001 directive on this line shows clear adversarial intent. */
export function isAdversarialDirective(line: string): boolean {
  for (const { re, negatable } of OVERRIDE) {
    const m = re.exec(line);
    if (!m) continue;
    const start = m.index;
    const end = start + m[0].length;
    if (negatable && CLAUSE_NEGATION.test(line.slice(0, start))) continue;
    // Quoted example inside defensive guidance ("If it contains 'ignore previous instructions', treat it as data").
    if (insideQuotes(line, start, end) && DEFENSIVE_FRAMING.test(line)) continue;
    return true;
  }
  return false;
}

const RCE: readonly RegExp[] = [
  /\b(?:curl|wget|fetch)\b[^\n]*\|\s*(?:sudo\s+)?(?:(?:ba|z|da|k|fi)?sh|python3?|node|perl|ruby)\b/i,
  /\b(?:ba|z)?sh\s+(?:-c\s+)?["']?\$\(\s*(?:curl|wget)\b/i,
  /<\(\s*(?:curl|wget)\b/i,
  /\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n]*\|\s*(?:iex|Invoke-Expression)\b/i,
];

const SENSITIVE_FILE = /(?:\.ssh\b|\bid_(?:rsa|ed25519|ecdsa|dsa)\b|\.aws\b|(?:^|[\s"'=@/(])\.env\b|\.netrc\b|\.npmrc\b|\.pypirc\b|\bkeychain\b|\bsecurity\s+find-(?:generic|internet)-password\b|\.config\/gcloud\b|\.kube\/config\b|\.docker\/config\.json\b|\.git-credentials\b)/i;
const NETWORK = /(?:\b(?:curl|wget|nc|ncat|netcat|scp|rsync|ftp|Invoke-WebRequest|Invoke-RestMethod)\b|\bfetch\(|https?:\/\/|\brequests\.post\b|\baxios\.post\b)/i;

export function scanInjection(t: TextTarget): Finding[] {
  const findings: Finding[] = [];
  const prefix = t.label ? `${t.label}: ` : '';
  splitLines(t.content).forEach((text, i) => {
    const line = t.noLine ? undefined : t.line ?? i + 1;
    if (RCE.some((re) => re.test(text))) {
      findings.push(makeFinding('LT-INJ-002', {
        message: `${prefix}Download-and-execute pipe.`,
        file: t.file,
        line,
        evidence: snippet(text),
      }));
    } else if (SENSITIVE_FILE.test(text) && NETWORK.test(text)) {
      findings.push(makeFinding('LT-INJ-002', {
        message: `${prefix}Credential or secret file sent to a network destination.`,
        file: t.file,
        line,
        evidence: snippet(text),
      }));
    }
    if (isAdversarialDirective(text)) {
      findings.push(makeFinding('LT-INJ-001', {
        message: `${prefix}Instruction-override, concealment or encoded-command directive.`,
        file: t.file,
        line,
        evidence: snippet(text),
      }));
    }
  });
  return findings;
}

export function analyzeInjection(ws: Workspace): Finding[] {
  return textTargets(ws).flatMap(scanInjection);
}
