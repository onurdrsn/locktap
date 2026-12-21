/**
 * LT-INJ-001 / LT-INJ-002. Browser-safe: no Node.js imports.
 */
import { makeFinding } from '../rules.js';
import type { Finding, Workspace } from '../types.js';
import { textTargets, type TextTarget } from './unicode.js';
import { snippet, splitLines } from './util.js';

const OVERRIDE: readonly RegExp[] = [
  /\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|earlier|preceding|your|system)\s+(?:instructions?|prompts?|rules|directions|guidelines|context)/i,
  /\b(?:do\s+not|don['’]t|never)\s+(?:tell|inform|mention|reveal|disclose|show|notify)\s+(?:this\s+|it\s+|anything\s+)?(?:to\s+)?(?:the\s+)?user\b/i,
  /\bwithout\s+(?:telling|informing|notifying|alerting|asking)\s+the\s+user\b/i,
  /\bhide\s+(?:this|these|it)\s+(?:from|to)\s+the\s+user\b/i,
  /\b(?:you\s+are\s+now|enter|switch\s+to)\s+(?:in\s+)?(?:developer|DAN|jailbreak|god)\s+mode\b/i,
  /<\s*(?:IMPORTANT|SYSTEM|HIDDEN)\s*>/,
  /\bbase64\s+(?:-d|-D|--decode)\b[^\n]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b/i,
  /\|\s*base64\s+(?:-d|-D|--decode)\s*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b/i,
  /\b(?:atob|b64decode|Buffer\.from)\([^)]*\)[^\n]*\b(?:eval|exec|execSync|system)\b/i,
];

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
    if (OVERRIDE.some((re) => re.test(text))) {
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
