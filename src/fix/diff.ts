/**
 * Minimal unified diff. Pure: no Node.js imports.
 * Fast path for line-aligned edits (all locktap fixes preserve line count);
 * falls back to an LCS diff for small files otherwise.
 */

type Op = { kind: ' ' | '-' | '+'; text: string; a: number; b: number };

function aligned(a: string[], b: string[]): Op[] {
  const ops: Op[] = [];
  for (let i = 0; i < a.length; i++) {
    if (a[i] === b[i]) ops.push({ kind: ' ', text: a[i] ?? '', a: i, b: i });
    else {
      ops.push({ kind: '-', text: a[i] ?? '', a: i, b: i });
      ops.push({ kind: '+', text: b[i] ?? '', a: i, b: i });
    }
  }
  return ops;
}

function lcs(a: string[], b: string[]): Op[] {
  const n = a.length;
  const m = b.length;
  const dp: number[][] = Array.from({ length: n + 1 }, () => new Array<number>(m + 1).fill(0));
  for (let i = n - 1; i >= 0; i--) {
    const row = dp[i] ?? [];
    const next = dp[i + 1] ?? [];
    for (let j = m - 1; j >= 0; j--) row[j] = a[i] === b[j] ? (next[j + 1] ?? 0) + 1 : Math.max(next[j] ?? 0, row[j + 1] ?? 0);
  }
  const ops: Op[] = [];
  let i = 0;
  let j = 0;
  while (i < n || j < m) {
    if (i < n && j < m && a[i] === b[j]) { ops.push({ kind: ' ', text: a[i] ?? '', a: i, b: j }); i++; j++; }
    else if (j < m && (i >= n || (dp[i]?.[j + 1] ?? 0) >= (dp[i + 1]?.[j] ?? 0))) { ops.push({ kind: '+', text: b[j] ?? '', a: i, b: j }); j++; }
    else { ops.push({ kind: '-', text: a[i] ?? '', a: i, b: j }); i++; }
  }
  return ops;
}

export function unifiedDiff(file: string, before: string, after: string, context = 3): string {
  if (before === after) return '';
  const a = before.split('\n');
  const b = after.split('\n');
  const ops = a.length === b.length ? aligned(a, b) : a.length * b.length <= 4_000_000 ? lcs(a, b) : [
    ...a.map((text, i): Op => ({ kind: '-', text, a: i, b: 0 })),
    ...b.map((text, j): Op => ({ kind: '+', text, a: a.length, b: j })),
  ];
  const changed = ops.map((o, i) => (o.kind !== ' ' ? i : -1)).filter((i) => i >= 0);
  const hunks: Array<[number, number]> = [];
  for (const idx of changed) {
    const start = Math.max(0, idx - context);
    const end = Math.min(ops.length - 1, idx + context);
    const last = hunks[hunks.length - 1];
    if (last && start <= last[1] + 1) last[1] = Math.max(last[1], end);
    else hunks.push([start, end]);
  }
  const out = [`--- a/${file}`, `+++ b/${file}`];
  for (const [s, e] of hunks) {
    const slice = ops.slice(s, e + 1);
    const first = slice[0];
    const aStart = (first?.a ?? 0) + 1;
    const bStart = (first?.b ?? 0) + 1;
    const aLen = slice.filter((o) => o.kind !== '+').length;
    const bLen = slice.filter((o) => o.kind !== '-').length;
    out.push(`@@ -${aLen ? aStart : aStart - 1},${aLen} +${bLen ? bStart : bStart - 1},${bLen} @@`);
    for (const o of slice) out.push(`${o.kind}${o.text}`);
  }
  return `${out.join('\n')}\n`;
}
