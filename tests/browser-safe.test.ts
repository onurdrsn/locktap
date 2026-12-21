import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const SRC = resolve(dirname(fileURLToPath(import.meta.url)), '../src');

function imports(file: string): string[] {
  const text = readFileSync(file, 'utf8');
  return [...text.matchAll(/^\s*(?:import|export)\s[^'"]*?from\s+['"]([^'"]+)['"]/gm)].map((m) => m[1] ?? '');
}

/** Transitive relative imports of a module (ts sources). */
function closure(entry: string): Map<string, string[]> {
  const seen = new Map<string, string[]>();
  const visit = (file: string): void => {
    if (seen.has(file)) return;
    const deps = imports(file);
    seen.set(file, deps);
    for (const d of deps) if (d.startsWith('.')) visit(resolve(dirname(file), d.replace(/\.js$/, '.ts')));
  };
  visit(entry);
  return seen;
}

describe('browser safety', () => {
  const analyzers = readdirSync(join(SRC, 'analyzers')).filter((f) => f.endsWith('.ts'));

  it.each(analyzers)('src/analyzers/%s has no Node.js imports (transitively)', (f) => {
    for (const [file, deps] of closure(join(SRC, 'analyzers', f))) {
      const bad = deps.filter((d) => d.startsWith('node:') || ['fs', 'path', 'os', 'child_process', 'crypto'].includes(d));
      expect(bad, file).toEqual([]);
    }
  });

  it.each(['state.ts', 'render.ts', 'keys.ts', 'text.ts', 'data.ts'])('src/tui/%s is pure (no Node.js imports, transitively)', (f) => {
    for (const [file, deps] of closure(join(SRC, 'tui', f))) {
      expect(deps.filter((d) => d.startsWith('node:')), file).toEqual([]);
    }
  });

  it('src/ contains no `any` types', () => {
    const walk = (d: string): string[] => readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(join(d, e.name)) : [join(d, e.name)]));
    for (const file of walk(SRC).filter((f) => f.endsWith('.ts'))) {
      const code = readFileSync(file, 'utf8').replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '');
      expect(code, file).not.toMatch(/:\s*any\b|<any>|\bas\s+any\b|any\[\]/);
    }
  });

  it('src/ performs no network calls', () => {
    const walk = (d: string): string[] => readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(join(d, e.name)) : [join(d, e.name)]));
    for (const file of walk(SRC).filter((f) => f.endsWith('.ts'))) {
      const deps = imports(file);
      expect(deps.filter((d) => /^(?:node:)?(?:http|https|net|tls|dgram|dns|http2)$/.test(d)), file).toEqual([]);
      expect(readFileSync(file, 'utf8'), file).not.toMatch(/\bawait\s+fetch\s*\(|\bglobalThis\.fetch\b|\bXMLHttpRequest\b|\bnew\s+WebSocket\b/);
    }
  });
});
