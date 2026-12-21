import { MAX_FILE_BYTES, type DirEntry, type ReadonlyFs } from './types.js';

function norm(p: string): string {
  return p.replace(/\\/g, '/').replace(/\/+/g, '/').replace(/\/$/, '') || '/';
}

/** In-memory filesystem keyed by absolute POSIX paths. Used by `demo` and tests. */
export function memoryFs(files: Record<string, string>): ReadonlyFs {
  const map = new Map<string, string>();
  for (const [k, v] of Object.entries(files)) map.set(norm(k), v);
  return {
    readText(path: string): string | undefined {
      const v = map.get(norm(path));
      return v !== undefined && v.length <= MAX_FILE_BYTES ? v : undefined;
    },
    list(path: string): DirEntry[] {
      const dir = norm(path);
      const prefix = dir === '/' ? '/' : `${dir}/`;
      const out = new Map<string, DirEntry['kind']>();
      for (const key of map.keys()) {
        if (!key.startsWith(prefix)) continue;
        const rest = key.slice(prefix.length);
        const slash = rest.indexOf('/');
        if (slash === -1) out.set(rest, 'file');
        else out.set(rest.slice(0, slash), 'dir');
      }
      return [...out].map(([name, kind]) => ({ name, kind }));
    },
  };
}
