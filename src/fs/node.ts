import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { MAX_FILE_BYTES, type DirEntry, type ReadonlyFs } from './types.js';

export const nodeFs: ReadonlyFs = {
  readText(path: string): string | undefined {
    try {
      const st = statSync(path);
      if (!st.isFile() || st.size > MAX_FILE_BYTES) return undefined;
      return readFileSync(path, 'utf8');
    } catch {
      return undefined;
    }
  },
  list(path: string): DirEntry[] {
    try {
      return readdirSync(path, { withFileTypes: true }).map((d) => {
        let kind: DirEntry['kind'] = d.isFile() ? 'file' : d.isDirectory() ? 'dir' : 'other';
        if (d.isSymbolicLink()) {
          try {
            const st = statSync(join(path, d.name));
            kind = st.isFile() ? 'file' : st.isDirectory() ? 'dir' : 'other';
          } catch {
            kind = 'other';
          }
        }
        return { name: d.name, kind };
      });
    } catch {
      return [];
    }
  },
};
