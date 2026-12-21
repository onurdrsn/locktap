export type EntryKind = 'file' | 'dir' | 'other';

export interface DirEntry {
  name: string;
  kind: EntryKind;
}

/** Minimal read-only filesystem used by discovery (real disk or in-memory demo). */
export interface ReadonlyFs {
  /** UTF-8 contents, or undefined if missing, unreadable, not a file or too large. */
  readText(path: string): string | undefined;
  /** Directory entries, or [] if missing/unreadable. Symlinks resolve to their target kind. */
  list(path: string): DirEntry[];
}

export const MAX_FILE_BYTES = 1024 * 1024;
