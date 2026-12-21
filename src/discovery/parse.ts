/**
 * Tolerant JSON(C) parsing and line lookup helpers.
 */

/** Strip // and /* *\/ comments and trailing commas outside of strings. */
export function stripJsonc(raw: string): string {
  let out = '';
  let inString = false;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i] ?? '';
    const next = raw[i + 1] ?? '';
    if (inString) {
      out += ch;
      if (ch === '\\') { out += next; i++; } else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') { inString = true; out += ch; continue; }
    if (ch === '/' && next === '/') {
      while (i < raw.length && raw[i] !== '\n') i++;
      out += '\n';
      continue;
    }
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < raw.length && !(raw[i] === '*' && raw[i + 1] === '/')) {
        if (raw[i] === '\n') out += '\n';
        i++;
      }
      i++;
      continue;
    }
    out += ch;
  }
  return out.replace(/,(\s*[}\]])/g, '$1');
}

/** Parse JSON or JSONC; never throws. */
export function parseJsonLoose(raw: string): unknown {
  const text = raw.replace(/^\uFEFF/, '');
  try {
    return JSON.parse(text);
  } catch {
    try {
      return JSON.parse(stripJsonc(text));
    } catch {
      return undefined;
    }
  }
}

/** 1-based line of the first `"key":` occurrence at or after `from`. */
export function findKeyLine(raw: string, key: string, from = 0): number | undefined {
  const needle = JSON.stringify(key);
  let idx = raw.indexOf(needle, from);
  while (idx !== -1) {
    const after = raw.slice(idx + needle.length).match(/^\s*:/);
    if (after) return lineAt(raw, idx);
    idx = raw.indexOf(needle, idx + 1);
  }
  return undefined;
}

/** 1-based line of the first occurrence of a JSON-encoded string value. */
export function findStringLine(raw: string, value: string): number | undefined {
  const needle = JSON.stringify(value).slice(1, -1);
  const idx = raw.indexOf(needle);
  return idx === -1 ? undefined : lineAt(raw, idx);
}

export function lineAt(raw: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index; i++) if (raw.charCodeAt(i) === 10) line++;
  return line;
}
