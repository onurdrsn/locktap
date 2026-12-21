/**
 * Terminal text measurement. Pure: no Node.js imports.
 */

function charWidth(cp: number): number {
  if (cp === 0) return 0;
  if (cp < 32 || (cp >= 0x7f && cp < 0xa0)) return 0;
  // Combining marks and zero-width characters.
  if ((cp >= 0x0300 && cp <= 0x036f) || (cp >= 0x200b && cp <= 0x200f) || (cp >= 0xfe00 && cp <= 0xfe0f)) return 0;
  // East Asian wide / fullwidth and emoji.
  if (
    (cp >= 0x1100 && cp <= 0x115f) || (cp >= 0x2e80 && cp <= 0xa4cf) || (cp >= 0xac00 && cp <= 0xd7a3) ||
    (cp >= 0xf900 && cp <= 0xfaff) || (cp >= 0xfe30 && cp <= 0xfe4f) || (cp >= 0xff00 && cp <= 0xff60) ||
    (cp >= 0xffe0 && cp <= 0xffe6) || (cp >= 0x1f300 && cp <= 0x1faff) || (cp >= 0x20000 && cp <= 0x3fffd)
  ) return 2;
  return 1;
}

/** Display width of plain text (no ANSI escapes). */
export function displayWidth(text: string): number {
  let w = 0;
  for (const ch of text) w += charWidth(ch.codePointAt(0) ?? 0);
  return w;
}

/** Truncate plain text to at most `width` columns, adding `…` when cut. */
export function truncate(text: string, width: number): string {
  if (width <= 0) return '';
  if (displayWidth(text) <= width) return text;
  let out = '';
  let w = 0;
  for (const ch of text) {
    const cw = charWidth(ch.codePointAt(0) ?? 0);
    if (w + cw > width - 1) break;
    out += ch;
    w += cw;
  }
  return `${out}…`;
}

/** Truncate from the left (keeps the informative tail of paths): `…/scripts/sync.sh:2`. */
export function truncateStart(text: string, width: number): string {
  if (width <= 0) return '';
  if (displayWidth(text) <= width) return text;
  const chars = [...text];
  let out = '';
  let w = 0;
  for (let i = chars.length - 1; i >= 0; i--) {
    const ch = chars[i] ?? '';
    const cw = charWidth(ch.codePointAt(0) ?? 0);
    if (w + cw > width - 1) break;
    out = ch + out;
    w += cw;
  }
  return `…${out}`;
}

/** Truncate then right-pad with spaces to exactly `width` columns. */
export function fit(text: string, width: number, fromStart = false): string {
  const t = fromStart ? truncateStart(text, width) : truncate(text, width);
  return t + ' '.repeat(Math.max(0, width - displayWidth(t)));
}

/** Word-wrap plain text to `width` columns (hard-breaking long words). */
export function wrap(text: string, width: number): string[] {
  if (width <= 0) return [];
  const lines: string[] = [];
  for (const para of text.split('\n')) {
    let line = '';
    for (const word of para.split(/\s+/).filter(Boolean)) {
      let w = word;
      while (displayWidth(w) > width) {
        if (line) { lines.push(line); line = ''; }
        const head = truncate(w, width + 1).replace(/…$/, '');
        const piece = head.length > 0 ? head : w.slice(0, 1);
        lines.push(piece);
        w = w.slice(piece.length);
      }
      if (!w) continue;
      const candidate = line ? `${line} ${w}` : w;
      if (displayWidth(candidate) <= width) line = candidate;
      else { lines.push(line); line = w; }
    }
    lines.push(line);
  }
  return lines;
}
