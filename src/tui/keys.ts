/**
 * Raw terminal input -> Key events. Pure: no Node.js imports.
 */
import type { Key } from './state.js';

const SEQUENCES: ReadonlyArray<[string, Key['type']]> = [
  ['\u001b[A', 'up'], ['\u001bOA', 'up'],
  ['\u001b[B', 'down'], ['\u001bOB', 'down'],
  ['\u001b[5~', 'pageup'], ['\u001b[6~', 'pagedown'],
  ['\u001b[H', 'home'], ['\u001bOH', 'home'], ['\u001b[1~', 'home'], ['\u001b[7~', 'home'],
  ['\u001b[F', 'end'], ['\u001bOF', 'end'], ['\u001b[4~', 'end'], ['\u001b[8~', 'end'],
  ['\u001b[Z', 'shift-tab'],
  ['\u001b[C', 'right'], ['\u001bOC', 'right'],
  ['\u001b[D', 'left'], ['\u001bOD', 'left'],
];

export function parseKeys(input: string): Key[] {
  const keys: Key[] = [];
  let i = 0;
  while (i < input.length) {
    const ch = input[i] ?? '';
    if (ch === '\u001b') {
      const seq = SEQUENCES.find(([s]) => input.startsWith(s, i));
      if (seq) {
        keys.push({ type: seq[1] } as Key);
        i += seq[0].length;
        continue;
      }
      const csi = /^\u001b(?:\[[0-9;?]*[ -/]*[@-~]|O.)/.exec(input.slice(i));
      if (csi) { i += csi[0].length; continue; } // unknown sequence (F-keys, modified arrows): ignore
      keys.push({ type: 'escape' });
      i += 1;
      continue;
    }
    i += ch.length;
    switch (ch) {
      case '\u0003': keys.push({ type: 'ctrl-c' }); break;
      case '\t': keys.push({ type: 'tab' }); break;
      case '\r': case '\n': keys.push({ type: 'enter' }); break;
      case '\u007f': case '\b': keys.push({ type: 'backspace' }); break;
      case '\u0015': keys.push({ type: 'ctrl-u' }); break;
      case '\u0013': keys.push({ type: 'ctrl-s' }); break;
      default: {
        const cp = ch.codePointAt(0) ?? 0;
        if (cp >= 0x20) {
          // Keep surrogate pairs together.
          const full = String.fromCodePoint(input.codePointAt(i - 1) ?? cp);
          if (full.length === 2) i += 1;
          keys.push({ type: 'char', ch: full });
        }
      }
    }
  }
  return keys;
}
