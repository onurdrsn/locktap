/**
 * Pure ANSI frame renderer: (data, state, width, height, color) -> string.
 * Returns exactly `height` lines, none wider than `width` columns. No Node.js imports.
 */
import type { Severity } from '../types.js';
import { computeLayout, selectedRow, tabCounts, visibleRows, type Column, type TuiData, type TuiState } from './state.js';
import { displayWidth, fit, truncate, wrap } from './text.js';

type Style = 'bold' | 'dim' | 'inverse' | 'red' | 'yellow' | 'blue' | 'green' | 'cyan' | 'gray' | 'bgRed';

const SGR: Readonly<Record<Style, [number, number]>> = {
  bold: [1, 22], dim: [2, 22], inverse: [7, 27], red: [31, 39], yellow: [33, 39], blue: [34, 39],
  green: [32, 39], cyan: [36, 39], gray: [90, 39], bgRed: [41, 49],
};

const SEV_STYLE: Readonly<Record<Severity, Style>> = { critical: 'red', high: 'red', medium: 'yellow', low: 'blue', info: 'gray' };

export const FOOTER_HELP = 'Type to search · Tab / ←→ switch tab · ↑/↓ move · Ctrl+S severity · Esc clear/quit';
/** Variants for narrower terminals, so key hints are abbreviated rather than cut off. */
export const FOOTER_VARIANTS: readonly string[] = [
  FOOTER_HELP,
  'Type to search · Tab / ←→ switch tab · ↑/↓ move · ^S severity · Esc clear/quit',
  'Search: type · Tab / ←→ switch tab · ↑/↓ move · ^S severity · Esc quit',
];

export function footerFor(width: number): string {
  return FOOTER_VARIANTS.find((f) => displayWidth(f) <= width) ?? truncate(FOOTER_VARIANTS[FOOTER_VARIANTS.length - 1] ?? '', width);
}

function paint(color: boolean, s: string, ...styles: Style[]): string {
  if (!color || styles.length === 0 || s === '') return s;
  return styles.reduce((acc, st) => `\u001b[${SGR[st][0]}m${acc}\u001b[${SGR[st][1]}m`, s);
}

/** Resolve column widths for the available space (marker + 2-space gaps excluded). */
export function columnWidths(columns: readonly Column[], width: number): number[] {
  const avail = Math.max(columns.length, width - 2 - 2 * (columns.length - 1));
  const fixed = columns.reduce((n, c) => n + (c.width ?? 0), 0);
  const flex = columns.filter((c) => c.width === undefined);
  let remaining = Math.max(0, avail - fixed);
  const out = columns.map((c) => c.width ?? 0);
  // Distribute by weight, honoring max; leftovers go to uncapped columns.
  let pending = flex.map((c) => columns.indexOf(c));
  for (let pass = 0; pass < 3 && pending.length > 0 && remaining > 0; pass++) {
    const totalWeight = pending.reduce((n, i) => n + (columns[i]?.weight ?? 1), 0);
    const share = remaining;
    const next: number[] = [];
    for (const i of pending) {
      const c = columns[i];
      if (!c) continue;
      const want = Math.floor((share * (c.weight ?? 1)) / totalWeight);
      const capped = c.max !== undefined ? Math.min(c.max - (out[i] ?? 0), want) : want;
      out[i] = (out[i] ?? 0) + capped;
      remaining -= capped;
      if (c.max === undefined || (out[i] ?? 0) < c.max) next.push(i);
    }
    pending = next;
  }
  if (remaining > 0 && pending.length > 0) {
    const last = pending[pending.length - 1] ?? 0;
    out[last] = (out[last] ?? 0) + remaining;
  }
  return out.map((w) => Math.max(1, w));
}

function rightAlign(left: string, leftPlainWidth: number, right: string, rightPlainWidth: number, width: number): string {
  const gap = width - leftPlainWidth - rightPlainWidth;
  return gap >= 1 ? `${left}${' '.repeat(gap)}${right}` : left;
}

export function renderFrame(data: TuiData, state: TuiState, width: number, height: number, color: boolean): string {
  const w = Math.max(1, Math.floor(width));
  const h = Math.max(1, Math.floor(height));
  const layout = computeLayout(w, h);
  const lines: string[] = [];

  if (layout.tooSmall) {
    lines.push(truncate(`locktap ${data.version}`, w), truncate('Terminal too small (min 40x12).', w), truncate('Esc/Ctrl+C to quit.', w));
    while (lines.length < h) lines.push('');
    return lines.slice(0, h).join('\n');
  }

  // 1. Header.
  lines.push(paint(color, truncate(`locktap ${data.version} · ${data.command} · ${data.root} · scope ${data.scopes}`, w), 'bold'));
  const scoreStyle: Style = data.score >= 80 ? 'green' : data.score >= 50 ? 'yellow' : 'red';
  const barLen = Math.max(5, Math.min(20, Math.floor(w / 8)));
  const filled = Math.round((data.score / 100) * barLen);
  const scoreText = `Score ${data.score}/100 `;
  const bar = `${'█'.repeat(filled)}${'░'.repeat(barLen - filled)}`;
  const sevParts = (['critical', 'high', 'medium', 'low'] as const).map((s) => ({ text: `${data.counts[s]} ${s}`, style: data.counts[s] > 0 ? SEV_STYLE[s] : 'gray' as Style }));
  if (data.suppressed.length > 0) sevParts.push({ text: `${data.suppressed.length} suppressed`, style: 'gray' });
  let plain = `${scoreText}${bar}`;
  let line2 = paint(color, scoreText, scoreStyle) + paint(color, bar, scoreStyle);
  for (const p of sevParts) {
    if (displayWidth(`${plain} · ${p.text}`) > w) break;
    plain += ` · ${p.text}`;
    line2 += ` · ${paint(color, p.text, p.style)}`;
  }
  lines.push(displayWidth(plain) <= w ? line2 : truncate(plain, w));

  // 2. Tab bar.
  const counts = tabCounts(data, state);
  let tabPlain = '';
  let tabLine = '';
  data.tabs.forEach((t, i) => {
    const c = counts[i] ?? { visible: 0, total: 0 };
    const label = `${t.title} (${c.visible === c.total ? c.total : `${c.visible}/${c.total}`})`;
    const active = i === state.tab;
    const cell = color ? ` ${label} ` : active ? `[${label}]` : ` ${label} `;
    const sep = i === 0 ? '' : color ? '│' : '|';
    if (displayWidth(tabPlain + sep + cell) > w) return;
    tabPlain += sep + cell;
    tabLine += (sep ? paint(color, sep, 'gray') : '') + (active ? paint(color, cell, 'inverse', 'bold') : paint(color, cell, 'dim'));
  });
  lines.push(tabLine);

  // 3. Search bar with severity pill.
  const activeTab = data.tabs[state.tab];
  const pill = activeTab?.id === 'findings' ? `Severity: ${state.severity === 'all' ? 'All' : state.severity[0]?.toUpperCase() + state.severity.slice(1)}` : '';
  const pillPlain = pill ? `[ ${pill} ]` : '';
  const prompt = 'Search › ';
  const maxQuery = Math.max(1, w - displayWidth(prompt) - (pillPlain ? displayWidth(pillPlain) + 2 : 0) - 1);
  const shownQuery = displayWidth(state.query) > maxQuery ? `…${[...state.query].slice(-(maxQuery - 1)).join('')}` : state.query;
  const queryPart = state.query ? `${shownQuery}▏` : '';
  const placeholder = state.query ? '' : truncate('type to filter…', maxQuery);
  const leftPlain = `${prompt}${queryPart}${placeholder}`;
  const left = paint(color, prompt, 'cyan') + queryPart + paint(color, placeholder, 'dim');
  const pillStyled = pillPlain ? paint(color, pillPlain, state.severity === 'all' ? 'dim' : SEV_STYLE[state.severity], 'bold') : '';
  lines.push(pillPlain ? rightAlign(left, displayWidth(leftPlain), pillStyled, displayWidth(pillPlain), w) : left);

  lines.push(paint(color, '─'.repeat(w), 'gray'));

  // 4. Table.
  const rows = visibleRows(data, state);
  const columns = activeTab?.columns ?? [];
  const widths = columnWidths(columns, w);
  const header = `  ${columns.map((c, i) => fit(c.title, widths[i] ?? 1)).join('  ')}`;
  lines.push(paint(color, truncate(header, w), 'bold', 'dim'));

  const cursor = state.cursor[state.tab] ?? 0;
  const scroll = state.scroll[state.tab] ?? 0;
  for (let r = 0; r < layout.tableRows; r++) {
    const row = rows[scroll + r];
    if (!row) {
      lines.push(r === 0 && rows.length === 0 ? paint(color, truncate(state.query || state.severity !== 'all' ? '  No matches.' : '  Nothing here.', w), 'dim') : '');
      continue;
    }
    const selected = scroll + r === cursor;
    const cellsPlain = columns.map((c, i) => fit(row.cells[i] ?? '', widths[i] ?? 1, c.path === true));
    const marker = selected ? '› ' : '  ';
    if (selected) {
      const body = truncate(`${marker}${cellsPlain.join('  ')}`, w);
      lines.push(color ? paint(color, fit(body, w), 'inverse') : body);
    } else {
      const cells = cellsPlain.map((cell, i) => (columns[i]?.severityColor && row.severity ? paint(color, cell, SEV_STYLE[row.severity], row.severity === 'critical' ? 'bold' : 'dim') : cell));
      // Width-safe: each cell is fitted, so the total equals the plain header width.
      const plainLine = `${marker}${cellsPlain.join('  ')}`;
      lines.push(displayWidth(plainLine) <= w ? `${marker}${cells.join('  ')}` : truncate(plainLine, w));
    }
  }

  // 5. Rule with scroll indicator.
  const indicator = rows.length > layout.tableRows
    ? ` ${scroll + 1}-${Math.min(rows.length, scroll + layout.tableRows)} of ${rows.length} `
    : rows.length > 0 ? ` ${rows.length} of ${rows.length} ` : '';
  const ruleLen = Math.max(0, w - displayWidth(indicator) - 2);
  lines.push(paint(color, truncate(`${'─'.repeat(ruleLen)}${indicator}──`, w), 'gray'));

  // 6. Detail panel.
  const sel = selectedRow(data, state);
  const detail: string[] = [];
  const labelW = 10;
  for (const d of sel?.detail ?? []) {
    const wrapped = wrap(d.text, Math.max(10, w - labelW));
    wrapped.forEach((t, i) => {
      const label = i === 0 && d.label ? fit(d.label, labelW) : ' '.repeat(labelW);
      const text = truncate(t, w - labelW);
      detail.push(paint(color, label, 'dim') + (d.severity && i === 0 ? paint(color, text, SEV_STYLE[d.severity]) : text));
    });
  }
  if (!sel) detail.push(paint(color, truncate('Select a row to see details.', w), 'dim'));
  if (detail.length > layout.detailRows) {
    detail.length = layout.detailRows;
    detail[layout.detailRows - 1] = paint(color, truncate('  … more (enlarge the terminal to see everything)', w), 'dim');
  }
  while (detail.length < layout.detailRows) detail.push('');
  lines.push(...detail);

  // 7. Footer.
  lines.push(paint(color, footerFor(w), 'dim'));

  return lines.slice(0, h).join('\n');
}
