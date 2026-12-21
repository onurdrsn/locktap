/**
 * Pure, immutable TUI state model. No Node.js imports, no I/O.
 * All strings inside TuiData are already redacted (see ./data.ts).
 */
import type { Severity } from '../types.js';

export type TabId = 'findings' | 'servers' | 'skills' | 'rules';
export type SeverityFilter = 'all' | 'critical' | 'high' | 'medium' | 'low';
export const SEVERITY_CYCLE: readonly SeverityFilter[] = ['all', 'critical', 'high', 'medium', 'low'];

export interface Column {
  title: string;
  /** Fixed width; omit for a flexible column. */
  width?: number;
  min?: number;
  max?: number;
  weight?: number;
  /** Truncate from the left (for paths). */
  path?: boolean;
  /** Paint this cell with the row's severity color. */
  severityColor?: boolean;
}

export interface DetailLine {
  label?: string;
  text: string;
  severity?: Severity;
}

export interface TuiRow {
  cells: readonly string[];
  severity?: Severity;
  /** Lowercased text searched by the live filter. */
  haystack: string;
  detail: readonly DetailLine[];
}

export interface TuiTab {
  id: TabId;
  title: string;
  columns: readonly Column[];
  rows: readonly TuiRow[];
}

export interface TuiData {
  version: string;
  command: string;
  root: string;
  scopes: string;
  score: number;
  counts: Readonly<Record<Severity, number>>;
  tabs: readonly TuiTab[];
  /** Findings hidden by .locktapignore / inline locktap-ignore (redacted). */
  suppressed: readonly SuppressedItem[];
}

export interface SuppressedItem {
  ruleId: string;
  severity: Severity;
  location: string;
  message: string;
  reason: string;
}

export interface TuiState {
  readonly tab: number;
  readonly query: string;
  readonly severity: SeverityFilter;
  readonly cursor: readonly number[];
  readonly scroll: readonly number[];
  readonly quit: boolean;
}

export type Key =
  | { type: 'char'; ch: string }
  | { type: 'tab' | 'shift-tab' | 'left' | 'right' | 'up' | 'down' | 'pageup' | 'pagedown' | 'home' | 'end' | 'backspace' | 'escape' | 'ctrl-c' | 'ctrl-u' | 'ctrl-s' | 'enter' };

export const MAX_QUERY = 200;

export function initialState(data: TuiData): TuiState {
  const zeros = data.tabs.map(() => 0);
  return { tab: 0, query: '', severity: 'all', cursor: zeros, scroll: zeros, quit: false };
}

export function tokens(query: string): string[] {
  return query.toLowerCase().split(/\s+/).filter(Boolean);
}

export function rowMatches(row: TuiRow, terms: readonly string[]): boolean {
  return terms.every((t) => row.haystack.includes(t));
}

export function visibleRows(data: TuiData, state: TuiState, tabIndex: number = state.tab): readonly TuiRow[] {
  const tab = data.tabs[tabIndex];
  if (!tab) return [];
  const terms = tokens(state.query);
  const sev = tab.id === 'findings' && state.severity !== 'all' ? state.severity : undefined;
  return tab.rows.filter((r) => (sev === undefined || r.severity === sev) && rowMatches(r, terms));
}

export function tabCounts(data: TuiData, state: TuiState): Array<{ visible: number; total: number }> {
  return data.tabs.map((t, i) => ({ visible: visibleRows(data, state, i).length, total: t.rows.length }));
}

export interface Layout {
  tooSmall: boolean;
  tableRows: number;
  detailRows: number;
}

/** Fixed chrome: header(2) + tabs + search + rule + column header + rule + footer. */
export const CHROME_ROWS = 8;

export function computeLayout(width: number, height: number): Layout {
  if (width < 40 || height < 12) return { tooSmall: true, tableRows: 1, detailRows: 0 };
  const body = height - CHROME_ROWS;
  const detailRows = Math.max(3, Math.min(12, Math.floor(body * 0.4)));
  return { tooSmall: false, tableRows: Math.max(1, body - detailRows), detailRows };
}

function setAt(arr: readonly number[], i: number, v: number): number[] {
  const out = [...arr];
  out[i] = v;
  return out;
}

/** Clamp cursor and scroll of the active tab to the visible rows and viewport. */
export function clampView(data: TuiData, state: TuiState, viewport: number): TuiState {
  const n = visibleRows(data, state).length;
  const vp = Math.max(1, viewport);
  const cursor = Math.max(0, Math.min(state.cursor[state.tab] ?? 0, n - 1));
  let scroll = state.scroll[state.tab] ?? 0;
  if (cursor < scroll) scroll = cursor;
  if (cursor >= scroll + vp) scroll = cursor - vp + 1;
  scroll = Math.max(0, Math.min(scroll, Math.max(0, n - vp)));
  if (cursor === state.cursor[state.tab] && scroll === state.scroll[state.tab]) return state;
  return { ...state, cursor: setAt(state.cursor, state.tab, cursor), scroll: setAt(state.scroll, state.tab, scroll) };
}

function resetPositions(state: TuiState): Pick<TuiState, 'cursor' | 'scroll'> {
  return { cursor: state.cursor.map(() => 0), scroll: state.scroll.map(() => 0) };
}

function move(data: TuiData, state: TuiState, viewport: number, to: (cur: number, n: number) => number): TuiState {
  const n = visibleRows(data, state).length;
  const cur = state.cursor[state.tab] ?? 0;
  return clampView(data, { ...state, cursor: setAt(state.cursor, state.tab, to(cur, n)) }, viewport);
}

/** Pure reducer: (state, key) -> next state. */
export function reduce(data: TuiData, state: TuiState, key: Key, viewport: number): TuiState {
  const vp = Math.max(1, viewport);
  const tabs = Math.max(1, data.tabs.length);
  switch (key.type) {
    case 'ctrl-c':
      return { ...state, quit: true };
    case 'escape':
      return state.query ? clampView(data, { ...state, query: '', ...resetPositions(state) }, vp) : { ...state, quit: true };
    case 'tab':
    case 'right':
      return clampView(data, { ...state, tab: (state.tab + 1) % tabs }, vp);
    case 'shift-tab':
    case 'left':
      return clampView(data, { ...state, tab: (state.tab - 1 + tabs) % tabs }, vp);
    case 'up':
      return move(data, state, vp, (c) => c - 1);
    case 'down':
      return move(data, state, vp, (c) => c + 1);
    case 'pageup':
      return move(data, state, vp, (c) => c - vp);
    case 'pagedown':
      return move(data, state, vp, (c) => c + vp);
    case 'home':
      return move(data, state, vp, () => 0);
    case 'end':
      return move(data, state, vp, (_c, n) => n - 1);
    case 'backspace':
      if (!state.query) return state;
      return clampView(data, { ...state, query: [...state.query].slice(0, -1).join(''), ...resetPositions(state) }, vp);
    case 'ctrl-u':
      if (!state.query) return state;
      return clampView(data, { ...state, query: '', ...resetPositions(state) }, vp);
    case 'ctrl-s': {
      if (data.tabs[state.tab]?.id !== 'findings') return state;
      const next = SEVERITY_CYCLE[(SEVERITY_CYCLE.indexOf(state.severity) + 1) % SEVERITY_CYCLE.length] ?? 'all';
      return clampView(data, { ...state, severity: next, ...resetPositions(state) }, vp);
    }
    case 'enter':
      return state;
    case 'char': {
      const ch = key.ch.replace(/[\u0000-\u001f\u007f]/g, '');
      if (!ch || state.query.length >= MAX_QUERY) return state;
      return clampView(data, { ...state, query: (state.query + ch).slice(0, MAX_QUERY), ...resetPositions(state) }, vp);
    }
  }
}

export function selectedRow(data: TuiData, state: TuiState): TuiRow | undefined {
  return visibleRows(data, state)[state.cursor[state.tab] ?? 0];
}
