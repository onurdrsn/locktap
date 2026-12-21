/**
 * Self-contained, offline, single-file HTML report.
 *
 * Security model:
 * - Strict CSP: no network (default-src 'none'), only inline style/script.
 * - All dynamic data arrives already redacted (TuiData is built through the
 *   Redactor) and is run through `redact` once more before serialization.
 * - Data is embedded in a non-executable <script type="application/json"> with
 *   `<`, `>`, `&`, U+2028 and U+2029 escaped, so hostile content can never close
 *   the tag. The client script renders exclusively via textContent.
 * - Server-rendered fragments are HTML-escaped.
 */
import type { TuiData } from '../tui/state.js';

export const HTML_CSP = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;";

export interface HtmlOptions {
  notes: readonly string[];
  /** Final redaction pass applied to every serialized string. */
  redact: (s: string) => string;
}

export function escapeHtml(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] ?? c);
}

/** JSON safe to embed inside a <script> element. */
export function escapeJsonForHtml(json: string): string {
  return json
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

const SEVS = ['critical', 'high', 'medium', 'low'] as const;

const STYLE = `
:root{--bg:#0d1117;--panel:#161b22;--panel2:#1c2330;--border:#30363d;--text:#e6edf3;--muted:#8b949e;--accent:#58a6ff;
--critical:#ff5c5c;--high:#ff8f40;--medium:#e3b341;--low:#58a6ff;--info:#8b949e;--ok:#3fb950;
--mono:ui-monospace,SFMono-Regular,"SF Mono",Menlo,Consolas,"Liberation Mono",monospace;--sans:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
*{box-sizing:border-box}html,body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 var(--sans)}
a{color:var(--accent)}code,.mono{font-family:var(--mono)}
.wrap{max-width:1200px;margin:0 auto;padding:24px}
header{display:flex;align-items:baseline;gap:12px;flex-wrap:wrap;margin-bottom:20px}
.brand{font:700 22px var(--mono);letter-spacing:-.5px}.brand span{color:var(--accent)}
.meta{color:var(--muted);font:12px var(--mono);word-break:break-all}
.summary{display:grid;grid-template-columns:180px 1fr;gap:16px;margin-bottom:20px}
@media (max-width:720px){.summary{grid-template-columns:1fr}}
.gauge{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:16px;display:flex;flex-direction:column;align-items:center;gap:8px}
.ring{--c:var(--ok);width:120px;height:120px;border-radius:50%;display:grid;place-items:center;
background:conic-gradient(var(--c) calc(var(--score)*1%),var(--panel2) 0)}
.ring>div{width:94px;height:94px;border-radius:50%;background:var(--panel);display:grid;place-items:center;font:700 28px var(--mono)}
.ring small{display:block;font-size:11px;color:var(--muted);font-weight:400;text-align:center}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:12px;padding:12px 14px}
.card b{display:block;font:700 24px var(--mono)}.card span{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.06em}
.card.critical b{color:var(--critical)}.card.high b{color:var(--high)}.card.medium b{color:var(--medium)}.card.low b{color:var(--low)}
.notes{color:var(--muted);font-size:12px;margin:0 0 16px;padding-left:18px}
nav{display:flex;gap:4px;border-bottom:1px solid var(--border);margin-bottom:12px;flex-wrap:wrap}
nav button{background:none;border:0;border-bottom:2px solid transparent;color:var(--muted);padding:8px 14px;font:600 13px var(--sans);cursor:pointer}
nav button[aria-selected=true]{color:var(--text);border-bottom-color:var(--accent)}
nav button .n{font:12px var(--mono);color:var(--muted);margin-left:6px}
.toolbar{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:12px}
.toolbar input{flex:1;min-width:220px;background:var(--panel);border:1px solid var(--border);border-radius:8px;color:var(--text);padding:8px 12px;font:13px var(--mono)}
.toolbar input:focus{outline:2px solid var(--accent);outline-offset:-1px}
.pills{display:flex;gap:6px}.pills button{background:var(--panel);border:1px solid var(--border);color:var(--muted);border-radius:999px;padding:4px 12px;font:12px var(--sans);cursor:pointer}
.pills button[aria-pressed=true]{color:var(--bg);background:var(--text);border-color:var(--text)}
.list details{background:var(--panel);border:1px solid var(--border);border-radius:10px;margin-bottom:8px;overflow:hidden}
.list summary{list-style:none;cursor:pointer;display:grid;grid-template-columns:var(--cols);gap:12px;padding:10px 14px;align-items:center}
.list summary::-webkit-details-marker{display:none}.list details[open] summary{background:var(--panel2)}
.list .head{display:grid;grid-template-columns:var(--cols);gap:12px;padding:0 15px 6px;color:var(--muted);font:600 11px var(--sans);text-transform:uppercase;letter-spacing:.06em}
.cell{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font:13px var(--mono)}
.badge{display:inline-block;font:700 11px var(--mono);padding:2px 8px;border-radius:6px;background:var(--panel2);text-transform:uppercase}
.sev-critical{color:var(--critical)}.sev-high{color:var(--high)}.sev-medium{color:var(--medium)}.sev-low{color:var(--low)}.sev-info{color:var(--info)}
.badge.sev-critical{background:rgba(255,92,92,.15)}.badge.sev-high{background:rgba(255,143,64,.15)}.badge.sev-medium{background:rgba(227,179,65,.15)}.badge.sev-low{background:rgba(88,166,255,.15)}
dl{margin:0;padding:12px 14px 14px;display:grid;grid-template-columns:110px 1fr;gap:6px 12px;border-top:1px solid var(--border)}
dt{color:var(--muted);font-size:12px}dd{margin:0;font:13px var(--mono);white-space:pre-wrap;word-break:break-word}
.empty{color:var(--muted);padding:24px;text-align:center;border:1px dashed var(--border);border-radius:10px}
.suppressed{margin-top:24px}.suppressed h2{font-size:14px;color:var(--muted)}
.suppressed li{font:12px var(--mono);color:var(--muted);margin-bottom:4px}
footer{color:var(--muted);font-size:12px;margin-top:32px;border-top:1px solid var(--border);padding-top:12px}
kbd{font:11px var(--mono);border:1px solid var(--border);border-radius:4px;padding:0 4px}
`;

const SCRIPT = `
(function(){
  'use strict';
  var data = JSON.parse(document.getElementById('locktap-data').textContent);
  var state = { tab: 0, query: '', sev: 'all' };
  var DOCS = /^https:\\/\\/locktap\\.onurd\\.com\\.tr\\//;
  var COLS = { findings: '96px 104px minmax(0,1.2fr) minmax(0,2fr)', servers: 'minmax(0,1fr) 130px minmax(0,1.4fr) 110px',
    skills: 'minmax(0,1fr) 80px minmax(0,1.6fr) 110px', rules: '100px minmax(0,1fr) minmax(0,1.6fr) 110px' };
  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
  function tokens() { return state.query.toLowerCase().split(/\\s+/).filter(Boolean); }
  function visible(i) {
    var tab = data.tabs[i]; var t = tokens();
    var sev = tab.id === 'findings' && state.sev !== 'all' ? state.sev : null;
    return tab.rows.filter(function (r) { return (!sev || r.severity === sev) && t.every(function (x) { return r.haystack.indexOf(x) !== -1; }); });
  }
  var nav = document.getElementById('tabs'), list = document.getElementById('list'), pills = document.getElementById('pills');
  function renderTabs() {
    nav.textContent = '';
    data.tabs.forEach(function (tab, i) {
      var b = el('button', null, tab.title); b.type = 'button'; b.setAttribute('role', 'tab');
      b.setAttribute('aria-selected', String(i === state.tab));
      var v = visible(i).length, n = tab.rows.length;
      b.appendChild(el('span', 'n', v === n ? String(n) : v + '/' + n));
      b.addEventListener('click', function () { state.tab = i; render(); });
      nav.appendChild(b);
    });
    pills.style.display = data.tabs[state.tab].id === 'findings' ? '' : 'none';
    Array.prototype.forEach.call(pills.querySelectorAll('button'), function (b) { b.setAttribute('aria-pressed', String(b.getAttribute('data-sev') === state.sev)); });
  }
  function renderList() {
    list.textContent = '';
    var tab = data.tabs[state.tab]; var rows = visible(state.tab);
    list.style.setProperty('--cols', COLS[tab.id] || '1fr 1fr 1fr 1fr');
    if (!rows.length) { list.appendChild(el('div', 'empty', state.query || state.sev !== 'all' ? 'No matches.' : 'Nothing here.')); return; }
    var head = el('div', 'head');
    tab.columns.forEach(function (c) { head.appendChild(el('div', null, c.title)); });
    list.appendChild(head);
    rows.forEach(function (r) {
      var d = el('details'); var s = el('summary');
      r.cells.forEach(function (c, i) {
        var col = tab.columns[i] || {};
        var cell = el('div', 'cell');
        if (col.severityColor && r.severity) { cell.appendChild(el('span', 'badge sev-' + r.severity, c)); } else { cell.textContent = c; }
        cell.title = c; s.appendChild(cell);
      });
      d.appendChild(s);
      var dl = el('dl');
      r.detail.forEach(function (line) {
        dl.appendChild(el('dt', null, line.label || ''));
        var dd = el('dd', line.severity ? 'sev-' + line.severity : null);
        if (line.label === 'Docs' && DOCS.test(line.text)) {
          var a = el('a', null, line.text); a.href = line.text; a.target = '_blank'; a.rel = 'noopener noreferrer'; dd.appendChild(a);
        } else { dd.textContent = line.text; }
        dl.appendChild(dd);
      });
      d.appendChild(dl); list.appendChild(d);
    });
  }
  function render() { renderTabs(); renderList(); }
  var q = document.getElementById('q');
  q.addEventListener('input', function () { state.query = q.value; render(); });
  q.addEventListener('keydown', function (e) { if (e.key === 'Escape') { q.value = ''; state.query = ''; render(); } });
  pills.addEventListener('click', function (e) { var b = e.target.closest('button'); if (b) { state.sev = b.getAttribute('data-sev'); render(); } });
  document.addEventListener('keydown', function (e) { if (e.key === '/' && document.activeElement !== q) { e.preventDefault(); q.focus(); } });
  render();
})();
`;

export function formatHtml(view: TuiData, opts: HtmlOptions): string {
  const r = opts.redact;
  const payload = escapeJsonForHtml(r(JSON.stringify(view)));
  const scoreColor = view.score >= 80 ? 'var(--ok)' : view.score >= 50 ? 'var(--medium)' : 'var(--critical)';
  const root = escapeHtml(r(view.root));
  const cards = [
    ...SEVS.map((s) => `<div class="card ${s}"><b>${view.counts[s]}</b><span>${s}</span></div>`),
    `<div class="card"><b>${view.suppressed.length}</b><span>suppressed</span></div>`,
    ...view.tabs.slice(1).map((t) => `<div class="card"><b>${t.rows.length}</b><span>${escapeHtml(t.title)}</span></div>`),
  ].join('');
  const notes = opts.notes.length ? `<ul class="notes">${opts.notes.map((n) => `<li>${escapeHtml(r(n))}</li>`).join('')}</ul>` : '';
  const suppressed = view.suppressed.length
    ? `<section class="suppressed"><h2>Suppressed (${view.suppressed.length})</h2><ul>${view.suppressed
      .map((s) => `<li>${escapeHtml(r(`${s.ruleId} ${s.severity} ${s.location} — ${s.message} (${s.reason})`))}</li>`).join('')}</ul></section>`
    : '';
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${HTML_CSP}">
<meta name="referrer" content="no-referrer">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>locktap report · ${root}</title>
<style>${STYLE}</style>
</head>
<body>
<div class="wrap">
<header>
<div class="brand">lock<span>tap</span></div>
<div class="meta">v${escapeHtml(view.version)} · ${escapeHtml(view.command)} · ${root} · scope ${escapeHtml(view.scopes)}</div>
</header>
<section class="summary">
<div class="gauge"><div class="ring" style="--score:${view.score};--c:${scoreColor}"><div><span>${view.score}<small>/ 100</small></span></div></div><div class="meta">Security Score</div></div>
<div class="cards">${cards}</div>
</section>
${notes}
<nav id="tabs" role="tablist" aria-label="Report sections"></nav>
<div class="toolbar">
<input id="q" type="search" placeholder="Search rule, severity, path, message, evidence…  (press /)" autocomplete="off" spellcheck="false" aria-label="Search">
<div class="pills" id="pills" role="group" aria-label="Severity filter">
<button type="button" data-sev="all">All</button><button type="button" data-sev="critical">Critical</button><button type="button" data-sev="high">High</button><button type="button" data-sev="medium">Medium</button><button type="button" data-sev="low">Low</button>
</div>
</div>
<main class="list" id="list"><noscript><div class="empty">Enable JavaScript to browse findings, or use <code>locktap --format json</code>.</div></noscript></main>
${suppressed}
<footer>Generated offline by locktap ${escapeHtml(view.version)}. Secrets are redacted and home paths are shown as <code>~</code>. Press <kbd>/</kbd> to search.</footer>
</div>
<script type="application/json" id="locktap-data">${payload}</script>
<script>${SCRIPT}</script>
</body>
</html>
`;
}
