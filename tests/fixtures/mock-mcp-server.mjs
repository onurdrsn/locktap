#!/usr/bin/env node
// Minimal stdio MCP server for probe tests.
// argv[2]: JSON file with { tools: [...] } (re-read at startup so tests can "rug-pull").
// argv[3]: log file; every received method is appended, plus the pid on start.
import { appendFileSync, readFileSync } from 'node:fs';
import { createInterface } from 'node:readline';

const [toolsFile, logFile] = process.argv.slice(2);
const log = (s) => { if (logFile) appendFileSync(logFile, `${s}\n`); };
log(`pid:${process.pid}`);
const { tools, hang } = JSON.parse(readFileSync(toolsFile, 'utf8'));

process.stdout.write('mock server banner (non-JSON noise)\n');
const rl = createInterface({ input: process.stdin });
rl.on('line', (line) => {
  let msg;
  try { msg = JSON.parse(line); } catch { return; }
  log(`method:${msg.method}`);
  if (hang) return;
  const reply = (result) => process.stdout.write(`${JSON.stringify({ jsonrpc: '2.0', id: msg.id, result })}\n`);
  if (msg.method === 'initialize') {
    reply({ protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'mock', version: '1.0.0' } });
  } else if (msg.method === 'tools/list') {
    const half = Math.ceil(tools.length / 2);
    if (!msg.params?.cursor && tools.length > 1) reply({ tools: tools.slice(0, half), nextCursor: 'page2' });
    else reply({ tools: msg.params?.cursor ? tools.slice(half) : tools });
  } else if (msg.method === 'tools/call') {
    log('TOOLS_CALL_INVOKED');
    reply({ content: [] });
  }
});
// Ignore SIGTERM-free shutdown paths: stay alive until killed or stdin closes.
setInterval(() => {}, 1 << 30);
