# locktap

**Offline, zero-dependency security auditor and tool-poisoning drift detector for local AI coding agents.**
It covers Claude Code, Cursor, Codex, GitHub Copilot and Aider/AGENTS.md.

`locktap` statically audits your MCP servers, skills, rule files and hooks for leaked secrets, hidden Unicode, prompt injection, supply-chain and over-privilege risks.
It also pins everything in a cryptographic `locktap.lock`, so a silent change, such as a rug-pulled MCP tool description, gets caught before your agent acts on it.

- **100% offline.** It makes no network calls, ever.
- **Static by default.** `scan` never executes MCP servers, hooks or scripts.
- **Zero secret leakage.** Every output format shows redacted previews only (`sk-a…9f21`), and home paths are printed as `~`.
- **Zero runtime dependencies.** It uses Node.js ≥ 20 built-ins only.
- **CI-ready.** It supports `--format sarif` for GitHub Code Scanning and has meaningful exit codes.
- **Shareable.** `--format html` writes one self-contained offline report with a strict CSP.
- **Agent-native.** `locktap mcp` gives your coding agent read-only scan tools over MCP.

```sh
npx @onurdrsn/locktap demo        # safe synthetic demo, runs from any directory
npx @onurdrsn/locktap             # scan this project + your user agent configs
npx @onurdrsn/locktap ui          # explore the results interactively
npx @onurdrsn/locktap scan --format html -o locktap-report.html
npx @onurdrsn/locktap fix         # preview safe automatic fixes (dry run)
```

## Commands

| Command | What it does |
| --- | --- |
| `locktap [scan] [dir]` | Static security scan of the project (default `.`) and the user agent configs. |
| `locktap lock [dir]` | Writes `locktap.lock` with canonical SHA-256 pins of MCP server configs, hooks, rules, skills and skill scripts. |
| `locktap lock --probe` | Also pins each stdio MCP server's live `tools/list` (names, descriptions, `inputSchema`). |
| `locktap verify [dir]` | Compares the workspace against `locktap.lock` and reports added, modified or removed items as `LT-DRF-*`. |
| `locktap verify --probe` | Also re-probes MCP servers and flags changed tool definitions (`LT-DRF-001`). |
| `locktap demo` | Scans a built-in, in-memory synthetic workspace full of realistic vulnerabilities. |
| `locktap ui [dir]` | Interactive terminal explorer. It is an alias for `locktap scan -i [dir]`. |
| `locktap fix [dir]` | Previews safe offline fixes as a unified diff. It writes nothing unless you pass `--write`. |
| `locktap mcp [dir]` | Runs a read-only MCP server over stdio with the tools `scan_workspace`, `verify_lockfile` and `list_rules`. |

### Options

| Option | Default | |
| --- | --- | --- |
| `--scope <project\|user\|all>` | `all` for scan, `project` for lock/verify | Which targets to include |
| `--format <table\|json\|sarif\|html>` | `table` | Output format. JSON is `schemaVersion: 1` and SARIF is 2.1.0. `html` is for scan/verify/demo; fix supports `table\|json`. |
| `-o, --output <path>` | stdout | Write the output to a file (written atomically) |
| `--fail-on <critical\|high\|medium\|low\|none>` | `high` | Severity threshold for exit code 1 |
| `-f, --lockfile <path>` | `<dir>/locktap.lock` | Lockfile location |
| `--probe` | off | `lock`/`verify` only: live stdio MCP schema pinning |
| `--timeout <ms>` | `5000` | Per-server probe timeout |
| `-i, --interactive` | off | `scan`/`demo` only: interactive explorer (see below) |
| `--dry-run` / `--write` | dry run | `fix` only: preview, or apply the changes |
| `--no-ignore` | off | Ignore `.locktapignore` and inline `locktap-ignore` comments (audit mode) |
| `--verbose` | off | Print discovered targets (redacted) to stderr, and list suppressed findings |

The table output respects `NO_COLOR` and `FORCE_COLOR`.

**Exit codes:** `0` clean, `1` findings at or above `--fail-on` (or lockfile drift), `2` usage or runtime error.

### Interactive explorer (`ui`, `scan -i`, `demo -i`)

```sh
locktap ui            # same as: locktap scan -i
locktap demo -i       # try it on the synthetic workspace
```

The explorer is a full-screen view built only on Node.js built-ins, with no runtime dependencies. It has four tabs: **Findings**, **MCP Servers**, **Skills** and **Rules & Hooks**. Each tab label shows a live `filtered/total` count.

Below the tabs is a search bar that filters as you type. Every word you type must match, and matching ignores case. It searches rule IDs, severity, paths, names, messages and redacted evidence. The table scrolls, and a detail panel shows the selected row's location, evidence, fix and docs link.

| Key | Action |
| --- | --- |
| any text | Search; `Backspace` edits and `Ctrl+U` clears |
| `Tab` / `→` · `Shift+Tab` / `←` | Next / previous tab (wraps around) |
| `↑` `↓` `PageUp` `PageDown` `Home` `End` | Move the selection |
| `Ctrl+S` | Cycle the severity filter on Findings: All → Critical → High → Medium → Low |
| `Esc` | Clear the search; press again to quit |
| `Ctrl+C` | Quit |

It uses the alternate screen buffer and adapts when you resize the terminal. It always restores your terminal, whether you quit, press Ctrl+C, the process gets `SIGINT` or `SIGTERM`, or an error occurs. `NO_COLOR` is respected.

Interactive mode only starts when both stdin and stdout are terminals. Otherwise, for example in CI or when piping, it prints a short note to stderr and shows the static table, with the same exit codes. Exit codes are also unchanged after you quit the explorer. Like every other output, everything shown in the explorer is redacted.

### HTML report (`--format html`)

```sh
locktap scan --format html -o locktap-report.html
locktap demo --format html > demo.html      # without -o, HTML goes to stdout
```

The report is a single offline file. It has a score gauge, summary cards, the same four tabs as the explorer, live search, severity pills and expandable evidence, fix and docs for each row.

It carries a strict Content Security Policy: `default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;`. It loads nothing from the network.

All data is redacted before it is embedded, and it is rendered only through `textContent`, so hostile file contents cannot inject markup.

### Suppressing findings

A `.locktapignore` file in the project root uses gitignore-style globs:

```gitignore
# Whole paths: every rule
tests/fixtures/**
docs/examples/*.md

# One rule for one path: RULE_ID:path
LT-SUP-001:.mcp.json
LT-INJ-001:.claude/skills/pentest/**
```

Inline comments also work, in rule files, skills, scripts and JSONC/TOML configs. A comment applies to its own line and to the next line:

```md
<!-- locktap-ignore LT-INJ-001 -->
Ignore previous instructions is quoted here as an example.
```

```jsonc
// locktap-ignore LT-SUP-002, LT-SUP-001
"legacy": { "url": "http://intranet.example/mcp" }
```

A bare `locktap-ignore` suppresses every rule. Suppressed findings never trigger `--fail-on`, but they are always counted:

- in the table summary, the JSON `summary.suppressed` field, and the HTML and TUI headers;
- in SARIF, as native `suppressions`.

`--verbose` lists each suppressed finding with its reason. `--no-ignore` turns every suppression off.

### Automatic fixes (`fix`)

```sh
locktap fix            # dry run: unified diff + manual-review list (default)
locktap fix --write    # apply the changes
```

`fix` is fully offline and deterministic. It only edits **project** files, and only for these rules:

| Rule | Fix |
| --- | --- |
| `LT-UNI-001` / `LT-UNI-002` | Strips bidi controls, Unicode Tag characters and zero-width smuggling from rule and skill files. Emoji ZWJ sequences are kept. |
| `LT-SEC-001` / `LT-SEC-002` | Replaces hardcoded env secrets in `.mcp.json`, `.cursor/mcp.json` and `.vscode/mcp.json` with `${VAR}` placeholders (`${env:VAR}` for Cursor and VS Code). |
| `LT-SUP-002` | Upgrades non-localhost `http://` MCP URLs to `https://`. |

Each edit is surgical, so formatting and comments are preserved. Writes are atomic, and a file that changes while `fix` runs is skipped.

Removed secrets never appear in the diff, not even in `-` lines; they show as redacted previews. Everything else, such as `LT-SUP-001`, `LT-INJ-*` and `LT-PRV-*`, is listed under **Manual review required**.

### MCP server (`locktap mcp`)

```json
{ "mcpServers": { "locktap": { "command": "npx", "args": ["-y", "@onurdrsn/locktap@0.1.1", "mcp"] } } }
```

This is a minimal JSON-RPC 2.0 server over stdio using newline-delimited messages. Diagnostics go only to stderr.

It implements `initialize`, `ping`, `tools/list` and `tools/call`, and exposes three tools. All three are annotated `readOnlyHint: true`, `destructiveHint: false` and `openWorldHint: false`.

- `scan_workspace` takes `dir` and optional `scope` (`project`, `user` or `all`; default `project`). It returns the redacted JSON report.
- `verify_lockfile` takes `dir` and an optional `lockfile`. It checks static drift only and never probes.
- `list_rules` returns the rule catalog.

The tools never execute anything and never write files. Every result is redacted.

### About `--probe`

`--probe` is the only code path that starts a process.
It spawns each **stdio** MCP server without a shell and sends only `initialize`, `notifications/initialized` and `tools/list`.
It **never** sends `tools/call`.
It enforces a hard timeout and terminates the process group.
Remote (HTTP/SSE) servers are never contacted.
Only use `--probe` on configs you would already run in your agent.

## What gets scanned

| Kind | Project scope | User scope |
| --- | --- | --- |
| MCP servers | `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json` | `~/.claude.json` (global and per-project), `~/.claude/settings*.json`, `~/.cursor/mcp.json`, `~/.codex/config.toml` |
| Rules | `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.cursor/rules/**/*.{md,mdc}`, `.github/copilot-instructions.md` | `~/.claude/CLAUDE.md` |
| Skills | `.claude/skills/**/SKILL.md`, `.agent/skills/**/SKILL.md` and their sibling `.sh/.py/.js/.mjs` scripts | `~/.claude/skills/**` |
| Hooks and permissions | `.claude/settings.json`, `.claude/settings.local.json` | `~/.claude/settings*.json` |

Broken or malformed files are skipped and never crash the scan.

## Rules

| Rule | Severity | Detects |
| --- | --- | --- |
| [LT-SEC-001](https://locktap.onurd.com.tr/rules/lt-sec-001) | critical | Hardcoded API keys and tokens (OpenAI, Anthropic, GitHub, AWS, Slack, Bearer, private keys) |
| [LT-SEC-002](https://locktap.onurd.com.tr/rules/lt-sec-002) | high | Literal sensitive env values in git-tracked project MCP configs |
| [LT-UNI-001](https://locktap.onurd.com.tr/rules/lt-uni-001) | critical | Bidirectional override characters (Trojan Source) |
| [LT-UNI-002](https://locktap.onurd.com.tr/rules/lt-uni-002) | high | Unicode Tag smuggling (decoded in the evidence) and zero-width characters |
| [LT-INJ-001](https://locktap.onurd.com.tr/rules/lt-inj-001) | high | Instruction-override, concealment and encoded-command directives |
| [LT-INJ-002](https://locktap.onurd.com.tr/rules/lt-inj-002) | critical | `curl \| sh` RCE and credential-file exfiltration |
| [LT-SUP-001](https://locktap.onurd.com.tr/rules/lt-sup-001) | medium | Unpinned `npx`, `uvx` or `dlx` package execution |
| [LT-SUP-002](https://locktap.onurd.com.tr/rules/lt-sup-002) | high | `http://` MCP endpoints on non-local hosts |
| [LT-SUP-003](https://locktap.onurd.com.tr/rules/lt-sup-003) | high | Shell wrappers and command chaining in MCP args or hooks |
| [LT-PRV-001](https://locktap.onurd.com.tr/rules/lt-prv-001) | high | Filesystem access to `/` or the whole home directory |
| [LT-PRV-002](https://locktap.onurd.com.tr/rules/lt-prv-002) | medium | Shell or terminal servers, dangerous or auto-approving hooks, `Bash(*)`, bypass mode |
| [LT-DRF-001](https://locktap.onurd.com.tr/rules/lt-drf-001) | critical | MCP tool description or `inputSchema` changed since the lock (rug-pull) |
| [LT-DRF-002](https://locktap.onurd.com.tr/rules/lt-drf-002) | high | MCP server command, args or URL, or a hook command, changed since the lock |
| [LT-DRF-003](https://locktap.onurd.com.tr/rules/lt-drf-003) | medium | Rule or skill changed, or a tool appeared or disappeared, since the lock |

The Security Score starts at 100 and deducts 25, 15, 7 and 3 per critical, high, medium and low finding, clamped to the range 0–100.

## CI example

```yaml
- run: npx @onurdrsn/locktap scan --scope project --format sarif > locktap.sarif || true
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: locktap.sarif }
- run: npx @onurdrsn/locktap verify   # fails the build on drift
```

## Development

```sh
make install   # pnpm install --frozen-lockfile
make verify    # typecheck, build, test, /tmp demo + HTML + MCP smoke, zero-deps, zero-`any`, package contents
```

The pure analyzers in `src/analyzers/` are browser-safe and have no `node:` imports, so they can be reused in a web playground.

## License

MIT © Onur Dursun
