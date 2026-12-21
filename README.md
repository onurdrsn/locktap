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

```sh
npx @onurdrsn/locktap demo        # safe synthetic demo, runs from any directory
npx @onurdrsn/locktap             # scan this project + your user agent configs
npx @onurdrsn/locktap ui          # explore the results interactively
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

### Options

| Option | Default | |
| --- | --- | --- |
| `--scope <project\|user\|all>` | `all` for scan, `project` for lock/verify | Which targets to include |
| `--format <table\|json\|sarif>` | `table` | Output format (JSON is `schemaVersion: 1`, SARIF is 2.1.0) |
| `--fail-on <critical\|high\|medium\|low\|none>` | `high` | Severity threshold for exit code 1 |
| `-f, --lockfile <path>` | `<dir>/locktap.lock` | Lockfile location |
| `--probe` | off | `lock`/`verify` only: live stdio MCP schema pinning |
| `--timeout <ms>` | `5000` | Per-server probe timeout |
| `-i, --interactive` | off | `scan`/`demo` only: interactive explorer (see below) |
| `--verbose` | off | Print discovered targets (redacted) to stderr |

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
| `Tab` / `Shift+Tab` | Switch tab |
| `↑` `↓` `PageUp` `PageDown` `Home` `End` | Move the selection |
| `Ctrl+S` | Cycle the severity filter on Findings: All → Critical → High → Medium → Low |
| `Esc` | Clear the search; press again to quit |
| `Ctrl+C` | Quit |

It uses the alternate screen buffer and adapts when you resize the terminal. It always restores your terminal, whether you quit, press Ctrl+C, the process gets `SIGINT` or `SIGTERM`, or an error occurs. `NO_COLOR` is respected.

Interactive mode only starts when both stdin and stdout are terminals. Otherwise, for example in CI or when piping, it prints a short note to stderr and shows the static table, with the same exit codes. Exit codes are also unchanged after you quit the explorer. Like every other output, everything shown in the explorer is redacted.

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
make verify    # typecheck, build, test, /tmp demo smoke, zero-deps and zero-`any` checks
```

The pure analyzers in `src/analyzers/` are browser-safe and have no `node:` imports, so they can be reused in a web playground.

## License

MIT © Onur Dursun
