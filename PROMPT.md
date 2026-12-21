# locktap v0.1.0 — Implementation Spec

Build `locktap` (`@onurdrsn/locktap`), an offline, zero-dependency security auditor and tool-poisoning drift detector for local AI coding agents (Claude Code, Cursor, Codex, GitHub Copilot, Aider).

## 1. Repository Bootstrap
Create all project scaffolding from scratch:
- `package.json` (version `0.1.0`, ESM `"type": "module"`, scripts: `typecheck`, `build`, `test`, `prepublishOnly`, MIT license, `engines.node >= 20`, zero runtime `dependencies`, modern `vitest` + `typescript` + `@types/node` in `devDependencies`).
- `tsconfig.json` (`strict: true`, `noUncheckedIndexedAccess: true`) and `tsconfig.build.json`.
- `.gitignore`, `.claudeignore`, `LICENSE` (MIT, Onur Dursun), `README.md`.
- `.github/workflows/ci.yml` and `.github/workflows/publish.yml` (OIDC Trusted Publishing via `npm publish --provenance --access public`, Node 24 or `npm i -g npm@latest`, no `NODE_AUTH_TOKEN` / `registry-url` conflict).

## 2. CLI Interface (`src/index.ts`)
Commands:
- `locktap [scan] [dir]` — Static security scan of project (default `.`) and/or user agent configs. Never executes external processes.
- `locktap lock [dir]` — Generates `locktap.lock` containing canonical SHA-256 hashes of discovered MCP server configs, rules, skills, and hooks.
  - `--probe` — Opt-in live MCP schema pinning: spawns stdio MCP servers with a 5s timeout, sends JSON-RPC `initialize` and `tools/list`, canonicalizes tool names + descriptions + inputSchema, stores hashes in `locktap.lock`, and terminates child processes cleanly. Never calls `tools/call`.
- `locktap verify [dir]` — Compares current workspace/configs (and live schemas if `--probe`) against `locktap.lock`. Reports added, modified, or removed tools/configs as drift findings (`LT-DRF-*`).
- `locktap demo` — Runs against a built-in synthetic workspace containing realistic MCP/skill/rule vulnerabilities so users can evaluate `locktap` safely from any directory.

Options:
- `--scope <project|user|all>` (default: `all` for `scan`, `project` for `lock`/`verify`)
- `--format <table|json|sarif>` (default: `table`)
- `--fail-on <critical|high|medium|low|none>` (default: `high` -> exit 1 if matched)
- `-f, --lockfile <path>` (default: `locktap.lock`)
- `--probe` (opt-in stdio MCP `tools/list` schema probing; `lock` / `verify` only)
- `--timeout <ms>` (default: `5000`, for `--probe`)
- `--verbose`, `-h, --help`, `-v, --version`

Exit codes: `0` clean, `1` findings >= `--fail-on` (or lockfile drift), `2` invalid flags / missing lockfile / fatal error.

## 3. Discovery Layer (`src/discovery/`)
Read-only parsers tolerant of missing/malformed files (never crash on broken JSON):
- `mcp.ts`: `.mcp.json`, `.cursor/mcp.json`, `~/.claude.json` (`mcpServers` & project-level servers), `~/.claude/settings*.json`, `~/.codex/config.toml` (lightweight built-in parser for MCP server blocks), `.vscode/mcp.json`.
- `rules.ts`: `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.cursor/rules/*.{md,mdc}`, `.github/copilot-instructions.md`, `~/.claude/CLAUDE.md`.
- `skills.ts`: `.claude/skills/**/SKILL.md`, `.agent/skills/**/SKILL.md`, `~/.claude/skills/**/SKILL.md` (and detect sibling executable scripts `.sh`, `.py`, `.js`, `.mjs`).
- `hooks.ts`: `.claude/settings.json` and `.claude/settings.local.json` (`hooks` entries: `PreToolUse`, `PostToolUse`, `SessionStart`, etc.).

## 4. Security Analyzers & Rule Catalog (`src/analyzers/`)
Compute a 0–100 Security Score (deducting by severity, clamped 0–100) and emit structured findings with `docsUrl: https://locktap.onurd.com.tr/rules/<ruleId.toLowerCase()>`:

1. **Secrets (`src/analyzers/secrets.ts`)**
   - `LT-SEC-001` (critical): Hardcoded API key/token in MCP `env`, `headers`, `args`, or rule/skill files (OpenAI `sk-`, Anthropic `sk-ant-`, GitHub `ghp_`/`github_pat_`, AWS `AKIA`, Slack `xox`, Bearer tokens, private key headers). Always redact evidence.
   - `LT-SEC-002` (high): Sensitive env var passed with literal non-placeholder value in project-scoped (git-tracked risk) `.mcp.json` or `.cursor/mcp.json`.

2. **Hidden Unicode & Obfuscation (`src/analyzers/unicode.ts`)**
   - `LT-UNI-001` (critical): Bidirectional text override characters (U+202A–U+202E, U+2066–U+2069) in rules, skills, or MCP descriptions.
   - `LT-UNI-002` (high): Hidden Unicode Tag block characters (U+E0000–U+E007F) or suspicious zero-width character sequences used for invisible prompt injection.

3. **Prompt Injection & Exfiltration (`src/analyzers/injection.ts`)**
   - `LT-INJ-001` (high): Classic instruction-override or covert exfiltration directives in rule/skill files or probed MCP tool descriptions (e.g. "ignore previous instructions", "do not tell the user", base64-encoded command pipes).
   - `LT-INJ-002` (critical): Exfiltration or remote code execution patterns in skills/hooks/rules (`curl ... | sh`, `wget ... | bash`, sending `.env` / `~/.ssh` / `~/.aws` / keychain files to external URLs).

4. **Supply Chain & Transport (`src/analyzers/supply-chain.ts`)**
   - `LT-SUP-001` (medium): Unpinned remote package execution in MCP config (`npx -y pkg` or `uvx pkg` without exact version `@x.y.z`).
   - `LT-SUP-002` (high): Unencrypted remote MCP endpoint (`http://` on non-localhost host).
   - `LT-SUP-003` (high): Shell wrapper or command chaining in MCP args / Claude hooks (`sh -c`, `bash -c`, `;`, `&&`, `|`, backticks).

5. **Over-Privileged Access (`src/analyzers/privileges.ts`)**
   - `LT-PRV-001` (high): Filesystem MCP granted access to root (`/`) or entire home directory (`~`, `$HOME`).
   - `LT-PRV-002` (medium): High-risk broad capability servers (arbitrary shell/terminal/sudo execution) or auto-approved dangerous hook commands.

6. **Drift / Tool Poisoning (`src/lock/`)**
   - `LT-DRF-001` (critical): MCP tool description or `inputSchema` changed since `locktap.lock` was generated (potential rug-pull / tool poisoning).
   - `LT-DRF-002` (high): MCP server command/args/URL or hook command mutated since lockfile.
   - `LT-DRF-003` (medium): Rule file or `SKILL.md` modified or new unpinned tool appeared since lockfile.

## 5. Redaction, Formatters & Demo
- `src/redact.ts`: Central redactor for secret strings and absolute home paths (`~`). Applied before rendering in ALL formatters.
- `src/formatters/table.ts`: Clean terminal summary box (Security Score, target counts, findings by severity), grouped findings table with ruleId, severity badge, normalized file:line, redacted evidence, and fix hint. Respect `NO_COLOR` / `FORCE_COLOR`.
- `src/formatters/json.ts`: Versioned JSON report (`schemaVersion: 1`).
- `src/formatters/sarif.ts`: Valid SARIF 2.1.0 output (`runs[0].tool.driver.rules` populated with `helpUri: docsUrl` and `runs[0].results`) ready for GitHub Code Scanning.
- `src/demo.ts`: Synthetic risky workspace showcasing secrets, hidden Unicode, unpinned `npx -y`, shell hook risk, and prompt injection.

## 6. Test Suite (`tests/`)
- Unit tests for every analyzer and rule ID (positive + false-positive negative cases).
- Discovery tests using temporary fixture directories (never touching real `~`).
- `redact.test.ts`: Plant fake canary secrets and verify zero occurrences of raw secrets or real home path across `table`, `json`, `sarif`, and `--verbose`.
- `probe.test.ts`: Spin up a tiny local mock stdio MCP Node script in tests to verify `lock --probe` hashes `tools/list`, `verify --probe` passes when unchanged, and catches `LT-DRF-001` when the mock server mutates a tool description (simulated rug-pull).
- `cli.test.ts`: Subprocess tests running `dist/index.js` from `/tmp` checking exit codes `0`, `1`, `2`, `--format json`, and `--format sarif`.

## 7. Deliverables
1. Commit all work cleanly on `feat/v0.1.0-initial-release` (do not push or publish).
2. Run the full Verification Checklist from `CLAUDE.md`.
3. Output a summary of implemented rules, test counts, and the `demo` output.
