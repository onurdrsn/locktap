# locktap — Project Instructions

Offline-first, zero-dependency TypeScript CLI that audits local AI coding agent configs (MCP servers, skills, rule files, hooks) for security risks and detects tool-poisoning drift via cryptographic lockfiles.

## Hard Constraints
- **Zero runtime dependencies**: `dependencies` in `package.json` must be omitted/empty. Use Node.js built-ins only (`node:fs`, `node:path`, `node:crypto`, `node:os`, `node:child_process`).
- **Strict TypeScript (ESM)**: Node `>=20`, `strict: true`, zero `any` types (`unknown` + type guards only).
- **Modern dev tooling**: Use current `vitest` (`^4`) and `typescript` (`^5.8`) to avoid vulnerable legacy `esbuild` sub-dependencies.
- **100% offline & static by default**: Zero network calls anywhere in the codebase. Static `scan` must NEVER execute MCP servers, hooks, or scripts. Only explicit `lock --probe` / `verify --probe` may spawn a stdio MCP server, strictly for `initialize` + `tools/list` (never `tools/call`), with a hard timeout and clean process teardown.
- **Zero secret leakage**: Never print, log, or embed raw secret values, env values, or absolute home paths (normalize home to `~`) in any output format (`table`, `json`, `sarif`, `--verbose`). Secret findings must only show redacted previews (e.g. `sk-a…9f21`).

## Bootstrap & Repo Hygiene
Generate and maintain:
- `.gitignore` (`node_modules/`, `dist/`, `coverage/`, `*.tgz`, `*.html`, `.DS_Store`)
- `.claudeignore` (`dist/`, `node_modules/`, `coverage/`, `tests/fixtures/`)
- `package.json` with:
  - `name`: `"@onurdrsn/locktap"`, `bin`: `{ "locktap": "./dist/index.js" }`
  - `repository`: `{ "type": "git", "url": "https://github.com/onurdrsn/locktap.git" }` (required for npm OIDC provenance)
  - `homepage`: `"https://locktap.onurd.com.tr"`
  - `files`: `["dist", "README.md", "LICENSE"]`
- `.github/workflows/ci.yml` (typecheck, build, test, `/tmp` demo smoke)
- `.github/workflows/publish.yml` (tag/package.json match check, `permissions: { contents: read, id-token: write }`, OIDC Trusted Publishing without `NPM_TOKEN`)

## Architecture Rules
- Pure analyzers under `src/analyzers/` must never read the real user home directory directly; accept injected paths/data for deterministic testing.
- Every finding must include: stable `ruleId` (`LT-SEC-001`, `LT-UNI-001`, `LT-INJ-001`, `LT-SUP-001`, `LT-PRV-001`, `LT-DRF-001`), `severity` (`critical` | `high` | `medium` | `low` | `info`), normalized file path, line number when applicable, concise remediation, redacted evidence, and `docsUrl` (`https://locktap.onurd.com.tr/rules/<lowercase-rule-id>`).
- Exit codes: `0` clean, `1` findings at or above `--fail-on` threshold, `2` usage or runtime error.
- `demo` mode must be 100% synthetic and work from `/tmp` without touching user files.

## Git & Workflow
- Work on feature branches (`feat/...`, `fix/...`); never push, tag, or publish unless explicitly asked.

## Verification Checklist (Before Every Commit)
1. `pnpm run typecheck`
2. `pnpm run build`
3. `pnpm run test` (must include secret-redaction, path-normalization, and mock stdio MCP probe tests)
4. `cd /tmp && node <repo>/dist/index.js demo` (exit 0)
5. Confirm zero runtime `dependencies` in `package.json` and zero `any` in `src/`.
