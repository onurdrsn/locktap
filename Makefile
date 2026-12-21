# locktap — developer tasks. Run `make verify` before every commit.
PNPM ?= pnpm
NODE ?= node
REPO := $(abspath .)
SMOKE_DIR ?= /tmp

.PHONY: help install typecheck build test demo smoke check-deps check-any check-pack verify clean

help: ## Show available targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "}; {printf "  %-12s %s\n", $$1, $$2}'

install: ## Install dev dependencies (frozen lockfile)
	$(PNPM) install --frozen-lockfile

typecheck: ## Strict TypeScript typecheck (src + tests)
	$(PNPM) run typecheck

build: ## Compile to dist/
	$(PNPM) run build

test: ## Build and run the full vitest suite
	$(PNPM) run test

demo: build ## Run the synthetic demo from /tmp (must exit 0)
	cd $(SMOKE_DIR) && $(NODE) $(REPO)/dist/index.js demo

smoke: build ## From /tmp: demo HTML report to a file, and an MCP initialize handshake over a pipe
	@cd $(SMOKE_DIR) && $(NODE) $(REPO)/dist/index.js demo --format html -o locktap-smoke.html 2>/dev/null \
	  && $(NODE) -e "const fs=require('fs');const f='locktap-smoke.html';const h=fs.readFileSync(f,'utf8');fs.rmSync(f,{force:true});if(!h.startsWith('<!DOCTYPE html>')||!h.includes('Content-Security-Policy')){console.error('html smoke failed');process.exit(1)}console.log('ok: demo html report')"
	@cd $(SMOKE_DIR) && printf '%s\n' \
	  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"smoke","version":"0"}}}' \
	  '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
	  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' \
	  | $(NODE) $(REPO)/dist/index.js mcp 2>/dev/null \
	  | $(NODE) -e "const l=require('fs').readFileSync(0,'utf8').trim().split('\n').map(JSON.parse);if(l.length!==2||l[0].result.serverInfo.name!=='locktap'||l[1].result.tools.length!==3){console.error('mcp smoke failed');process.exit(1)}console.log('ok: mcp stdio handshake ('+l[1].result.tools.length+' tools)')"

check-deps: ## Fail if package.json declares runtime dependencies
	@$(NODE) -e "const p=require('$(REPO)/package.json');const d=Object.keys(p.dependencies||{});if(d.length){console.error('runtime dependencies found: '+d.join(', '));process.exit(1)}console.log('ok: zero runtime dependencies')"

check-any: ## Fail if src/ uses the `any` type
	@if grep -rnE '(:\s*any\b|<any>|\bas any\b|\bany\[\])' src/; then echo 'error: `any` found in src/'; exit 1; else echo 'ok: zero `any` in src/'; fi

check-pack: build ## Fail if the npm package would ship anything beyond dist/, README.md, LICENSE
	@npm pack --dry-run --json 2>/dev/null | $(NODE) -e "const f=JSON.parse(require('fs').readFileSync(0,'utf8'))[0].files.map(x=>x.path);const bad=f.filter(p=>!/^(dist\/|README\.md$$|LICENSE$$|package\.json$$)/.test(p));if(bad.length){console.error('unexpected files in package: '+bad.join(', '));process.exit(1)}console.log('ok: package contents ('+f.length+' files)')"

verify: typecheck build test demo smoke check-deps check-any check-pack ## Full pre-commit verification checklist
	@echo 'verify: all checks passed'

clean: ## Remove build and coverage output
	rm -rf dist coverage *.tgz
