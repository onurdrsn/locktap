# locktap — developer tasks. Run `make verify` before every commit.
PNPM ?= pnpm
NODE ?= node
REPO := $(abspath .)
SMOKE_DIR ?= /tmp

.PHONY: help install typecheck build test demo check-deps check-any check-pack verify clean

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

check-deps: ## Fail if package.json declares runtime dependencies
	@$(NODE) -e "const p=require('$(REPO)/package.json');const d=Object.keys(p.dependencies||{});if(d.length){console.error('runtime dependencies found: '+d.join(', '));process.exit(1)}console.log('ok: zero runtime dependencies')"

check-any: ## Fail if src/ uses the `any` type
	@if grep -rnE '(:\s*any\b|<any>|\bas any\b|\bany\[\])' src/; then echo 'error: `any` found in src/'; exit 1; else echo 'ok: zero `any` in src/'; fi

check-pack: build ## Fail if the npm package would ship anything beyond dist/, README.md, LICENSE
	@npm pack --dry-run --json 2>/dev/null | $(NODE) -e "const f=JSON.parse(require('fs').readFileSync(0,'utf8'))[0].files.map(x=>x.path);const bad=f.filter(p=>!/^(dist\/|README\.md$$|LICENSE$$|package\.json$$)/.test(p));if(bad.length){console.error('unexpected files in package: '+bad.join(', '));process.exit(1)}console.log('ok: package contents ('+f.length+' files)')"

verify: typecheck build test demo check-deps check-any check-pack ## Full pre-commit verification checklist
	@echo 'verify: all checks passed'

clean: ## Remove build and coverage output
	rm -rf dist coverage *.tgz
