# CLAUDE.md

This file provides guidance to Claude Code when working with this repository.

## Project Overview

**cognium-dev** is the Cognium Static Application Security Testing (SAST) platform. It implements **Pillar I (Vulnerability Finding)** of the Cognium architecture — deterministic security analysis with zero LLM dependencies.

This is a monorepo containing:
- **`packages/circle-ir`** — Core SAST library (npm: `circle-ir`)
- **`packages/cli`** — the deprecated `cognium-dev` forwarder (npm: `cognium-dev`): `forward.mjs` runs `cognium` 5, and `action.yml` keeps the GitHub Action's `uses:` path. The CLI itself is `cognium`, built in [cogniumhq/cognium-mcp](https://github.com/cogniumhq/cognium-mcp)

## Architecture

```
cognium-dev/
├── packages/
│   ├── circle-ir/          # Core SAST library
│   │   ├── src/            # 36K LOC TypeScript
│   │   ├── configs/        # Source/sink docs + export (not runtime)
│   │   ├── docs/           # SPEC.md, PASSES.md, ARCHITECTURE.md
│   │   └── wasm/           # Tree-sitter grammars
│   │
│   └── cli/                # cognium-dev forwarder (forward.mjs) + GitHub Action (action.yml)
│
├── package.json            # Workspace root
└── tsconfig.base.json      # Shared TypeScript config
```

## Development Guardrails

- **Pillar I boundary — zero LLM in cognium-dev (CRITICAL)** — cognium-dev (this monorepo, both `packages/circle-ir` and `packages/cli`) is the deterministic SAST layer. **No LLM concepts may surface anywhere in this repo** — no LLM dependencies, no `--llm-*` flags, no `llm*` option names, no "LLM verify / verifier / adjudicator" language in code, comments, help text, CHANGELOGs, or docs. LLM-aware functionality lives in the separate `circle-ir-ai` / `cognium-ai` repos which consume circle-ir as a library. When circle-ir needs an API surface that downstream LLM consumers will use (e.g. opt-in to speculative findings), name it generically (`includeSpeculative`, `confidence`, `speculative`) so the deterministic narrative is preserved. **Before adding any flag, option, or doc string mentioning "LLM" anywhere in this repo: stop and rename.**
- **Browser + Node.js compatible (CRITICAL)** — circle-ir MUST run in both environments. No Node.js-specific APIs (`process`, `fs`, `path`, `child_process`, `os`) in library code.
- **TypeScript strict mode** — All code must use strict TypeScript. No `any` types without justification.
- **Unit test coverage ≥75%** — Run `npm run test:coverage` in packages/circle-ir to verify.
- **Minimal dependencies** — circle-ir only depends on `web-tree-sitter` and `yaml`. The `cognium-dev` forwarder only depends on `cognium`.
- **No cross-repo modifications (CRITICAL)** — Claude tooling operating in the cognium-dev workspace **must not** create, edit, delete, `npm install`, `bun install`, `git`-touch, or otherwise modify any file outside `/Users/eyal/work/cogniumhq/cognium-dev/` (i.e. outside `packages/circle-ir/` and `packages/cli/`). Sibling repositories (`cognium-ai`, `circle-ir-ai`, `testharness`, `techspec`, etc.) are owned by their own teams and their own Claude sessions. When cognium-dev work has cross-repo implications (dep bumps, breaking API changes, harness reruns, npm publishing), **do not touch the other repo**: surface a handoff spec here in chat (versions, exact commands, expected diffs, comparison baselines) so the human can hand it off to the owning team. Read-only inspection of sibling repos (e.g. `Read`, `Grep`) is allowed for context gathering; any mutating operation is not.
- **Public repository** — Do not copy text, code, or notes from any other checkout into this repo. Do not add scan output, customer findings, tokens, private keys, or unpublished internal design. See `.cursor/rules/public-repo.mdc`.

## Running a Cognium track here

If you run a Cognium track here, start from your track's START.md and follow its rules; this repository's own rules (above and below) still apply and win where they are stricter. This repository is public: keep track records and notes out of it.

## Build Commands

```bash
# From repository root
npm install                 # Install all workspace dependencies
npm run build               # Build the workspace packages
npm run test                # Run all tests
npm run typecheck           # Type check all packages

# From packages/circle-ir
npm run build               # TypeScript compile
npm run build:all           # Full build (tsc + browser + core bundles)
npm run test                # Run tests
npm run test:coverage       # Run with coverage report

# From packages/cli (the forwarder; no build step)
bun test                    # Forwarder tests
```

## Key Components

### circle-ir (SAST Library)

Analysis passes (security, reliability, performance, maintainability, architecture) and software quality metrics are enumerated in the canonical registry: [`packages/circle-ir/docs/PASSES.md`](./packages/circle-ir/docs/PASSES.md). Do **not** duplicate pass or metric counts in this file — link to PASSES.md.

**Languages** — Java, JavaScript/TypeScript, Python, Go, Rust, Bash, HTML, C# (experimental).

**Benchmark scores:**
Measured on published cognium-dev 4.12.0 with the scripts in `bench/sast/` (method in `bench/README.md`). Do not quote a number without its version and method.
- OWASP BenchmarkJava 1.2, all 2,740 cases, scorecard rule: 90.0% TPR, 3.0% FPR
- Juliet Java 1.3, `_01` cases of 9 injection CWEs, method level, entry-path gate off: 99.4% TPR (155/156), 21.9% FPR
- SecuriBench Micro, 123 cases, default CLI: 88.0% TPR, 6.7% FPR
- CWE-Bench-Java, 120 CVEs, finding inside the fix method: 32.5% (39/120) on the default CLI; 2 projects time out at 15 min and count as misses
- OWASP BenchmarkPython: 81.2% TPR, **12.6% FPR** (was 14.8% on 3.23.3) — Issue #4. The `yaml.safe_load` CWE-502 mis-registration is fixed (3.23.5): `safe_load` is no longer a deserialization sink (it cannot instantiate arbitrary objects), and `yaml.unsafe_load`/`full_load` were added as proper sinks. Deserialization FP 24 → 7, overall 58.3% → 61.7%. The residual FPs (codeinj/xpathi/xxe/redirect/etc.) are **not** core sink-model bugs: the engine emits `taint.flows: []` for them, but the circle-ir-ai benchmark harness flags on file-level `hasSink && hasSource` co-occurrence without consulting flows (run-benchmark-python.ts:579). That is a harness-methodology artifact tracked on the circle-ir-ai side.

### CLI

The CLI is `cognium` 5, in [cogniumhq/cognium-mcp](https://github.com/cogniumhq/cognium-mcp) `packages/cli`; CLI changes go there. `packages/cli` here holds only the deprecated `cognium-dev` forwarder (`forward.mjs`, which runs the installed `cognium` with the same arguments) and the GitHub Action (`action.yml`, which installs `cognium`).

## Testing

```bash
# circle-ir (1799 tests, vitest)
cd packages/circle-ir && npm test

# cognium-dev forwarder (bun test)
cd packages/cli && bun test
```

## Adding Analysis Passes

1. Look up the pass in `packages/circle-ir/docs/PASSES.md` for canonical number, rule_id, CWE
2. Create `packages/circle-ir/src/analysis/passes/<rule_id>-pass.ts`
3. Register in `packages/circle-ir/src/analyzer.ts`
4. Add tests in `packages/circle-ir/tests/analysis/passes/`
5. Update `PASSES.md` status to `shipped`

## Configuration

**Taint sources/sinks** are defined in TypeScript (the library never reads files — browser compatibility):
- `packages/circle-ir/src/analysis/config-loader.ts` — `DEFAULT_SOURCES` / `DEFAULT_SINKS`, the canonical registry (`languages: [...]` scopes a pattern to one ecosystem)
- `packages/circle-ir/src/languages/plugins/<lang>.ts` — `getBuiltinSources()` / `getBuiltinSinks()`, for language-specific patterns with no canonical counterpart
- `packages/circle-ir/configs/` — documentation + published export only, **not loaded at runtime** (`npm run config:drift` reports divergence)

**Per-project config** via `cognium.config.json`:
```json
{
  "passes": { "dependencyFanOut": { "threshold": 50 } },
  "disabledPasses": ["naming-convention"],
  "severity": ["critical", "high"]
}
```

## Key Documentation

- `packages/circle-ir/docs/SPEC.md` — Circle-IR 3.0 specification
- `packages/circle-ir/docs/PASSES.md` — Pass + metric registry with CWEs
- `packages/circle-ir/docs/ARCHITECTURE.md` — System design and ADRs
- `packages/circle-ir/TODO.md` — Phase-based action plan
- `packages/cli/README.md` — the `cognium-dev` forwarder and the GitHub Action

## Relationship to Cognium Platform

This repo implements the deterministic layer of **cognium-dev** (the AppSec product). Per the techspec:

- **cognium-dev** = pure SAST, Pillar I only, AppSec buyer
- **cognium-ai** = semantic engine with all 3 pillars (shares same engine, exposes more MCPs)

Raw IR signals available for circle-ir-ai (LLM-enhanced analysis):
- `ir.types`, `ir.calls`, `ir.cfg`, `ir.dfg`, `ir.taint`
- All `SastFinding` objects produced by the pass pipeline (see [`PASSES.md`](./packages/circle-ir/docs/PASSES.md))
- All software quality metrics (see [`PASSES.md`](./packages/circle-ir/docs/PASSES.md))
