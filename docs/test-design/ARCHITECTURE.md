# cognium-dev Test Architecture & SAST Pyramid

> **2026-11-30:** the `cognium-dev` CLI source and its suites were removed from `packages/cli`; the CLI is `cognium`, in [cogniumhq/cognium-mcp](https://github.com/cogniumhq/cognium-mcp). The `packages/cli` rows and paths below describe those removed suites; the CLI's tests now live in that repository.

## 1. System Surfaces & Entry Points

| Surface | Entry | Downstream consumers |
|---|---|---|
| CLI (`packages/cli`) | `cognium-dev scan|recheck|deadcode|reach|entries|depcalls|sbom|metrics` | GitHub Actions (SARIF upload), the label-gated acceptance workflow, local CI |
| Engine (`packages/circle-ir`) | `analyzeProject`, graph-facts, taint passes | CLI, `code-facts`, `cognium-ai` (sibling) |
| Code facts (`packages/code-facts`) | `runPathSetDiff`, `runDependencyCalls`, `runRemedyClass` | CLI graph-facts commands, `cognium-ai` remediation |
| Project profile (`packages/project-profile-detect`) | `detectProjectProfiles` | CLI scan → circle-ir `AnalyzerOptions.projectProfile` |
| HTML index (`packages/html-index`) | route/field extractors | accessibility checks, CLI resource wiring |

MCP server and editor plugin live in **cogniumhq/cognium-mcp** (out of tree); this repo owns the scan engine and CLI wire formats.

## 2. Test Pyramid Inventory

### L1 — Unit & invariant tests

- **circle-ir**: 800+ Vitest/Bun suites — taint passes, stable IDs, resolution, graph-facts, parser recovery, abstain/safe-mirror cases per pass family.
- **code-facts / html-index / project-profile-detect**: Vitest/Bun — pure classifiers, remedy-class matching, Maven/Gradle parse, env/shape resolution.
- **cli**: Bun unit tests — formatters, suppressions, args, registry, recheck algebra, SARIF schema conformance (Ajv vendored schema).

### L2 — Hermetic CLI & contract E2E (in-process Bun.spawn)

- **`packages/cli/tests/e2e.test.ts`**: subprocess scan text/json/sarif, exit codes 0/1/2, profiles, cross-file suppressions, size ceiling.
- **`graph-facts.test.ts` / `depcalls.test.ts` / `recheck.test.ts`**: full CLI loopback on temp trees (TypeScript, Java, Python, Go, OSGi).
- **`symlink-scan.test.ts`**, **`stdout-drain.test.ts`**, **`scan-npm-manifests.test.ts`**: walk safety, pipe backpressure, lockfile context.
- **Remaining**: deeper **project-profile** edge cases beyond the first wire suite.

### L3 — Browser, container & scheduled E2E

- **Bench corpora** (`bench/`, nightly `gates-nightly/`): Juliet, OWASP, CVE gates — long-running; not for short QE sessions.
- **CI on `grace`**: matrix `test — circle-ir|cli|project-profile-detect` + self-scan job names consumed by the acceptance workflow's gate script.
- **L3 blueprint**: Playwright N/A for this repo; container pins live in downstream consumers, not cognium-dev.

## 3. Cross-Repo Wire Contracts

| Sibling | Producer (cognium-dev) | Consumer | Risk |
|---|---|---|---|
| **acceptance workflow** | SARIF 2.1.0, check run names in `ci.yml` | the label-gated acceptance workflow | Invalid SARIF drops entire code-scan upload; renamed checks break gate |
| **cognium-ai** | Shared `circle-ir` version pin, scan JSON/SARIF shape | `cognium-ai` CLI/MCP scan | Schema drift on `project_profile` / severity policy |
| **cognium-mcp** | Engine behavior documented in README | MCP `scan` tool | Exit code & SARIF field parity with CLI |

## 4. E2E Framework Architecture (Hermetic L2)

- **Runner**: Bun `bun test` per package; root `npm test` fans out workspaces.
- **Harness**: `Bun.spawn(['bun','run', cli.ts, ...])` with fixtures under `tests/fixtures` or `mkdtemp` trees; `NO_COLOR=1`.
- **Exit codes**: `0` clean / `1` findings / `2` usage or env (recheck `3` = unknown).
- **SARIF**: vendored OASIS 2.1.0 schema in `tests/fixtures/sarif-schema-2.1.0.json`; hermetic — no network.
- **Grace CI**: self-hosted `grace` runs full matrix; QE agents run package-scoped suites locally before PR.

## 5. Prioritized Flow Backlog

| Priority | Flow | Layer | Status |
|---|---|---|---|
| P0 | `project-profile-scan-wire` | L2 hermetic CLI | Covered |
| P1 | `dependency-calls-trust` | L2 hermetic code-facts | Covered 2026-12-08: vacuous-`covered`, unattributed quarantine, refusal names, partial fail-closed, digest binding |
| P2 | `code-facts-cli-parity` | L2 | `depcalls` covered; remedy-class CLI surface thin |
| P3 | `sarif-github-code-scanning` | L2+L3 doc | `sarif-conformance.test.ts`; upload action wiring needs maintainer CI doc |
| P2 (cont.) | `pathset-diff-trust` | L2 hermetic code-facts + L1 `readTree` | Covered 2026-12-25: symlink-dir confinement, empty-pair all-zero `site`, digest binding (incl. deletion), foreign-`pathSet` refusal (#1804, fixed in #1975), listing-order determinism. `remedy-verdicts` design remains on unmerged branch `engine/qe-test-architect-2026-12-06-remedy-verdicts`; `facts@2` Arrow export skipped this run (`ahmed/code-facts-facts2-arrow` open). |
| P2 (cont. 2) | `pathset-multilang-tamper` | L2 hermetic code-facts (JS/TS/Python wrapper + tampered `pathSet`) | Covered 2026-12-29: JS `ids@0.1` keys across shifts/removal/addition, TS wrapper diff, Python Flask path close — all at the `code-facts` wrapper (prior suites were Java-only). Tampered entry set (dropped/duplicated/rewritten entry, digests intact) is `it.fails`, defect cognium-dev#2008. `remedy-verdicts` design still on unmerged branch `engine/qe-test-architect-2026-12-06-remedy-verdicts`; `facts@2` Arrow export still skipped (`ahmed/code-facts-facts2-arrow` open). |
