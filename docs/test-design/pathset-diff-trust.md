# `path-set-diff` trust boundary — `readTree` confinement, empty-pair, digest binding, stale `pathSet`

> Flow: `@cognium/code-facts` `path-set-diff` capability (`packages/code-facts/src/index.ts`, `src/tree.ts`), the first capability conformis `drivers/static-code` runs and hands to `remedy-class` as `pathSet`. Builds on `dependency-calls-trust` (2026-12-08) and the still-unmerged `remedy-verdicts` branch (`engine/qe-test-architect-2026-12-06-remedy-verdicts`, verdict framing only); this design pins the `path-set-diff` side those suites left thin, plus the stale-reuse defect they did not cover.

## Flow diagram

```
caller (conformis drivers/static-code runStaticCode)
  -> runPathSetDiff({before, after}, {}, {cwe, language})
     -> analysePin(before/after): readTree (sorted, symlinks skipped)
        -> circle-ir analyzeProject + deriveBranchFacts/deriveStableIds/deriveTemplateFacts
     -> pathSetDiff(before.project, after.project, {stableIds, branches, templates})
     -> RunResult { driver, schemaVersion '0.1', capability 'path-set-diff',
                    anchors: [<path key>..., 'site'], environmentDigest }
  -> runRemedyClass(pair, {table}, {cwe, language, scope:'all', outputContext:true, pathSet})
     -> diffFromResult(pathSet)   (capability/schema/site refusals here)
     -> remedyClassOf(diff, ...) (CWE-mismatch refusal lives here, in circle-ir)
```

## Cross-repo & trust boundaries

| Boundary | Producer | Consumer | Contract pinned here |
|---|---|---|---|
| pin pair -> facts | `cognium-dev` `packages/code-facts/src/tree.ts` `readTree` | `analysePin` in `packages/code-facts/src/index.ts` | sorted repo-relative paths; symlinked files **and directories** never followed; excluded dirs skipped |
| `path-set-diff` anchors -> driver | `runPathSetDiff` RunResult (schema `0.1`) | conformis `drivers/static-code/src/index.ts` `runStaticCode` (pins `@cognium/code-facts@0.1.1` on `circle-ir@4.28.0`) | `anchor = path key`, terminal `site` anchor; `inputDigest` over exactly the files the anchor read at both pins (`-` where absent); `site` digest over all files |
| `pathSet` reuse -> remedy | `runPathSetDiff` result | `runRemedyClass(..., {pathSet})` -> `diffFromResult` + circle-ir `remedyClassOf` | capability/schema/site refusals (wrapper) and CWE refusal (circle-ir) exist; **same-CWE different-pair staleness is not refused — defect cognium-dev#1804** |

Untrusted input is the tree itself (a subject checkout): symlink escapes, empty trees, file deletion, and member order are all attacker/CI-controlled shapes, and a stale `pathSet` is a caller bug that must fail closed rather than audit nothing.

## E2E harness design

- **L1-unit** (`readTree`): pure filesystem walk over a `mkdtemp` tree with a linked directory and a linked file pointing outside the root; asserts the exact sorted path list and that outside bytes never appear.
- **L2-hermetic-e2e**: in-process `runPathSetDiff`/`runRemedyClass` over synthetic Java pin pairs (`SQL_BASE` -> `SQL_FIX` bind-parameters fix, still-open pair, empty pair, deleted-file pair, reordered-member pair), reusing the existing suite's `TABLE` shape. No network, no model, no subprocess; exit via vitest.
- **L3**: none needed — the conformis driver wiring (`scope:'all'`, `outputContext:true`, engine pin check) is conformis's own suite; the cross-repo pin is recorded above and the same-CWE stale-reuse case is pinned at this producer boundary.

## Ranked risks

1. **R1 — Symlink escape reads outside the subject.** `readTree` skips symlinks by `lstat`; a linked *directory* is the branch the existing suite (linked file only) never exercised. Following it would analyse files that are not the pinned subject.
2. **R2 — Empty pair reads as "no result".** A pin pair with no files of the language must still emit the `site` anchor with all-zero counts and `complete:true` pins (digest = `sha256:` of the empty join), so a consumer can distinguish "audited, nothing found" from "never ran".
3. **R3 — Digest over-read / under-read.** `pairDigest` hashes exactly the entry's files (source, sink, hops, templates) at both pins with `-` for absence. An unrelated edit must not move a path anchor (only `site`); deleting the sink file must move it.
4. **R4 — Stale `pathSet` joins silently (defect #1804).** `diffFromResult` refuses wrong capability, wrong schema and missing `site`, and circle-ir refuses a CWE-mismatched table — but a same-CWE `pathSet` from *different trees* rebuilds a foreign diff, joins to zero closed paths and reports `sinks:0`. The conformis driver always passes its same-run result, so this needs a caller bug or library reuse across pairs to bite; it must still fail closed.
5. **R5 — Member-order nondeterminism.** `readTree` sorts by path, so two checkouts differing only in on-disk member order must give byte-identical JSON and sorted anchor order with `site` last; otherwise pinned consumer digests churn spuriously.

## Test Case Table

| ID | Title | Risk | Level | Preconditions | Input | Expected assertion | Status |
|---|---|---|---|---|---|---|---|
| TA-pathset-diff-trust-1 | symlinked dir/file outside root never read | R1 | L1-unit | tree `a/A.java`, `b/B.java`; `linked/` dir symlink and `a/Link.java` file symlink into an outside tree holding `Secret.java` | `readTree(root, 'java')` | paths exactly `['a/A.java','b/B.java']`; no file code equals the outside bytes | implemented @ `packages/code-facts/tests/pathset-diff-trust.test.ts` |
| TA-pathset-diff-trust-2 | empty pair is explicit all-zero site | R2 | L2-hermetic-e2e | both pins carry only `readme.txt` | `runPathSetDiff(empty, {}, {cwe:89, language:'java'})` | one `site` anchor; digest `sha256:e3b0c442…` (empty join); `counts` all zero; both pins `pathCount:0, complete:true` | implemented @ `packages/code-facts/tests/pathset-diff-trust.test.ts` |
| TA-pathset-diff-trust-3 | digests bind exactly the files read | R3 | L2-hermetic-e2e | SQLi fix pair; same pair + unrelated `Other.java`; pair with sink file deleted | three `runPathSetDiff` runs | rerun digests identical; unrelated edit keeps path digest, moves `site`; deletion yields `change:'removed', state.after:'absent'` and a different path digest | implemented @ `packages/code-facts/tests/pathset-diff-trust.test.ts` |
| TA-pathset-diff-trust-4 | foreign `pathSet` refused, never joined | R4 | L2-hermetic-e2e | fixed pair + its `pathSet`; CWE-79 `pathSet` on same pair; still-open pair's `pathSet` | `runRemedyClass(fixedPair, {table}, {cwe:89, pathSet})` | CWE-79 rejects `/table is CWE-89, path set is CWE-79/`; same-run reuse matches `S89-1`; different-pair reuse rejects (pinned `it.fails`, cognium-dev#1804) | implemented @ `packages/code-facts/tests/pathset-diff-trust.test.ts` (TA-4b `it.fails` → #1804) |
| TA-pathset-diff-trust-5 | member order never changes the answer | R5 | L2-hermetic-e2e | same SQLi pair + `Other.java`, written in opposite member orders | two `runPathSetDiff` runs | byte-identical JSON; anchors sorted by key with `site` last | implemented @ `packages/code-facts/tests/pathset-diff-trust.test.ts` |

Happy-path `path-set-diff` (removed/guarded/deterministic/unrelated-file) and `remedy-class` row/scope/template/outputContext coverage already exists in `packages/code-facts/tests/code-facts.test.ts` and is not duplicated here; `dependency-calls` trust is `dependency-calls-trust.md`. The `facts@2` Arrow export (`exportFacts2Arrow`/CLI) is deliberately not designed here: `ahmed/code-facts-facts2-arrow` touches exactly those files on an open branch, so Q2(a) skips it this run.

## Runner / CI Wiring

```bash
cd packages/code-facts && npx vitest run tests/pathset-diff-trust.test.ts
cd packages/code-facts && npx vitest run   # full package (existing + 6 new: 5 passed, 1 expected fail)
cd packages/code-facts && npm run typecheck
```

Covered by the existing `test — code-facts` matrix job (root `npm test` fans out workspaces); no new workflow, config, or secret needed. No L3 wiring required.
