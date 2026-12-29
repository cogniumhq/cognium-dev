# `path-set-diff` across languages + tampered `pathSet` — multi-language wrapper keys and the entry-set trust boundary

> Flow: `@cognium/code-facts` `path-set-diff` / `remedy-class` wrapper (`packages/code-facts/src/index.ts`, `src/tree.ts`) over circle-ir (`pathSetDiff`, `remedyClassOf`, `loadSafeConstructTable`). Prior designs pinned Java-only behaviour at this boundary: `dependency-calls-trust` (2026-12-08), `pathset-diff-trust` (2026-12-25, symlink/empty/digest/stale-pair on Java trees), and the still-unmerged `remedy-verdicts` branch (`engine/qe-test-architect-2026-12-06-remedy-verdicts`, verdict framing on Java trees). This design pins the two sides those suites left thin: (1) the wrapper is documented multi-language (`README`: "Languages: Java, JavaScript, TypeScript, Python"; `tree.ts` `EXTENSIONS` per language) yet every code-facts suite used Java trees only, so `readTree` extensions, `analysePin`'s conditional `ids@0.1` wiring and Python pin reporting had no wrapper-level pin; (2) a `pathSet` result handed to `remedy-class` is caller-controlled JSON, and the #1804 foreign-pair refusal compares anchor digests only — it never checks that the supplied entry set still is the set that was digested.

## Flow diagram

```
caller pin pair {before, after} (trees on disk, per language)
  -> analysePin(pin, {cwe, language, excludedDirs?})
     -> readTree(root, language)            (.java / .js,.jsx,.mjs,.cjs /
                                              .ts,.tsx,.mts,.cts / .py;
                                              sorted, symlinks skipped,
                                              excluded dirs skipped)
     -> analyzeProject + deriveBranchFacts
     -> deriveStableIds only where stableIdsSupport(language)   (ids@0.1 keys)
     -> deriveTemplateFacts for java template extensions
  -> pathSetDiff(before.project, after.project, {cwe, stableIds, branches, templates})
  -> RunResult { capability 'path-set-diff', schemaVersion '0.1',
                 anchors: [<path key>..., 'site'], environmentDigest }
     path anchor inputDigest = pairDigest(files the entry read, both pins, '-' absent)
     site inputDigest        = pairDigest(all files read, both pins)
  -> runRemedyClass(pair, {table}, {cwe, language, pathSet?})
     -> diffFromResult(pathSet)      (capability/schema/site refusals)
     -> refuseForeignPathSet         (per-anchor digest comparison — #1804)
     -> remedyClassOf(diff, ...)     (sinks of closed paths; scope:'all' adds open)
```

## Cross-repo & trust boundaries

| Boundary | Producer | Consumer | Contract pinned here |
|---|---|---|---|
| trees -> facts | `cognium-dev` `packages/code-facts/src/tree.ts` `readTree` + `analysePin` | circle-ir `analyzeProject` / `deriveStableIds` in the same package | per-language extensions; `ids@0.1` declaration keys for JS/TS (stable across line shifts at the *wrapper*, not only in circle-ir unit tests); Python paths found with `complete:true` pins |
| `path-set-diff` anchors -> caller | `runPathSetDiff` RunResult (schema `0.1`) | any caller that pins anchors by `inputDigest` (incl. cognium-mcp graph-facts surface, conformis FX observations via remedy rows) | JS/TS key stability across moves; Python byte-identical reruns |
| `pathSet` reuse -> remedy | `runPathSetDiff` result | `runRemedyClass(..., {pathSet})` -> `diffFromResult` + `refuseForeignPathSet` + circle-ir `remedyClassOf` | foreign-pair / wrong-digest / wrong-CWE refusals exist (#1804, `pathset-diff-trust-4`); **entry-set tampering with digests intact does not refuse — defect cognium-dev#2008** |

Untrusted input here is twofold: the subject trees (any supported language; a JS/TS/Python tree must not silently read as an empty Java answer) and the `pathSet` JSON itself (a caller bug or hostile reuse must fail closed, never audit a subset or a duplicate and report it as the pair's remedy verdict). Deliberately out of scope: `facts@2` Arrow export (`ahmed/code-facts-facts2-arrow` open branch touches exactly `src/facts-arrow.ts`/`cli.ts`) and `dependency-calls` (pinned 2026-12-08).

## E2E harness design

- **L1-unit**: none new; `readTree` language extension lists and circle-ir `stableIdsSupport` are covered in their own suites.
- **L2-hermetic-e2e**: in-process `runPathSetDiff`/`runRemedyClass` over synthetic `mkdtemp` pin pairs — JavaScript (`child_process.exec` on `req.query.cmd`: unchanged-under-shift, removed, added-second-handler), TypeScript (same shape, `.ts`, `any`-typed handler), Python (Flask `os.system("echo " + u)` -> quoted/no-sink fix), Java SQLi bind-parameters pair (tamper fixture, same `TABLE` shape as `code-facts.test.ts`). No network, no model, no subprocess; vitest run is the exit signal (0 = green incl. `it.fails` pins for #2008; an `it.fails` turning green fails the suite and names the fix).
- **L3**: none needed; no browser, container or live service sits on this boundary. Consumer-side pins (cognium-mcp schema refusal, conformis `site.scope` gate) are owned by the `remedy-verdicts` design.

## Ranked risks

1. **R1 — Tampered entry set audits a subset (defect, cognium-dev#2008).** `refuseForeignPathSet` compares each *supplied* anchor's digest to the recomputed digest for that name; a dropped entry is never supplied, so nothing mismatches. `diffFromResult` then rebuilds an empty diff and `remedyClassOf` reports `sinks:0, byMatch:{}` — indistinguishable from "nothing was closed", the exact fail-open shape #1804 fixed for foreign pairs. Reproduced by probe: dropping the sole entry, flipping its `change` to `unchanged`, or swapping its `before`/`after` all resolve `sinks:0` with digests intact. Severity is the #1804 class: a caller that truncates or rewrites a cached `pathSet` (the documented reuse pattern) silently loses the remedy verdict.
2. **R2 — Duplicated entry double-counts.** The same entry anchor inserted twice passes every per-anchor digest check and yields `sinks:2, byMatch:{row:2}` for one closed sink — a consumer counting rows overstates the fix. Same root cause and issue as R1.
3. **R3 — Non-Java trees regress invisibly.** `analysePin` wires `stableIds` conditionally (`stableIdsSupport(language)`) and `readTree` extensions per language; a regression there (e.g. JS read as Java extensions, ids dropped) would turn every JS/TS/Python pair into zero paths with `complete:true` pins — a silent empty answer. Circle-ir's own JS ids tests do not cover the wrapper wiring. TA-1..TA-3 pin the wrapper end to end.
4. **R4 — Python findings without Python pins.** A Python pair that loses its only path (`removed`) could be misread if `pins.after.pathCount`/`complete` were wrong; TA-3 pins `pathCount 1->0`, `complete:true`, `flags:[]` on both pins plus byte-identical reruns so the digest a consumer pins cannot churn.

## Test Case Table

| ID | Title | Risk | Level | Preconditions | Input | Expected assertion | Status |
|---|---|---|---|---|---|---|---|
| TA-pathset-multilang-tamper-1 | JS `ids@0.1` keys: unchanged across shift, removed closes, new handler adds | R3 | L2-hermetic-e2e | `src/run.js` `exec('ls '+cmd)` pair; shifted (2 blank lines + comment), fixed (no `exec`), widened (+second handler) trees | `runPathSetDiff(pair, {}, {cwe:78, language:'javascript'})` x3 | shift: 1 entry `unchanged`, `decl.scheme 'ids@0.1'`, after sink line > before line, `counts.unchanged:1`; removal: same anchor, `removed`, `present->absent`; widened: changes `['added','unchanged']`, `counts {unchanged:1, added:1}` | implemented @ `packages/code-facts/tests/pathset-multilang-tamper.test.ts` |
| TA-pathset-multilang-tamper-2 | TS trees diff through the wrapper | R3 | L2-hermetic-e2e | `src/run.ts` `exec` pair, after shifted by 2 lines | `runPathSetDiff(pair, {}, {cwe:78, language:'typescript'})` | ≥1 entry, all `unchanged`/`present->present`; `counts.unchanged == entries`, `removed+added == 0`; both pins `complete:true`, `pathCount == entries` | implemented @ `packages/code-facts/tests/pathset-multilang-tamper.test.ts` |
| TA-pathset-multilang-tamper-3 | Python Flask `os.system` path found and closed, pins complete | R3/R4 | L2-hermetic-e2e | `app.py` before (`os.system("echo "+u)`) / after (quoted, no sink) | `runPathSetDiff(pair, {}, {cwe:78, language:'python'})` twice | 1 entry `removed`, `present->absent`, sink `command_injection`; `counts.removed:1`; pins `before {pathCount:1, complete:true, flags:[]}`, `after {pathCount:0, complete:true}`; rerun byte-identical JSON | implemented @ `packages/code-facts/tests/pathset-multilang-tamper.test.ts` |
| TA-pathset-multilang-tamper-4 | dropped/flipped entry `pathSet` refused, never `sinks:0` | R1 | L2-hermetic-e2e | Java SQLi fix pair + its `pathSet` (1 entry); variants: entry removed, `change` flipped to `unchanged` — digests untouched | `runRemedyClass(pair, {table}, {cwe:89, language:'java', pathSet})` | rejects `/pathSet.*(different\|stale\|mismatch\|does not match)/i` for both variants | `it.fails` @ `packages/code-facts/tests/pathset-multilang-tamper.test.ts` — known defect cognium-dev#2008 |
| TA-pathset-multilang-tamper-5 | duplicated entry `pathSet` refused, never `sinks:2` | R2 | L2-hermetic-e2e | Java SQLi fix pair + its `pathSet` with the entry anchor duplicated | `runRemedyClass(pair, {table}, {cwe:89, language:'java', pathSet})`; untampered control | rejects as TA-4; control resolves `sinks:1, byMatch:{row:1}` | `it.fails` @ `packages/code-facts/tests/pathset-multilang-tamper.test.ts` — known defect cognium-dev#2008 |

Happy-path Java `path-set-diff`/`remedy-class`, foreign-pair and digest refusal, symlink/empty/determinism trust, and `dependency-calls` trust already exist in `code-facts.test.ts`, `pathset-diff-trust.test.ts` and `dependency-calls-trust.test.ts` and are not duplicated here. Probe-only observations folded into #2008 rather than separate cases: `state`-only and `site.counts`-only rewrites are ignored by `remedyClassOf` (it keys off `change` + entry payloads), and `anchors: undefined` / `observation: null` throw bare `TypeError`s instead of the named `pathSet …` refusal — worth hardening with the same fix, not pinned here to keep one defect, one expected shape.

## Runner / CI Wiring

```bash
cd packages/code-facts && npx vitest run tests/pathset-multilang-tamper.test.ts
cd packages/code-facts && npx vitest run   # full package (existing + 5 new, 2 expected-fail)
cd packages/code-facts && npm run typecheck
```

Covered by the existing `test — code-facts` matrix job (root `npm test` fans out workspaces); no new workflow, config, dependency or secret needed. When #2008 is fixed, TA-4/TA-5 `it.fails` must be flipped to plain tests in the same change — vitest fails the suite if an expected-fail suddenly passes, so the pin cannot silently rot.
