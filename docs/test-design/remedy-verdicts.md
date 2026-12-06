# Flow: remedy-verdicts (code-facts remedy-class verdict framing)

## Diagram

```
caller pin pair (before/, after/ trees on disk)
    → readTree (java; skips node_modules/.git/target/…, never follows symlinks)
    → analyzeProject + deriveStableIds + deriveBranchFacts (+ templates for java)
    → pathSetDiff {cwe} (keys stable across the change; counts; pins.complete)
    → loadSafeConstructTable (refused whole on any problem → TableRefused, no observation)
    → remedyClassOf (scope closed|all, outputContext?) ⇒ per-sink verdict:
      row id + class | multiple (≥2 rows hold, no class) | unrecognized (+reason) | abstained (+abstainedRows)
    → RunResult { driver: code-facts, schemaVersion 0.1, capability remedy-class,
                  anchors: <pathKey>:sink + site, inputDigest per anchor, environmentDigest }
    → consumers: cognium-mcp dependency/scan tools (schema pin), conformis
      packs/code-security-java fx-observations (REMEDY_PARAMS scope 'all' + outputContext true,
      site.scope/outputContext gates; closedPathSinks vs openPathSinks; byMatch never a pass)
```

## Cross-Repo & Trust Boundaries

| Direction | Producer (this repo) | Consumer | Contract file |
|---|---|---|---|
| out | `packages/code-facts/src/index.ts` (`SCHEMA_VERSION = '0.1'`, `DRIVER = code-facts@0.1.0`, `runRemedyClass`) | cognium-mcp `dependency_calls` / scan tools | `cognium-mcp/packages/mcp-server/src/tools/dependency-calls.ts` (`CODE_FACTS_SCHEMA = '0.1'`, `capabilities()` must include `dependency-calls`, schema mismatch refused with reason) |
| out | same `remedy-class` result, run with `scope: 'all'` + `outputContext: true` | conformis `packs/code-security-java/adapter/fx-observations.mts` | `readSinks` refuses unless `site.scope === 'all'` and `site.outputContext === true`; `sink-not-in-table` / `declaration-not-found` are `unrecognized`, never a pass; `templateChanged` hands guarded-but-view-fixed paths to FX-2 |
| in | circle-ir `remedyClassOf`, `loadSafeConstructTable`, `pathSetDiff` (`packages/circle-ir/src/remedy-class/*`, `path-set/*`) | `packages/code-facts` wrapper | table refused whole (`TableRefused` + problems + digest); `remedy-class: table is CWE-X` on CWE mismatch; unobservable steps (`template-not-read`, `receiver-from`, `guard-without-branch-facts`, `empty`) abstain instead of matching |

Trust risks: `multiple`/`abstained`/`unrecognized` must never be read as a passing row (the wrapper carries `class` only on single-row matches and counts them separately in `site.byMatch`); an anchor's `inputDigest` binds the table digest and the path digest so a re-labelled table or an edited fix changes the bytes a consumer pins; a `pathSet` reused across calls must be same-schema `path-set-diff` with a `site` anchor or it is refused rather than mis-joined.

## E2E Harness Design

| Level | Model | Fixtures | Assertions |
|---|---|---|---|
| L2 hermetic E2E | `runRemedyClass` in-process (vitest) on `mkdtemp` pin pairs; Java trees only; no network, no model | SQLi `Dao.java` base/bind/parse/gone pairs; XSS `Encode.forHtml` writer pair (two-row table → `multiple`); guard-only S22 table on contained path; `receiver-from` table (→ `abstained`); scope `closed` vs `all` on still-open path | exact `match`/`class`/`reason`/`abstainedRows`/`byMatch`/`scope`, `inputDigest` change on table-label edit, throw shapes (`TableRefused`, `/table is CWE-…/`, `/path-set-diff result of schema/`, `/no site anchor/`, `/sink-not-in-table/`) |
| L3 | none | container/bench gates stay in `bench/` + nightly workflows | `needs-runner-wiring`: none — all cases run under the existing vitest suite |

Exit codes: suite green = 0 (vitest). No CLI exit codes involved; this capability has no CLI surface in this repo (the old `packages/cli` source was removed 2026-11-30; the CLI lives in cognium-mcp).

## Ranked Risks

1. **R1 — `multiple` read as a pass.** Two rows hold on one sink (XSS encoder with and without `tainted`); the verdict carries no `class`, and `site.byMatch.multiple` counts it. A consumer that checks `rows.length > 0 ⇒ safe` would pass a contested fix.
2. **R2 — `abstained` read as benign.** An unobservable step (`receiver-from`, template without facts, guard without branch facts) blocks every row; the sink reports `match: 'abstained'` + `abstainedRows[].reason`. Treating "no row held" as "fix adequate" inverts the signal.
3. **R3 — `unrecognized` reasons swallowed.** `sink-not-in-table` (table omits the sink id) vs `no-row-holds` (closed path no row describes) vs `declaration-not-found` (method gone, only `sink-removed`/template rows could hold) decide different follow-ups; collapsing them loses the send-back.
4. **R4 — Digest not bound to both inputs.** Anchor `inputDigest = sha(table.digest + pathDigest)`; editing only the table label/version must move every anchor digest so pinned consumers notice.
5. **R5 — Scope default hides open sinks.** Default `scope: 'closed'` omits sinks of still-open paths; conformis requires `scope: 'all'` and refuses otherwise. A caller that forgets `scope` silently audits a subset.
6. **R6 — Stale `pathSet` reuse across versions.** `diffFromResult` refuses a non-`path-set-diff` capability, a foreign `schemaVersion`, a missing `site` anchor, and a CWE-mismatched table — each must throw, never silently join.
7. **R7 — `guarded`/`templateChanged` closed-path confusion.** A containment-guarded read is observed (handed to FX-2), and a view-only fix rides `change: 'unchanged'` + `templateChanged: true` into both scopes; dropping either flag re-opens or closes the wrong set.

## Test Case Table

| ID | Title | Risk | Level | Preconditions | Input | Expected assertion | Status |
|---|---|---|---|---|---|---|---|
| TA-remedy-verdicts-1 | two rows hold ⇒ `multiple`, no class, `byMatch.multiple` | R1 | L2-hermetic-e2e | XSS writer pair; table with safe + weak rows both holding on `Encode.forHtml` | `runRemedyClass(pair, {table}, {cwe:79})` | sink `match:'multiple'`, `class` undefined, `rows:[S79-1,W79-1]`, `site.byMatch:{multiple:1}` | implemented @ `packages/code-facts/tests/remedy-verdicts.test.ts` |
| TA-remedy-verdicts-2 | unobservable row ⇒ `abstained` with reason, counted | R2 | L2-hermetic-e2e | SQLi bind pair; table whose only row uses `receiver-from` | `runRemedyClass(pair, {table}, {cwe:89})` | sink `match:'abstained'`, `abstainedRows:[{id, reason:'step-not-observed:receiver-from'}]`, `rows:[]`, `site.byMatch:{abstained:1}` | implemented @ `packages/code-facts/tests/remedy-verdicts.test.ts` |
| TA-remedy-verdicts-3 | anchor digest binds table bytes and path bytes | R4 | L2-hermetic-e2e | SQLi bind pair; table T and T′ differing only in `version:` label | `runRemedyClass` with T vs T′ | same `match` (`S89-1`), every anchor `inputDigest` differs; `site.observation.table.digest` differs and equals `loadSafeConstructTable` digest | implemented @ `packages/code-facts/tests/remedy-verdicts.test.ts` |
| TA-remedy-verdicts-4 | `scope:'all'` observes the open sink the default hides | R5 | L2-hermetic-e2e | still-vulnerable pair (before≈after); single-row S89-1 table | default vs `{scope:'all'}` | default: only `site` anchor, `sinks:0`; `all`: one sink `change:'unchanged'`, `match:'unrecognized'`; `site.scope` echoes the request (`closed`/`all`) | implemented @ `packages/code-facts/tests/remedy-verdicts.test.ts` |
| TA-remedy-verdicts-5 | stale `pathSet` and foreign tables are refused, never joined | R6 | L2-hermetic-e2e | valid `path-set-diff` result for the pair | reused `pathSet` with wrong capability / wrong `schemaVersion` / no `site` anchor; table of another CWE | rejects `/path-set-diff result/`, `/path-set-diff result of schema/`, `/no site anchor/`, `/table is CWE-78/` respectively | implemented @ `packages/code-facts/tests/remedy-verdicts.test.ts` |

`unrecognized` reason-shape coverage (`sink-not-in-table`, `declaration-not-found`, `no-row-holds`), the guard-holds path (S22-1), and the `templateChanged` view-fix ride already exist at the circle-ir unit level (`packages/circle-ir/tests/remedy-class/match*.test.ts`) and the `outputContext`/`scope` paths at the wrapper level (`packages/code-facts/tests/code-facts.test.ts`); this suite pins the wrapper's cross-repo verdict framing only, without duplicating them.

## Runner / CI Wiring

```bash
cd packages/code-facts && npx vitest run tests/remedy-verdicts.test.ts
cd packages/code-facts && npx vitest run   # full package (17 existing + 5 new)
```

Covered by the existing `test — code-facts`-style matrix job (root `npm test` fans out workspaces); no new workflow, config, or secret needed. No L3 wiring required.
