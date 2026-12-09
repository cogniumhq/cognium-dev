# Flow: dependency-calls trust boundary (zero-call / uncovered / unattributed / partial / jar refusal)

## Diagram

```
caller tree (one checked-out version) + artifact `group:artifact[:version]`
    → mavenJarPath (version → `<repo>/<group path>/<artifact>/<version>/<artifact>-<version>.jar`)
    → findJar (views.jar | jarPath | Maven repository | nothing)
    → readTree (java; skips node_modules/.git/target/…, never follows symlinks)
    → buildJavaGraph → dependencyCalls(graph, {artifact, jar?} | {artifact})
    → mavenPackages: jar central-directory packages | fallback table | UnknownArtifact
    → rows: covered (≥1 strong test path) | uncovered; unattributed (no/unqualified receiver)
    → site { scheme dependency-calls@0.1, artifact g:a, packages, packageSource jar|table,
             jarDigest?, counts {calls, covered, uncovered, unattributed},
             covered (= every call strongly reached AND no partial file),
             unattributedSites, partial, partialFiles }
    → RunResult { driver: code-facts, schemaVersion 0.1, capability dependency-calls,
                  anchors: call:<file>:<line>:<col> + site, inputDigest per anchor,
                  environmentDigest }
    → consumers: cognium-mcp `dependency_calls` tool (schema pin 0.1, root/allowed-roots
      jail, table-fallback note) and `cognium depcalls -f json` (same engine shape)
```

## Cross-Repo & Trust Boundaries

| Direction | Producer (this repo) | Consumer | Contract file |
|---|---|---|---|
| out | `packages/code-facts/src/index.ts` + `dependency-calls.ts` (`SCHEMA_VERSION = '0.1'`, `DRIVER = code-facts@0.1.0`, `runDependencyCalls`, `capabilities()` includes `dependency-calls`) | cognium-mcp `dependency_calls` tool | `cognium-mcp/packages/mcp-server/src/tools/dependency-calls.ts` (`CODE_FACTS_SCHEMA = '0.1'`, capability + schema refused with reason, `checkPath` jail, `withoutVersion` so a versioned coordinate without a readable jar falls back to the table, `note` when the repository is outside the allowed roots) |
| out | same `runDependencyCalls` result (site envelope + call rows) | `cognium depcalls -f json` | `cognium-mcp/packages/cli/src/engine/graph-facts.ts` (same engine shape, `E02`) |
| in | circle-ir `dependencyCalls`, `mavenPackages`, `mavenArtifact`, `UnknownArtifact` (`packages/circle-ir/src/graph-facts/dependency-calls.ts`, `maven-packages.ts`) | `packages/code-facts` wrapper | jar read from the zip central directory only (no entry inflated); `UnknownArtifact` on bad coordinate / jar with no named-package classes / no jar and no fallback row; corrupt zip throws `not a zip` / `corrupt central directory` |

Trust risks: `covered: true` with `counts.calls === 0` is vacuous truth (no call to be uncovered, no partial file) — a merge rule that reads `covered` alone would bless a bump whose calls were never resolved (e.g. table fallback with zero attributed calls, or an `excludedDirs` that read nothing). `unattributed` is the other half of the verdict: bare simple-name receivers (`new Loader().load()`) and `System.out.println`-style externals are listed there, never silently dropped nor counted as calls. A partial (unparsed) file forces `covered: false` even when `calls === 0`. A refused artifact throws (`UnknownArtifact`) instead of answering "0 calls"; a corrupt zip and a missing/unreadable `jarPath` throw (`ENOENT`/`EISDIR`/`not a zip`) instead of falling back. Every anchor's `inputDigest` binds the jar digest plus exactly the files the anchor read, so a swapped jar or an edited fix moves the bytes a consumer pins (an unrelated file moves only the `site` digest).

## E2E Harness Design

| Level | Model | Fixtures | Assertions |
|---|---|---|---|
| L2 hermetic E2E | `runDependencyCalls` in-process (vitest) on `mkdtemp` trees + synthetic zips (central directory only, no inflation); a fake `$MAVEN_REPO_LOCAL`-style `mavenRepo`; no network, no model | empty-call tree (`Cafe`/`Raw` + reaching test); bare-`Loader` tree (unqualified receiver); `Broken.java` tree (first blocking parse error); two jars differing by one package; same tree plus an unrelated `Other.java` | exact `counts` / `covered` / `packageSource` / `jarDigest` presence, `unattributed[].methodName`, `partial` / `partialFiles[0]` row, `inputDigest` equality vs difference, throw shapes (`UnknownArtifact`, `/java only/`, `ENOENT`, `EISDIR`, `/not a zip/`) |
| L3 | none | bench gates stay in `bench/` + nightly workflows | `needs-runner-wiring`: none — all cases run under the existing vitest suite |

Exit codes: suite green = 0 (vitest). No CLI exit codes involved; this capability has no CLI surface in this repo (the old `packages/cli` source was removed 2026-11-30; the CLI lives in cognium-mcp).

## Ranked Risks

1. **R1 — Vacuous `covered: true` on a zero-call answer.** `covered` is `uncovered === 0 && partial.length === 0`, so a tree with no attributed calls (table fallback, over-broad `excludedDirs`) reports `covered: true`. A consumer that merges on `covered` alone ships an untested bump.
2. **R2 — Unqualified receivers silently dropped.** A bare `Loader` (no import) cannot be attributed to any package; if it vanished instead of landing in `unattributed`, the bump would look fully observed.
3. **R3 — Refusal collapsing into "0 calls".** An unresolvable artifact, an empty jar, a corrupt zip, or a missing `jarPath` must throw (or be refused upstream), never answer `calls: 0, covered: true`.
4. **R4 — Partial file not forcing `covered: false`.** An unparsed file may hide calls; `covered` must stay `false` even when the parsed remainder has no calls.
5. **R5 — Digest not bound to both inputs.** A swapped jar must move every anchor digest; an unrelated-file edit must move only the `site` digest (call digests stable). Otherwise pinned consumers cannot tell a re-resolved artifact from the one they reviewed.
6. **R6 — Non-Java call accepted.** Only `language: 'java'` is supported (circle-ir `java-graph@0.1` receiver types); any other language must throw `java only` rather than return an empty answer.

## Test Case Table

| ID | Title | Risk | Level | Preconditions | Input | Expected assertion | Status |
|---|---|---|---|---|---|---|---|
| TA-dependency-calls-trust-1 | zero-call table answer is vacuous-`covered`, never a green light alone | R1 | L2-hermetic-e2e | tree with no calls into the artifact; `mavenRepo` without the artifact | `runDependencyCalls(tree, {}, {artifact:'org.yaml:snakeyaml', language:'java', mavenRepo})` | `counts:{calls:0,covered:0,uncovered:0,unattributed:0}`, `covered:true`, `packageSource:'table'`, `jarDigest` undefined; design notes the merge rule must also require `counts.calls>0` (or `packageSource:'jar'`) | implemented @ `packages/code-facts/tests/dependency-calls-trust.test.ts` |
| TA-dependency-calls-trust-2 | bare simple-name receivers are unattributed, never calls | R2 | L2-hermetic-e2e | `new Loader().load(s)` with no import; table artifact `org.yaml:snakeyaml` | same call as TA-1 on the `Loader` tree | `calls:0`, `covered:true` (vacuous), `unattributed:2` with `methodName`s `Loader` + `load` on the same file:line, `receiver:'Loader'`; `packageSource:'table'` | implemented @ `packages/code-facts/tests/dependency-calls-trust.test.ts` |
| TA-dependency-calls-trust-3 | unresolvable / unreadable jars are refused with names, never "0 calls" | R3, R6 | L2-hermetic-e2e | empty tree; synthetic empty/corrupt jars; missing dir as `jarPath` | `runDependencyCalls` with (a) unknown artifact, (b) jar with no named-package classes, (c) corrupt bytes, (d) missing `jarPath`, (e) `jarPath` to a directory, (f) malformed coordinate, (g) `language:'python'` | (a)(b) reject `UnknownArtifact` (`/no fallback row/`, `/holds no classes/`); (c) rejects `/not a zip/`; (d) rejects `ENOENT`; (e) rejects `EISDIR`; (f) rejects `UnknownArtifact` `/expected groupId:artifactId/`; (g) rejects `/java only/` | implemented @ `packages/code-facts/tests/dependency-calls-trust.test.ts` |
| TA-dependency-calls-trust-4 | a partial file forces `covered:false` with zero calls and names the blocker | R4 | L2-hermetic-e2e | tree with `Broken.java` (first blocking parse error) and no calls into the artifact | `runDependencyCalls` on the broken tree with the table artifact | `counts.calls:0`, `covered:false`, `partial:['src/main/java/app/Broken.java']`, `partialFiles[0]` = `{file, line:1, column:43, nodeKind:'MISSING ;', parent:'field_declaration'}`; full-suite rerun unaffected (fixture is local to the test) | implemented @ `packages/code-facts/tests/dependency-calls-trust.test.ts` |
| TA-dependency-calls-trust-5 | anchor digests bind the jar and exactly the files read | R5 | L2-hermetic-e2e | `Codec` + reaching test; jar A (one package) vs jar B (two packages); same tree plus unrelated `Other.java` | `runDependencyCalls` twice per variant | same tree + same jar ⇒ byte-identical JSON; jar A→B moves every call `inputDigest` and the `site` digest (`jarDigest` differs); adding `Other.java` keeps every call anchor + digest identical and moves only the `site` digest | implemented @ `packages/code-facts/tests/dependency-calls-trust.test.ts` |

`jar`-happy-path coverage (packages from the repository jar, covered vs uncovered rows, strong-test classification, table fallback with `uncovered` + `unattributed` rows, `views.jar` precedence) already exists in `packages/code-facts/tests/dependency-calls.test.ts` and is not duplicated here; this suite pins the trust boundary around it (vacuous cover, unattributed quarantine, refusal names, partial fail-closed, digest binding).

## Runner / CI Wiring

```bash
cd packages/code-facts && npx vitest run tests/dependency-calls-trust.test.ts
cd packages/code-facts && npx vitest run   # full package (existing + 5 new)
```

Covered by the existing `test — code-facts` matrix job (root `npm test` fans out workspaces); no new workflow, config, or secret needed. No L3 wiring required.
