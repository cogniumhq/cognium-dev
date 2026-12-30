# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [4.35.1] - 2026-12-30

### Changed

- Lockstep release with circle-ir 4.35.1.

## [4.35.0] - 2026-12-29

### Changed

- Lockstep release with circle-ir 4.35.0.

## [4.34.0] - 2026-12-29

### Changed

- Lockstep release with circle-ir 4.34.0.
- **`cognium` 5.3.2, up from 5.2.0**, as the lowest version the forwarder accepts and as the Action's default `version`. It runs on circle-ir 4.32.0 instead of 4.27.0.

## [4.33.0] - 2026-12-27

### Changed

- Lockstep release with circle-ir 4.33.0.

## [4.32.0] - 2026-12-26

### Changed

- Lockstep release with circle-ir 4.32.0.

## [4.31.0] - 2026-12-25

### Changed

- Lockstep release with circle-ir 4.31.0.

## [4.30.2] - 2026-12-24

### Changed

- Lockstep release with circle-ir 4.30.2.

## [4.30.1] - 2026-12-23

### Changed

- Lockstep release with circle-ir 4.30.1.

## [4.30.0] - 2026-12-23

### Changed

- Lockstep release with circle-ir 4.30.0.

## [4.29.0] - 2026-12-23

### Changed

- Lockstep release with circle-ir 4.29.0.
- **The Action installs a fixed `cognium` by default** (#578). The `version` input defaulted to `latest`, so a workflow pinned to an Action tag still installed whatever npm served at run time. It now defaults to the exact `cognium` version this repository's lockfile installs and CI runs (5.2.0), and a test keeps the two equal. `latest` still works as an explicit opt-in. The install runs with `--ignore-scripts`.
- **The Action scans the repository root by default** (#1633). The `path` input defaulted to `./src`, which fails with exit 2 in a repository without `src/`, and in one with an init-generated `cognium.config.json`, whose `include` globs are relative to the root while `cognium` 5.2 matches them against the scan path. The default is now `.`; set `path: ./src` to keep the old scope.

## [4.28.0] - 2026-12-20

### Changes

- Lockstep release with circle-ir 4.28.0; the forwarder is unchanged.

## [4.27.0] - 2026-12-11

### Changes

- Lockstep release with circle-ir 4.27.0; the forwarder is unchanged apart from the `cognium` dependency moving from `^5.0.0` to `^5.1.1` (#1551).

## [4.26.3] - 2026-12-07

### Changes

- Lockstep release with circle-ir 4.26.3; the forwarder is unchanged apart from `forward.mjs` being committed as executable (#1537), a comment edit and the first release through the tag-based workflow with npm provenance (#1548).
- chore: remove the committed CLI binary and internal references (#1554, #1555).

## [4.26.2] - 2026-12-01

### Changes

- (no commits since last release)

## [4.26.1] - 2026-12-01

### Removed

- **The old CLI source.** `packages/cli/src`, its build script, its tests and its standalone-binary build are gone: the CLI is `cognium`, built in cogniumhq/cognium-mcp. The package still ships `forward.mjs`, the Action, the README and the licence, unchanged.

### Pull requests

- #1515: The old cognium-dev CLI source is removed.
- #1520, #1510, #1458, #1445, #1514, #1511: circle-ir fixes, released in circle-ir 4.26.1.
- #1519, #1518, #1517, #1516, #1512: dependency bumps, docs and repository housekeeping.

## [4.26.0] - 2026-11-29

### Changes

- feat(cli): cognium-dev forwards to cognium 5 (DO NOT MERGE before cognium 5.0.0 is published) (#1492)

### Changed

- **cognium-dev is now cognium (forwarding release).** This last `cognium-dev` release depends on `cognium@^5`, runs it with the same arguments (`list-passes` becomes `passes`), prints one stderr line naming `npm i -g cognium` (`COGNIUM_DEV_NO_NOTICE=1` silences it) and exits with its exit code. The package ships only `forward.mjs`, the Action, the README and the licence; the programmatic API is gone (use `circle-ir`). The Action (`packages/cli/action.yml`) keeps its path and inputs and installs and runs `cognium`; its `version` input is now the `cognium` version. After this release every `cognium-dev` version is deprecated, and the CLI source in `packages/cli/src` is removed one release later.

## [4.25.0] - 2026-11-28

### Added

- **`scan`: a JSX `href` finding in a project on React 19 or later is reported at `low`.** When circle-ir tags a flow `react-19:javascript-url-blocked` (the project's manifest puts `react-dom` or `react` at 19 or later, which blocks `javascript:` URLs in `href`), the finding's severity is `low` (SARIF `warning`) and its message ends with "— React 19 and later block `javascript:` URLs in `href`".
- **`scan`: taint findings list the assignments that carry the value.** A taint finding whose flow records them (circle-ir `TaintFlowInfo.steps`) has JSON `steps: [{ file, line, note }]`: the assignments between the source and the sink, and for a finding mirrored from a cross-file path the call that hands the value to the sink's file. SARIF `codeFlows` list them between source and sink, and a cross-file path's code flow names each carrying assignment by its note (`` `data` holds the tainted value ``).
- **`scan` reports `idor` findings (CWE-639, medium).** circle-ir's new `idor` sink type (a Flask route that deletes or changes a record loaded by its path id with no ownership check) is reported with CWE-639 and medium severity, with its source in JSON and SARIF `codeFlows`.
- **`scan`: pass findings that follow the value themselves carry its trace.** A finding whose pass records where the untrusted value is read and what it passes through (circle-ir `SastFinding.source` / `steps`, set by `prototype-pollution` and `redos-regex-literal`) has JSON `source: { file, line }` and `steps: [{ file, line, note }]`, and its SARIF result has `codeFlows` running source → steps → finding, like a taint finding.
- **`scan` reads Vue single-file components (`.vue`).** A folder of `.vue` files no longer reports "No supported files found"; `--language vue` selects them. circle-ir analyses their `<script>` / `<script setup>` blocks and reports a raw-HTML template binding (`v-html`, `:innerHTML`) fed by the script's input as XSS at the binding's line.
- **`scan`: the report names skipped files and carries each taint finding's trace.** Files the walk finds but no analyser handles are counted by extension (`.properties` / `.plist` resources, dot-files and files left out by `--language`, include/exclude or `--exclude-tests` are not counted): JSON `summary.unsupportedFiles` and `summary.unsupportedFilesByExtension` (`{ ".vue": 1 }`), a SARIF `note` notification with reason `unsupported-files` and the counts in its `properties`, and a stderr line when nothing was analysed (and in `--verbose` text summaries). A scan with no supported files still writes its JSON or SARIF report (and any `-o` file), now with those counts. A finding built from a taint flow carries `source: { file, line }` in JSON (the message is unchanged); `file` is the source's own file for a cross-file path mirrored onto its sink file. In SARIF every taint result, per file and cross-file, has `codeFlows[0].threadFlows[0].locations` ordered source → hops → sink, each with its artifact, `region.startLine` and a short message. Template-engine findings are reported as `template_injection` with CWE-1336 and critical severity.
- **`scan`: a Java path-traversal finding from the tool's own arguments says so.** When circle-ir tags a flow `tool-arguments:local-input` (`main`'s `String[]`, a commons-cli option, a Mojo `@Parameter`), its message ends with "— input from the tool's own arguments (lower risk for a local tool)" in text, JSON and SARIF, and it carries the tag. Severity is unchanged. A cross-file path from such a source shows the same note in text and SARIF, and the tag in JSON and SARIF `properties.tags`. Where flows from other sources reach the same sink, the finding keeps the plain message.
- **`scan --include-speculative` reports the speculative rules.** The new flag sets circle-ir `includeSpeculative`, so pass findings marked `confidence: 'medium'` / `'low'` and flows tagged `speculative` are reported; without it they are not. The `idor` findings above are speculative and need the flag. A directory scan also passes circle-ir the models the project gives an owner (`pythonProjectOwnedModels`), which the IDOR rule requires.

### Pull requests

Every pull request merged since `circle-ir-v4.24.0`, newest first.

**CLI**

- #1504: Directory scans give circle-ir each JS/TS module's ORM evidence, so a mass-assignment finding needs a model or repository. Lands #1499, #1500 and #1503.
- #1501: A JSX `href` finding in a project on React 19 or later is reported at `low`.
- #1498: `scan --include-speculative` sets circle-ir `includeSpeculative`.
- #1496: Taint findings list the assignments that carry the value.
- #1494: `scan` reports `idor` findings (CWE-639, medium).
- #1490: `scan` reports `improper_type_validation` findings (CWE-1287, low).
- #1482: Package description, keywords and README carry the current public copy.
- #1478: Pass findings that follow the value carry its trace.
- #1475: `scan` reads Vue single-file components (`.vue`).
- #1474: Reports name skipped files; SARIF carries code flows.
- #1469: A Java path-traversal finding from the tool's own arguments says so.

**circle-ir 4.25.0 (changes what `scan` reports)**

- #1505: flask-apispec and `**kwargs` webargs sources; `fs/promises` path sinks; logging only a value's shape is not log injection.
- #1502: Template names and files are not template injection; Express `sendFile` options in a variable; the NestJS decorator scan; a Node CLI's own arguments are tagged.
- #1495: Mass assignment survives field edits on the body; stored XSS through imported database accessors and multi-line templates.
- #1488: JS/TS controller modules and module-level service instances are followed across files.
- #1477: JS/TS taint follows module helpers; h3 inputs; NestJS handler returns.
- #1476: FastAPI and webargs inputs are taint sources; sqlx query sinks.
- #1473: Taint follows calls through constructor-injected services.
- #1444: Java: JNDI LDAP sinks are scoped to Java only (#1433).
- #1472: Java: Maven tag names are matched exactly, and only a no-argument `execute()` is a goal.
- #1470: Java: Maven packaging is read per module, and plugin goals are entry points.

**Elsewhere in the repository (tests, CI, tooling, docs; nothing shipped)**

- #1491: circle-ir exports its pass registry as code; `scan` output is unchanged.
- #1484: Docs: the research-mode note points at the current proof page.

## [4.24.0] - 2026-11-26

### Added

- **Text output: a quality finding leads with its rule title.** A non-security finding's line reads `Dead code [dead-code] (Low) …` instead of `dead-code (Low) …`; the rule id stays beside the title. Security findings, JSON and SARIF ids are unchanged; JSON `rule_title` and SARIF `shortDescription.text` pick up the new titles.
- **`scan -f json`: every finding names its rule.** Each entry in `results[].vulnerabilities` gains `rule_id` (the same value as that finding's SARIF `ruleId`: the sink type for a taint flow, circle-ir's `rule_id` for a pass finding, e.g. `variable-shadowing`) and `rule_title` (a short title, e.g. `Variable shadowing`). Each `cross_file_taint_paths` entry gains `rule_id` `cross-file-<sink>` and its `rule_title`. Existing fields and ids are unchanged. In SARIF, a rule's `shortDescription.text` is now that title (it repeated the rule id before); `ruleId`, `id` and `name` are unchanged.
- **`scan`: `*.plist` property lists are scanned for hardcoded credentials (#1311, React Native / Expo).** A directory scan now collects `*.plist` files with the same skip rules as `*.properties` (dot-directories, skipped directories, `--exclude-tests`, config `exclude`, 1 MB cap) and reports circle-ir's `hardcoded-credential` findings in them, for example an API key in `ios/<App>/Info.plist`. Firebase's public client identifiers in `GoogleService-Info.plist` are reported as `low`, not `critical`; another key on the same line keeps its severity. `--disable-pass scan-secrets` turns it off. A single `.plist` given as the scan path is not scanned.

### Changed (breaking)

- **Usage and configuration errors exit `2` instead of `1`, in every command.** This covers a bad `-f`/`--format`, `--severity`, `--threads` or `--language` value, a missing path argument, an unknown command, a malformed `cognium.config.json` or an invalid `severity` in it, `deadcode`/`reach`/`entries`/`depcalls` option errors, `sbom` option errors and `sbom` finding no manifests. Old: exit `1`, the same code as "security findings present". New: exit `2`, with a one-line `Error: …` on stderr. Exit `1` now means only that `scan` found security findings, or that the `recheck` no-new-high rule failed. Analysis results keep their exit codes (0, 1 for findings; a partial run exits by its findings). `--help` has an EXIT CODES section. A script that treated `1` as "findings" no longer sees a typo as findings; a script that expected `1` on a bad option must expect `2`. Refs #1306
- **Unknown options are refused with exit `2`.** Each command accepts the options it reads (plus `--help`, `--version` and `--log-level`); anything else stops with `Error: unknown option '--x' for 'scan'` before any work is done. Old: the option was ignored and the command ran (exit `0` or `1` by its result), so `--severty high` ran a full scan at the default severity. New: exit `2`. Every option `--help` documents is still accepted. Refs #1306

### Fixed

- **`scan`: a Java helper's print to a response-backed `PrintStream` is reported as xss with any `--threads` (circle-ir fix).** A directory scan passes circle-ir's project-wide `javaOpensResponseStream` to its per-file workers, so a servlet that wraps `resp.getOutputStream()` in a `PrintStream` and hands it to a helper in another file keeps the helper's `xss` finding and its cross-file path. Old: the worker pool (the default, 4 threads) judged each file alone and dropped them.
- **`scan`: a file in a directory scan that cannot be read is reported as not analysed instead of ending the scan.** Old: one unreadable file (no read permission, or removed after the file walk) stopped the whole scan with `Analysis failed EACCES …`, exit `2` and no JSON or SARIF report. New: the other files are analysed; the file is an `[ERROR]` in text output, a `results[].error` in JSON (`could not read the file (EACCES); file skipped`) and a SARIF `error` notification with `reason: analysis-error` at its location, so `executionSuccessful` is false. The run exits by its findings. Refs #1306
- **SARIF: every file a project scan was asked to cover but has no result for is named in `invocations[0].toolExecutionNotifications`, at its own location.** Files past the project size ceiling were never read and appeared only in a run-level count ("analysed 7 of 18 files"), so each unread file read as clean; each is now a `warning` with `reason: project-size-ceiling` that names `--max-project-source-chars`. A file read but left out of `analyzeProject`'s results is an `error` with `reason: analysis-error` ("the analyser returned no result for it"). Either makes `executionSuccessful` false, as timed-out and failed files already did. Refs #1306
- **`sbom`: a `<!--` inside a `<![CDATA[ … ]]>` section of a `pom.xml` or Tycho `*.target` no longer hides the dependencies after it (circle-ir fix).** An unterminated comment or CDATA section is read as running to the end of the file and is reported on stderr as `Warning: <manifest>: unterminated XML comment at line N …`.
- **A valueless or missing `-p`/`--profile` is a usage error (exit `2`), in `scan`, `sbom` and `metrics`.** Old: `--profile` with no value, or naming a file that does not exist, was ignored and the command ran without that config. New: `Error: --profile requires a config file path` or `Error: --profile: config file not found: <file>`. The `sbom` usage line and `--help` now list `-p, --profile <file>`.
- **`scan`: `.mts` and `.cts` files are scanned as TypeScript (#1390).** The CLI's extension map skipped them, unlike circle-ir's `detectLanguage`, so a directory scan left them out.
- **`scan`: the Bash `predictable-temp-file` rule reports CWE-379 instead of CWE-377 (#1391, circle-ir fix).** It maps to CWE-379 (Creation of Temporary File in Directory with Incorrect Permissions), since 377 is deprecated in CWE 5.0. A `--exclude-cwe CWE-377` no longer hides it; use `CWE-379`.
- **`scan`: file names in text output and in `Not scanned` warnings are written with control characters escaped (`\x1b`, `\x0a`, bidirectional overrides as `\u{202e}`), so a file named with an escape sequence or a newline cannot recolour the terminal or forge an output line.** The same holds for the scan and metrics progress lines, `metrics` text output, the `--file-timeout-ms` stop message, the `graph-facts` text reports (dead code, removal reach, entry points, dependency calls and their `partial:` list), the warning for an oversized registering file and the project-profile folder names; direction marks and the Unicode line and paragraph separators are escaped too. JSON and SARIF output are unchanged. Refs #1305
- **`entries` and `reach` text reports: HTTP route methods and paths are escaped the same way.** They come from string literals in the scanned source, so a route such as `"/a\u001b]0;x\u0007"` is printed as `/a\x1b]0;x\x07` instead of reaching the terminal raw. JSON and SARIF output are unchanged.
- **`scan` text output: each finding's message and the reason after `[ERROR] <file>:` are escaped the same way.** A message can quote a file name or scanned text, and an error reason can quote the path that could not be read (`ENOENT: … open '<path>'`), so neither can now write a control character to the terminal or start a forged line. JSON and SARIF output are unchanged. Refs #1305
- **`sbom`: reads the `exclude` patterns of `cognium.config.json` (or `-p`/`--profile <file>`), so a manifest under an excluded path adds no components (#1388).** `include` is not applied: it lists source files such as `src/**/*.ts`, not manifests. A malformed config now makes `sbom` exit `2`, as it does for `scan`.
- **`scan`: env in `spawn` options is no longer command injection, and argv with no shell reports at medium.** A flow tagged `argv-no-shell:argument-injection` is reported at medium, like a library-API-surface flow.
- **`scan`: the entry-path gate no longer drops findings in an Express handler that a router registers as a default import under another name, through an `index.ts` re-export, as `handlers.run`, or inside an array of handlers (Refs #1323, follow-up to #1331; circle-ir fix).**
- **`scan`: a directory scan runs the per-file phase on `--threads` worker threads (#1324).** `--threads` (default 4, capped at the number of CPUs and the number of files) now applies to directory scans. Each file is analysed on a worker, and the results are merged in the original file order before the cross-file phase, so the output is the same as with `--threads 1`, which keeps the in-process path. A timed-out file is reported as before. A file whose analysis throws is reported as not analysed and siblings still run (cognium-dev#1351). If a worker cannot start or exits, its files are analysed on the main thread.
- **`scan`: files that were not fully analysed, budget cuts and entry-path gate drops are reported, not silent (#1306, part 1).** SARIF now always has `runs[0].invocations[0]`. `executionSuccessful` is false when a file was not analysed (an analysis error or `--file-timeout-ms`) or when the cross-file budget or the project size ceiling cut the run. Each case is a `toolExecutionNotifications` entry with a level, the file location (plus the first error line for a parse error) and `properties.reason` (`analysis-error`, `file-timeout`, `parse-error`, `cross-file-budget`, `project-size-ceiling`). A parse error is a `warning` and the run stays successful. Before this change a scan where every file timed out wrote no `invocations` and 0 results, so it looked clean. JSON adds `results[].parse_errors`, `summary.filesWithParseErrors` and `summary.executionSuccessful`. Text output marks partly parsed files `[PARTIAL]`, and the stderr status line counts files not analysed and files with syntax errors in every format. The cross-file budget warning names `--cross-file-budget-ms`. S4 skipped-path notifications are unchanged.
- **`scan`: findings that the `require-entry-path` gate drops are counted.** They appear as a text line, as `summary.entryPathDropped` and as a SARIF `note` (`entry-path-gate`), each naming `--disable-pass require-entry-path`. They do not affect `executionSuccessful`, and they are not reported when `--category` leaves out security.
- **`scan`: a scan with no supported files writes a valid, empty report.** JSON and SARIF are written to stdout or `-o`, and text is written with `-o`. The SARIF has no results, `executionSuccessful: true` and a `no-files` warning. Exit 0. The bundled Action's SARIF upload no longer finds a missing file.
- **`scan`: results follow circle-ir 4.24.0.** Most changes remove false positives (supertest `request(app)` ssrf, `escapeIdentifier` and anchored allowlist guards in JS/TS, Python `re.fullmatch` guards, Java `Set.contains` guards on deserialization, the wiki `render` xss row outside Java, bare-parameter proximity pairs in JS/TS, `orphan-module` on `.mjs` / `.cjs` / `.mts` / `.cts` imports). Rust actix `body(format!(…))` now also reports `format_string`, and TypeScript `export default = { handler }` channel handlers are reported like their JavaScript form. A very large Python file no longer overflows the stack. See the circle-ir changelog for each change.

### Pull requests

Every pull request merged since `circle-ir-v4.23.0`, newest first.

**CLI**

- #1465: Every quality rule has a plain-words title; text output leads a quality finding with it.
- #1464: Java: the `PrintStream` xss guard is decided per project, not per file.
- #1450: `orphan-module` judges JavaScript and TypeScript files only.
- #1459: `scan -f json`: every finding names its rule (`rule_id`, `rule_title`).
- #1427: Text output escapes finding messages and error reasons (#1305).
- #1436: The Firebase plist downgrade follows the key name; one message per key.
- #1419: An unreadable file in a directory scan is reported, not fatal.
- #1407: React Native / Expo: `.plist` files are scanned for secrets (#1311).
- #1403: SARIF names every unanalysed file, not only a run-level count.
- #1401: CDATA-safe one-pass XML comment stripping in the pom and Tycho parsers.
- #1400: `entries` and `reach` text reports escape HTTP route paths (follow-up to #1394).
- #1394: Text output escapes control and bidirectional characters in file names (#1305).
- #1393: Review follow-ups to #1390, #1391 and #1392.
- #1392: `sbom` accepts `-p` / `--profile`.
- #1389: `sbom` honours the `exclude` list in `cognium.config.json`.
- #1358: `env` in `spawn` options is not command injection.
- #1362: Keep scanning other files when one file's `analyze()` throws (Refs #1351).
- #1354: Usage and configuration errors exit 2; unknown options are refused.
- #1342: Default, re-exported, member and array Express handlers resolve as route entries.
- #1334: Directory scans run the per-file phase on `--threads` workers.
- #1321: SARIF reports unanalysed files, timeouts and gate drops (#1306).

**circle-ir 4.24.0 (changes what `scan` reports)**

- #1461: `orphan-module` counts `<script src>` references and skips minified files.
- #1413: A partial parse reports `partial` and keeps its declarations (#1307).
- #1452: Java: a hardened XML factory also clears the inter-procedural xxe flow.
- #1462: Java: a print to a `PrintStream` or a logger is not xss.
- #1453: Java: a receiver typed outside the file does not bind to a same-named method.
- #1460: `ImportGraph` resolves `.mjs`, `.cjs`, `.mts` and `.cts` imports, so `orphan-module` has fewer false positives (#1457).
- #1417: Java: calls in field initializers are attributed to `<clinit>` / `<init>`.
- #1440: `String.raw` as a template tag is not a SQL `raw()` sink (Refs #1431).
- #1447: Java: `db_input` sources need a `ResultSet` or `RowSet` receiver.
- #1451: JS/TS: proximity-only pairs whose source is a bare parameter or constructor field are dropped when flows are known (#1434).
- #1414: A caught error is not the request value (#1305).
- #1448: The absolute-path / `..` guard reads multi-line imports and skips regex literals.
- #1449: Stable finding ids (Refs #1443).
- #1441: The wiki `render` xss sink row is scoped to Java (Refs #1432).
- #1411: Sources in `__mocks__` do not taint production sinks (Refs #1311).
- #1418: Dead code: a module-level field follows its module (#1311).
- #1415: `module-side-effect` ignores a local named `http` (#1305).
- #1416: `path_traversal` credits an absolute-path and `..` guard (#1305).
- #1439: The two juice-shop ReDoS removals from #1121 are recorded as intended (#1314).
- #1429: `export default = { handler }` counts as a channel export (#818).
- #1424: A discarded `JSON.parse(req.body)` is not insecure deserialization (Refs #1332).
- #1409: JS/TS: a number cannot forge a log entry (`log_injection`, #1305).
- #1406: Java: enum members, constructors and records are extracted (#1308).
- #1405: Java: method references are call sites in `ir.calls` (Refs #1308).
- #1408: React Native / Expo platform test files are test files for the test-to-production taint gate.
- #1402: The declared-version index reads comments with CDATA in mind; an unterminated CDATA is never read.
- #1398: `parseMavenDependencies` strips XML comments before reading the pom.
- #1396: Linear-time `def` / `func` header patterns in the no-op helper check.
- #1395: A pom `<dependency>` `${property}` version resolves from the pom's own `<properties>`.
- #1390: `detectLanguage` maps `.ts`, `.tsx`, `.mts` and `.cts` to TypeScript.
- #1391: `predictable-temp-file` reports CWE-379 instead of the deprecated CWE-377.
- #1384: Java: no duplicate `Class.forName` deserialization finding (#1349).
- #1382: JS/TS: subscribe-callback taint reaches an instance method (#1381).
- #1376: Java: drop `Class.forName` deserialization in a CLI `main` file (Refs #1349).
- #1379: Java: `log_injection` on SLF4J messages built by concatenation (Refs #1378).
- #1124: JS/TS: an interprocedural flow takes only a source that can reach the call (#1121).
- #1360: A JSON response is not an xss sink.
- #1356: Python: DRF ViewSet verbs come from the `as_view()` map only.
- #1361: A file read does not taint its own path argument.
- #1357: Hono `c.req.query()` is not a SQL sink.
- #1353: Java: a heap-field source respects a strong update.
- #1366: Dead code: module and field verdicts follow their members (Refs #1288).
- #1365: Jest `__mocks__` entries when `jest-expo` or a Jest config is present.
- #1364: Python: a `re.fullmatch` guard before `subprocess` is credited (Refs #1347).
- #1359: A numeric helper returns a clean value for SQL and command sinks; Hono `c.env` is not request data.
- #1363: Java: a `Set.contains` allowlist guard also clears `deserialization`.
- #1355: Python: range-guard sanitizer fan-out is capped, so very large files no longer overflow the stack (#1350).
- #1352: Python: Django `include()` prefixes compose; DRF verbs and prefixed string literals are read.
- #1344: `TsCallGraph` emits class heritage (`extends` / `implements`) references (Refs #1343).
- #1341: Navigation records `exports.X` / `module.exports.X` reads as references (#1340).
- #1339: Performance: block bindings are memoized in TS call edges (#1338).
- #1335: JS/TS: anchored allowlist reject guards clear cmdi, xpathi, sqli and xss (Refs #1332).
- #1337: Navigation resolves `call` / `apply` / `bind` through receiver methods (#1336).
- #1333: `escapeIdentifier` is a SQL injection sanitizer (Refs #1332).
- #1331: Imported Express handlers are entry points (Refs #1323).
- #1330: JS: no `ssrf` on supertest `request(app)` (#1326).
- #1329: A private `#map = new Map()` field is an in-memory Map receiver (#1325).
- #1322: TypeScript: import types in call type arguments are benign parse errors.
- #1317: Rust: actix `body(format!(…))` reports a `format_string` flow.

**Elsewhere in the repository (tests, CI, tooling; nothing shipped)**

- #1463: Record the tree-sitter Go and JavaScript grammar versions from the wasm files.
- #1437: Test: built-CLI fixture for a Java cookie case (Refs #1313).
- #1426: Tests: lock the JS `trust_boundary` safe cases (Refs #1371).
- #1423: Mark the vendored tree-sitter wasm files as third-party.
- #1422: Test design: recheck scenarios for regex-related cases.
- #1377: Tests: more coverage of the file watchdog and CLI option helpers.
- #1387: CI: the pull-request scan SARIF step runs single-threaded too.
- #1385: CI: the pull-request scan compare runs single-threaded to avoid parse timeouts.
- #1386: CI: Dependabot skips TypeScript major updates until typescript-eslint supports them.
- #1383: Test: the CLI locks an SLF4J concatenation `log_injection` case (#1378).
- #1369: Test design: project-profile scan wiring scenarios.
- #1380: Tests: lock the Java regression manifest's true-positive anchors (Refs #1349).
- #1373: Dev dependencies: tooling group updates.
- #1374: Dev dependencies: eslint group updates.
- #1375: Dependencies: postcss 8.5.32 → 8.5.33 (html-index).
- #1368: List the paths automated fixes must not edit.
- #1367: Add a root `cognium.config.json`.
- #1345: Test: lock the `super.update` call site after cross-file heritage (#1343).
- #1319: CI: the rc-tag job no longer uploads an empty SHA256SUMS.

## [4.23.0] - 2026-11-19

### Fixed

- **`recheck`: successors of anonymous handlers are matched by call-site anchor (#1287).** A `gone` verdict whose anonymous/inline handler was re-keyed (e.g. an import inserted above it) now resolves its successor declaration by the handler's call-site anchor, so an import-plus-real-fix reads the correct reason instead of `declaration-removed`.

### Tests

- **Lock flow-combo JS/Java XXE/xpath regressions for #1244 (#1294, #1295, #1296, #1297, #1298, #1299, #1300, #1302).** Built-CLI regression tests pinning flow-combo cases c02/c03/c04/c05/c06/c11/c13 (JS xxe) and c04 (Java xpath). No runtime behavior change.

Note: #1283 (CI: cognium-ai regression scan, advisory) and #1284 (CI: engine bench regression check) are repository-CI changes, not cognium-dev CLI runtime; include only if this file lists CI. #1286 (chore: mark bench/.claude third-party for the Loop) is a chore.

## [4.22.0] - 2026-11-16

### Changes

- fix(recheck): verdicts per flow inside a key (#1265)
- fix(recheck): carry a finding across files when its move is evidenced (#1263)
- feat(circle-ir): prototype-pollution (CWE-1321) for JS/TS (#1251)
- feat(circle-ir): missing-auth-middleware (CWE-862) for JS/TS (#1254)
- feat(circle-ir): hardcoded-secret-argument (CWE-798) for JS/TS (#1253)
- feat(circle-ir): redos-regex-literal (CWE-1333) for JS/TS (#1250)
- fix(circle-ir): JS/TS weak crypto through crypto named imports and aliases (#1249)

## [4.21.1] - 2026-11-15

### Changes

- fix(circle-ir): JS/TS template_injection (CWE-1336) credits a fixed template (#1252)

## [4.21.0] - 2026-11-15

### Changes

- test(cli): recheck re-key cases for CWE-601 and CWE-502 (JS and TS)
- test(cli): eslint-disable on v12_stored gates fixture (Refs #1148)
- test(cli): gates-nightly v12_stored variant XSS via built CLI (Refs #1148)
- test(recheck): name the Java survival tests by what they cover
- fix(recheck): identify parameter sources by the parameter; sanitized-by only for new sanitizers
- feat(circle-ir): csrf-samesite-none-session (CWE-352) for JS/TS
- recheck: a finding whose declaration key moved is still-present (or unknown), never gone (G1)
- feat(circle-ir): sensitive-data-in-log (CWE-532) for JS/TS
- fix(#1149): scan JS taint binds per-assignment; drop require in gate fixture
- fix(js): JSON.parse(req.body) field flows to SQL sink (#1149)
- test(cli): gates-nightly IL-57 rust JSON→yaml deser (Refs #1150)
- fix(circle-ir): narrow #817 shell intake to sync execSync PAT shape
- fix(circle-ir): cve-intake exported shell handlers keep command_injection (#817)
- fix(circle-ir): cache_poisoning on the cve-intake parameter shapes, with a built-CLI test (#900)
- chore(cli): suppress self-scan cache_poisoning on in-process Map caches
- fix(cli): S4 — never follow symlinks in the file walk; a bad link is reported, not fatal
- fix(circle-ir,cli): S3 — exponential regexes, a hard bound behind --file-timeout-ms, regex lint in CI
- fix(java): field-carried Commandline argv at execute (#1199)
- feat(circle-ir,cli): facts@2 is the default fact schema
- feat(cli): recheck verifies a fix — --expect-gone, parse guard, evidence, --changed-from (R1–R4)
- fix(java-graph): review — linear XML read, narrower constructor rooting
- fix(facts@2): names in registering files are not registration rows
- feat(java-graph): entries from registering files passed in as text
- feat(circle-ir,cli): facts@2 follow-ups — TS graph facts, call.declaring, --facts-scheme (#1139)
- fix(#900): restore Map.get SQL suppression; add cache_poisoning CLI maps

## [4.20.0] - 2026-11-06

### Changes

- feat(cli): `entries --facts-arrow <dir> --facts-scheme facts@2` (Java only); default stays facts@1, so `--facts-arrow` alone writes what it wrote before (#1139)
- feat(circle-ir): facts@2 schema file, ids@0.1 file kind and opt-in Java emission (#1111)
- fix(graph-facts): Class.forName registrations: scope by from, resolve local constants, bound by use (#1092) (#1096)
- fix(cli): write graph-fact JSON reports in pieces, not one string (#1079) (#1091)
- fix(cli): same scan on every run under Bun (#1032) (#1033)
- fix(circle-ir): SBOM reads maven-dependency-plugin artifactItems and Tycho *.target Maven locations (#1077) (#1089)
- fix(cli): standalone binary ships web-tree-sitter.wasm; CI smoke-runs it (#1034)
- chore(deps-dev): Bump @types/node (#1083)
- facts@1: flow filled on fixed-width ids@0.1 node ids (stable-ids 1a); multi-level native key sort
- facts@1: reconciled contract (sets, no nulls, hex, di), unique keys, columnar emitter
- facts@1 schema (proposed) and Arrow emission behind emitFacts / --facts-arrow
- fix(circle-ir): js-yaml load on js-yaml >= 4 or with a safe schema is not a deserialization sink (#1068)

### Fixed
- **`recheck`: verdicts per flow inside a key** (report `cognium-recheck@0.4`; `@0.3`, `@0.2` and `@0.1` baselines are still read). The key is `cwe|file|declaration|rule`, so several flows of one rule in one method (two SQL sinks in one handler) share it, and the report kept only the first: fixing one flow while another stayed read `still-present` with nothing more, and a refactor that lost one of two flows, or a new flow of the same rule in the same method, was invisible. A finding now lists every distinct flow under its key (`flows: [{identity, line, evidence}]`, `identity` a hash of the flow identity, present when the key holds more than one). A verdict on a key that is still reported compares the key's flows (`flows: [{identity, verdict, line, sink}]`, each `still-present`, `gone`, `changed` or `new`): some baseline flows gone and others remaining is `still-present` with `partial: true`; a new flow of the same rule in the same method is a separate `new-high` / `new-other` entry with `newFlow: true` and the key, so it counts in `summary.newHigh` and fails the no-new-high rule. A flow whose sink, source or sanitizers were edited without being removed pairs with the edited after flow as `changed` (same sink code first, then line order), never `gone`. `--expect-gone` passes only when every flow of the key is gone; a partial fix fails with `reason: partial-fix` and `flows: {gone, remaining, new}` on the target. A key whose first flow was fixed while its declaration was re-keyed (an import above an anonymous handler) is matched by any of its other flows: `still-present`, not `gone`. The key and the one verdict per key are unchanged; the new fields are optional. The schema moves to `@0.4` because `verdicts` can now hold a second entry for a key (`newFlow`), and because a baseline must say whether it lists all flows: from `@0.4`, a finding without `flows` holds one flow; an earlier baseline gives no per-flow detail.
- **`recheck`: a finding that moved to another file is `still-present` (`moved`), not `gone` plus a new finding**, when the move is evidenced (report stays `cognium-recheck@0.3`; the new fields are optional). The key and the flow identity both hold the file, so a method moved to another file or a class renamed with its file read as a false close plus a new issue (fingerprint survival on Java: on WebGoat `v2023.8`, 67 reported moved methods and 241 of 241 reported findings in renamed classes read `gone`). Evidence is a git rename or copy between the ref and the tree (`--changed-from`, `git diff -M -C`), a rename map from the caller (`--renames old=new[,…]` or `@file`, which also takes `git diff --name-status -M` lines; the new paths join `--changed`), or a declaration whose body settles as a move by its body hash (circle-ir `detectMoves`: equal hash, unique, at least 12 tokens). Findings now record `decl.kind`, `decl.bodyHash` and `decl.tokens` for that; a baseline written before them has no body-hash evidence. Under evidence, the one after finding in the file or declaration it moved to with the same flow identity (file left out; the source's file must be the same one or have moved with it) is the baseline finding: `still-present`, `reason: moved`, `matchedBy: move`, `movedFrom` (the baseline file; `file` is the new one), `rekeyedTo`, `moveEvidence`. More than one candidate, or a shared body hash, is `unknown` (`move-ambiguous`, `rekeyCandidates`), never `gone`. A move plus a real fix (a removed sink, an added sanitizer) is still `gone`, its reason taken from the file it moved to (`movedTo`) rather than `file-removed` / `declaration-removed`. `--expect-gone` on a moved finding fails: it is not gone. Without evidence nothing changes.
- **`recheck`: a finding whose declaration key moved is `still-present` (or `unknown`), never `gone`** (report `cognium-recheck@0.3`; `@0.2` and `@0.1` baselines are still read). A flow in an anonymous or inline handler (`app.get('/x', (req, res) => …)`) is keyed by the handler's positional stable id, so inserting a statement above it (an `import`, as most fixes do), or inside it for a flow in a nested callback, re-keyed it: the old key read `gone` (`declaration-removed`) and the same flow came back `new-high`, so a no-op could pass `--expect-gone`. Findings are now matched by flow identity first: rule, CWE, file, the sink's type and code, the source's file, type and code (code compared without whitespace) and the sanitizers in the path; for a pass finding its message and line text. One baseline and one after finding of an identity are the same finding: `still-present`, and when the key changed `reason: rekeyed`, `rekeyedTo: <new key>`, `matchedBy: flow-identity`; the after key is not also `new-*`. When more than one could match, the baseline keys are `unknown` (`rekey-ambiguous`, `rekeyCandidates`), never `gone`. A changed sink, source or sanitizer set does not match, so a real fix still reads `gone`; a key taken over by another handler's flow no longer reads `still-present` for it. A `gone` whose declaration id moved takes its reason from the one declaration with the same position-free name (`successorDecl`), so an import plus a parameterized query reads `sanitized-by`, not `declaration-removed`. Pass findings now carry their line's code as `evidence.sink.code`.
- **S4: `scan` and `metrics` no longer follow symlinks, and a bad symlink no longer aborts the scan.** The file walk followed symlinked directories, out of the scan root too; one broken or looping link anywhere ended the scan with exit 2 ("Analysis failed ENOENT" / ELOOP) and no SARIF; a link to a directory inside the tree was scanned twice. Now a symlink is never followed. A target inside the scan root is walked at its real path, so it is counted once. A target outside the root, a broken link, a looping link and an unreadable directory are left out and reported: a warning on stderr, a SARIF `toolExecutionNotifications` entry (`warning`; `note` for a link inside the root; the run stays `executionSuccessful`) and a JSON `skipped_paths` list.
- **S3: `scan --file-timeout-ms` now bounds a step it cannot interrupt.** The limit is checked between analysis phases, so one synchronous step (a regex that backtracks) could hold a scan for hours. With the limit set, a watchdog thread stops the scan when a file has been in flight for twice the limit (at least the limit plus one second) without the main thread running: it names the file on stderr and ends the process with SIGTERM (exit status 143). Without `--file-timeout-ms` nothing changes. The crafted Go line that hung now scans in about 0.3 s (circle-ir fix).

### Added
- **`npm run lint:regex`** (repository CI, not the package): lints `packages/*/src` with `eslint-plugin-regexp` and fails on a regex certain to backtrack exponentially, or on a file with more super-linear regexes than `scripts/regex-lint-baseline.json` (686 reports in 64 files when it landed; the baseline may only go down).

### Changed
- **`entries --facts-arrow` writes `facts@2` by default**: the twelve `facts@2` relations plus `manifest.json`. `--facts-scheme facts@1` still writes the eight `facts@1` relations. The report on stdout and `-o` is unchanged.

### Added
- **`recheck` verifies a fix, not only a key diff** (report `cognium-recheck@0.2`; `@0.1` baselines are still read):
  - `--expect-gone <key[,…]|@list.txt>` names the findings the change is meant to fix. The report gets `targets[]` and `fixed: pass|fail`; the fix check fails, with exit 1, when a targeted key is `still-present`, `unknown`, not in the baseline, or `gone` only because a sanitizer for another sink class appeared (an HTML encoder before a SQL sink). A rename or a no-op helper no longer exits 0.
  - Parse guard: changed files that do not parse fully are listed in `partialFiles` (error count, first error), and a baseline key on such a file is `unknown` (`reason: parse-error`), never `gone`. A baseline key on a file the run did not analyse is `unknown` (`not-analysed`). Any `unknown` verdict exits 3.
  - Evidence: every finding and verdict carries `evidence` (source, sink, hops, `sanitizers_in_path`, confidence, and a line-free `fingerprint`). A `gone` verdict has a `reason`: `sanitized-by` (with the sanitizers and whether one covers the sink class), `sink-removed`, `source-removed`, `declaration-removed`, `file-removed`, `flow-not-found`, or `not-reported` for a pass finding.
  - `--changed-from <git-ref>` takes the changed files from git (modified, added, deleted, both sides of a rename, untracked) and the baseline from `<ref>` itself, and scopes by change closure (`--scope closure`): the tree is analysed and every finding whose sink, source or path touches a changed file is reported, so a new sink in an unchanged helper reached from a changed caller is `new-high`. `--scope closure` also works with `--changed`; the default there stays `files`.
  - `recheck` has its own RECHECK OPTIONS section in the help, and its entry no longer splits the `depcalls` description.
- **`deadcode`, `reach`, `entries` and `depcalls` read Java registering files** and pass them to circle-ir: OSGi DS `OSGI-INF/*.xml`, `META-INF/MANIFEST.MF`, `plugin.xml` / `fragment.xml` and `web.xml` / `web-fragment.xml`, chosen by circle-ir's `registrationFileKind` (skipped directories such as `target/` are not read; a registering file over 32 MB is skipped with a warning). DS components, bundle activators, extension classes and servlets, filters and listeners become entries, so their classes are no longer reported unreached. `--root-kinds` takes the new kinds `osgi-ds` and `extension-point`.
- **`--exported-packages`** (`deadcode`, `reach`, `entries`; Java only, off by default): the public top-level types of the `Export-Package` packages are `export` entries, for analysing a library's surface.

### Changes
- **`sbom` reads Eclipse/Tycho `*.target` files** and pom `<artifactItem>`s (#1077), through circle-ir's new parsers.

### Fixed
- **`deadcode` / `reach` / `depcalls` / `entries` JSON reports are written in pieces** (#1079). Each report was one `JSON.stringify(report, null, 2)`. On iDempiere, a `depcalls` run against the 7 ZK jars made a 1.2 GB report, past V8's maximum string length, so it exited 2 with `Invalid string length` after 347 s at 6.47 GB RSS and wrote nothing. `writeJson` now yields the same text, byte for byte, and writes it in ~1 MB pieces: synchronously to `-o <file>`, or to stdout. The same run now exits 0 in 427 s at 3.34 GiB and writes the full 1.2 GB report (37,811 call sites). Text and SARIF output are unchanged.

### Added
- **`entries --facts-arrow <dir>`** (Java only; `facts@1`): after the graph is built, also writes the eight fact relations as Arrow IPC files (`<relation>.arrow`) plus `manifest.json` into `<dir>`. The relations are sets (the manifest records `duplicates_dropped` per relation) with no nulls; the manifest's file digests are hex; `flow` carries the def-use edges of every file's DFG on fixed-width `ids@0.1` node ids (stable-ids decision 1a). The report on stdout and `-o` is unchanged. Off unless asked for.

### Changes
- **`scan` hands the nearest `package.json` and npm lockfile to circle-ir** (`dependencyContext.js`): the `package.json` at or above the target, and the `package-lock.json` / `npm-shrinkwrap.json` at or above that (an npm workspace's root lockfile). The walk stops at `.git`. With it, the js-yaml deserialization gate sees the installed version: `yaml.load(req.body)` under js-yaml 4 is no CWE-502 finding, and under js-yaml 3 it still is.
- **The standalone binary starts as built.** `build:standalone` copied only the grammars from `packages/circle-ir/wasm/`, so `wasm/` lacked `web-tree-sitter.wasm` (it ships in the `web-tree-sitter` package) and the binary exited with "WASM files not found". `scripts/build.mjs --standalone` now stages the grammars and the runtime itself and fails the build if any of the 11 files is missing. CI builds the binary, moves it out of the checkout with its `wasm/`, and runs `--version` and a one-file scan.
- **Scans are deterministic under Bun and the standalone binary** (#1032). The default source ceiling (#424) came from `node:v8`'s `heap_size_limit`, which under Bun is JavaScriptCore's *current* heap size (~190 MB, different each run). So a directory scan stopped at a different file every run (205–212 of 234 files on `packages/circle-ir/src`, flagged only as `project_size_budget_exceeded`). Under Bun the default is now a fixed 32M chars, and directory walks run in name order. Ten runs on that tree now give the same JSON (apart from `timestamp`) on Node and on Bun.

## [4.19.0] - 2026-11-01

### Added
- **`recheck`**: the deterministic re-check of a code-fix change. `cognium-dev recheck <path> --changed <file[,file…]|@list.txt> [--baseline <before.json>] [-o file]` analyses only the changed files and keys every security finding by CWE × enclosing declaration × rule. The declaration is the method's stable id (`ids@0.1`) where the language has one (Java, TypeScript, JavaScript, Python, Go), so the key survives edits that only move lines.
  - With `--baseline` (the report from the same files before the change), each key gets a verdict: `gone`, `still-present`, `new-high` (high or critical) or `new-other`, plus a summary.
  - The no-new-high rule (`noNewHigh: pass|fail`) passes when there's no `new-high`. Exit code 0 on pass, 1 on fail, 2 on a usage error.
  - Always JSON (`cognium-recheck@0.1`). No model, no network: the same files give the same report.

### Changes

- Built on circle-ir 4.19.0: JavaScript/TypeScript `try`/`catch`/`finally` locals get DFG defs (#992, #1055), destructured Express request parameters are sources (#1054), and twelve false-positive classes found by dogfooding are fixed (#1043–#1063).

## [4.18.1] - 2026-10-31

### Changes

- Built on circle-ir 4.18.1: Java `try`/`catch`/`finally` locals get DFG defs, and OWASP Benchmark 1.2 false positives fall from 163 to 87 (score 85.4 → 91.9) with no new one in any category (#976).

## [4.18.0] - 2026-10-30

### Added
- **`depcalls`**: `cognium-dev depcalls --artifact <groupId:artifactId[:version]> [path]` lists every call in a Java tree into one Maven artifact, covered or not by a test (circle-ir `dependency-calls@0.1`), and the external sites that can't be attributed. Packages come from `--jar`, the local Maven repository (`--maven-repo`, `$MAVEN_REPO_LOCAL`, else `~/.m2/repository`) for a versioned coordinate, else circle-ir's table for the demo dependencies; an artifact nothing resolves exits 1. `-f text|json`, `-o`.

### Changes

- Built on circle-ir 4.18.0.
- **`deadcode`, `reach` and `entries` say which files did not parse, and where** (cognium-dev#1004). Text lists each partial file as `file:line:column  ERROR in <parent>` (or `MISSING <token>`) instead of the first five paths. JSON gains `partialFiles` beside `partial`. `deadcode -f sarif` adds a note-level `graph-facts/partial-parse` result per file, located at its first blocking error, and `partialFiles` in the run properties.
- **`reach -f sarif`.** One result per removed declaration, located at the base (`BASEROOT` for a directory base): `removal-reach/reached` (a warning) when a product entry point reached it strongly at the base, `removal-reach/removed` (a note) otherwise; plus the `graph-facts/partial-parse` notes.
- **One stdout path for large output.** `scan`, `metrics` and `sbom` now write their payload (and `scan`'s summary) through `writeStdout()`, like `deadcode`, `reach` and `entries`, and exit only after a slow pipe has drained. A reader that stops early (`| head`) now ends every one of these commands quietly with status 141 instead of a Bun `EPIPE` stack trace.
- **Directory scans skip coverage reports** (#1025). `scan` and `metrics` read `coverage/` and `lcov-report/` (Istanbul / Jest / nyc HTML and its bundled scripts) as source and reported findings in them. All directory walkers now share one list (`src/utils/skip-dirs.ts`): dependencies (`node_modules`, `vendor`, `Pods`, `venv`, `.venv`, `__pycache__`) and coverage reports (`coverage`, `.nyc_output`, `lcov-report`, `htmlcov`) are skipped by every command; build output (`dist`, `build`, `out`, `target`, `bin`, `obj`) is skipped by `sbom`, `deadcode`, `reach` and `entries` as before. A skipped directory is still read when it is the path given on the command line, or, for `scan` and `metrics`, when a config `include` pattern names it. `sbom` now also skips `Pods`, `venv`, `__pycache__`, `bin`, `obj`, `.nyc_output`, `lcov-report` and `htmlcov`.
- **New `deadcode`, `reach` and `entries` commands.** The engine's graph facts, until now reachable only through the MCP server, are on the CLI for CI and scripts. Each builds the call graph with its entry-point index for one language (`--language ts|java|python|go`; auto-detected when the tree holds one, refused when it mixes several):
  - `deadcode [path]` prints the `dead-code@0.1` facts. `-f json` is the engine payload plus `root`, `engine` and `language`; `-f sarif` gives SARIF 2.1.0 with `dead` as a warning and `may-be-live` as a note, located at the declaration; `--verdicts` picks the facts listed (default `dead,may-be-live`) while `summary` counts all of them; `--root-kinds` picks the entry kinds that count as roots (default: all but `test`).
  - `reach --base <ref-or-dir> [path]` prints `removal-reach@0.1`: what the head tree removes from the base and what still reached it. A directory is read as it is; anything else is a git commit, exported with `git archive` into a temporary directory, so the working tree is never touched.
  - `entries [path]` prints the entry-point index with its digest and the registrations that could not be tied to a declaration.
  - Options are checked before any file is read (bad value: exit 1), output drains before exit (also under Bun, where a write callback can fire before a slow pipe takes the data; these commands wait for `'drain'`), `-o` writes to a file, and the commands exit 0 whatever they find: a verdict is a fact, not a removal decision.
- **`sbom` gives npm licences offline.** For each npm dependency without a licence it reads the installed package's `package.json`: pnpm's store (`node_modules/.pnpm/<name>@<version>/node_modules/<name>`) first, then a hoisted `node_modules/<name>` only when its version matches exactly. `--license-map <file>` (a JSON object of `"name@version"` or `"name"` → licence) fills the rest; installed packages win over the map. The status line reports `licences: N known, M unknown`, and unknown licences stay absent in CycloneDX and `NOASSERTION` in SPDX. A map that isn't a JSON object of strings exits 1.
- **`sbom` reads `pnpm-lock.yaml` and `yarn.lock`.** Both supersede `package.json` (DT4: resolved > lockfile > declared); `pnpm-lock.yaml` wins over `package-lock.json` and `yarn.lock` in the same directory, and a pnpm workspace lockfile supersedes the `package.json` of every importer it lists. `yarn.lock` reads its sibling `package.json` for the roots, so `--prod-only` drops dev-only packages.
- **Piped output is no longer cut off** (#1001). `scan`, `metrics` and `sbom` exited with `process.exit()` right after writing, which truncated stdout when it was a pipe: `scan -f json | …` stopped at exactly 65,536 bytes. They now exit only after stdout and stderr have drained.
- **Options are checked before any file is read** (#1006). An unknown `-f/--format` (for example `xml`) is refused instead of silently printing text; a bad `--severity` (flag or config) fails at once instead of after the whole scan; `--threads` must be a whole number ≥ 1 (`0` was accepted). A bad option exits 1 with a usage message.
- **New `--file-timeout-ms <n>`** (#1007, default 0 = off). A file whose analysis passes `n` ms is skipped and reported as an error (`analysis timed out after …; file skipped`), so one pathological file can't hold a scan indefinitely or pass as clean. Uses circle-ir's `fileTimeoutMs`.
- `cognium-dev sbom` reads resolved Java dependency sets when a build has written them, with the precedence resolved > lockfile > declared, and never runs Maven or Gradle itself:
  - `gradle.lockfile` and `gradle/dependency-locks/*.lockfile` replace `build.gradle` / `build.gradle.kts` in their project, giving exact and transitive versions; test-only configurations are `dev`, so `--prod-only` drops them;
  - Maven `dependency-tree.txt` (`mvn dependency:tree -DoutputFile=…`) or `dependency-list.txt` replace the `pom.xml` beside them; a tree wins over a list; a file of that name with no `pom.xml` beside it is ignored.
  - Projects with none of these files give the same SBOM as before.

## [4.17.0] - 2026-10-18

### Changes

- Navigation queries (`find_callers`) match a Java type variable by its erasure: `getNumber(java.util.Map,java.lang.Object)` finds callers of `<K> getNumber(Map<? super K, ?>, K)`, overload selection reads type variables as their bounds, and two overloads differing only in a type-variable parameter are no longer merged. Signatures in answers now show the erasure (`getNumber(Map,Object)`, not `getNumber(Map,K)`); either spelling is accepted as a query.
- A C# scan follows taint through a static field, `List.Add` and `Hashtable` across files (#638, partial).
- A JS/TS scan reports stored XSS through a module-level variable written in one Express handler and sent in another (#686, partial).
- A Python scan reports `deserialization` for `yaml.load` on a function parameter again (#804).
- A Rust scan credits an allowlist ternary (`if ALLOWED.contains(&v) { v } else { "default" }`) before an actix `.body()` (#563, partial).
- A Java scan keeps `Iterator.next()` taint when the iterator is rebound, and tracks same-named locals in sibling loops separately (#476, partial).

## [4.16.1] - 2026-10-17

### Changes

- A Java scan of a large class is back to 4.15.0 speed; one 3,000-line file went from 22 s back to 0.2 s (#806).
- A Java scan no longer reports an `external_taint_escape` at a `java.lang.Character` predicate (`isLetter`, `isDigit`, …) on a tainted char, such as inside a character-filtering `@sanitizer` helper (#807).
- A C# scan no longer reports a field written through a sanitizer in one method at a matching sink in another (#808).
- A C# scan credits a rejecting `System.Array.IndexOf(...) < 0` / `== -1` guard over a `static readonly` string-literal array, and no longer credits one over a mutable or non-literal array (#809).

## [4.16.0] - 2026-10-17

### Changes

- A Java scan reports `command_injection` for `label = String.format("%s.tar",\n    picked);` followed by `Runtime.exec(tool + label)`, as for the one-line form (#753, partial).
- A JS/TS scan reports `sql_injection` and the other injection sinks for a GraphQL resolver in a type-annotated map (`const resolvers: Resolvers<Context> = { … }`) passed to `new ApolloServer` (#752, partial).
- A C# scan reports `command_injection` for a tainted `ArgumentList.Add(...)` behind a constant shell program set through `new ProcessStartInfo("/bin/sh")` or an object initializer `FileName = "/bin/sh"` (#750, partial).
- A Go scan no longer reports `external_taint_escape` for a value tested with `MatchString` on a package-level `regexp.MustCompile("<literal>")`, and no longer reports xss for a `make` sized by a value rejected above a named integer `const` (#349, partial).
- A Java scan reports `command_injection` for a value built over several lines (a wrapped Base64 round-trip, a call with its argument on the next line) that is concatenated with a constant local before `Runtime.exec` (#597, partial).
- A JS/TS scan reports `sql_injection` and the other injection sinks for a GraphQL resolver whose `args` parameter is destructured or type-annotated (#586, partial).
- A Go scan reports a finding for a value passed through a same-file `strings.TrimSpace` / `ToLower` / `ToUpper`-only helper named like a sanitizer (#581, partial).
- A C# scan reports `command_injection` for a tainted `ArgumentList.Add(...)` behind a constant shell program and a command flag (`-c`, `/c`) before `proc.Start()` / `Process.Start(psi)` (#594).
- A directory scan collects `*.properties` files (same skip rules as source files, `--exclude-tests` and config `exclude`; files over 1 MB are ignored) and passes them to circle-ir as resources (#591, partial).
- Rust: a literal-equality reject guard (`if tool != "a" && tool != "b" { return Err(..) }`) is credited for the guarded variable on the lines after it (#293).
- A C# scan no longer reports xss for a value passed through `UrlEncoder.Default.Encode(...)` before `Html.Raw(...)` (#564, partial).
- A scan no longer reports redos for a constant `new RegExp(`…${CONST}…`)` pattern whose call is wrapped over several lines (#717).
- A Java scan no longer reports `external_taint_escape` for a tainted value passed to `MessageFormat.format(...)` (#468, partial).
- A Go scan reports `log_injection` for a value escaped only with `html.EscapeString` / `template.HTMLEscapeString` before a logger call (#605, partial).
- A JS/TS scan reports `log_injection` for a value cleaned with an LF-only (or CR-only) `replace` before a logger call (#562, partial).
- A JavaScript/TypeScript scan no longer reports a second variable declared on the same line as a tainted read when that variable does not use the tainted value (#490, partial).
- A Python scan reports a finding for a value passed through a same-file `strip()`/`lower()`/`str()`-only helper named like a sanitizer (#581, partial).
- A Java scan reports `trust_boundary` for a value stored in a session after passing through a same-file helper that only HTML-encodes it (#589, partial).
- A C# scan reports `command_injection` for a `ProcessStartInfo` local with a tainted `FileName` (or tainted `Arguments` behind a shell) passed to `Process.Start(psi)` (#594, partial).
- A JS/TS scan reports a command, path or SQL sink fed by a variable that is assigned the tainted value inside an `if` / `else` / loop body or a `switch` case before the sink (#582, partial).
- Bundles the circle-ir changes listed under circle-ir [Unreleased].
- A Java scan reports `weak-hash` for a `getProperty` algorithm that a `Properties` object loaded from a file path (`new FileInputStream("conf/x.properties")`, `FileReader`, `Files.newInputStream(Paths.get(...))`, `getSystemResourceAsStream`) takes from a scanned `.properties` file (#591, partial).
- A TypeScript scan no longer reports a second, type-annotated variable declared on the same line as a tainted read when that variable does not use the tainted value (#490, partial).
- A C# scan reports the sink at the end of a forwarding chain (`A → Relay.Forward(data) → Store.FindRaw(data)` across three files) instead of an `external_taint_escape` at the first call; a chain that ends in a parameterised query reports nothing (#637, partial).
- A C# directory scan no longer reports a `string`-parameter sink whose every in-project caller passes a constant, and no longer reports an `external_taint_escape` at a call whose callee in another file holds the deciding sink (#636, #637).
- A C# directory scan reports taint carried across files in a `string[]` / `object[]` argument or a container field, and through a field written from a parameter in another method (#638, #327).
- A C# scan no longer credits `UrlEncoder.Default.Encode` after a raw append, reassignment, mixed concatenation or URL-decode, or when the `UrlEncoder` is namespace-qualified (#736).
- A Java scan reports taint through `System.arraycopy`, 2-D arrays and `ArrayList.add` / `get` (#476), and through a trim-only helper named like a sanitizer (#581).
- A Java scan reports `path_traversal` for `ClassLoader.getResource` / `getResourceAsStream` with a non-constant name (#621), and no longer reports weak-random on a `Random`-typed method parameter (#612).
- A Python scan keeps taint from a sibling `if` / `elif` / `else` arm past a literal arm (#582), and no longer reports `plaintext-password-storage` for a write to an owner-only file (#672).
- Exported AWS Lambda `handler(event, context)` (JS/TS) and `lambda_handler(event, context)` (Python) entry points keep their parameter-sourced flows (#685).
- A Rust scan no longer reports xss for `.body(x)` after a literal non-HTML content type (#478), or deserialization for `serde_json` parsed into `serde_json::Value` (#674).
- Stripe `pk_test_` publishable keys are reported at informational severity (#718).

## [4.15.0] - 2026-10-15

### Changes

- `--exclude-tests` recognises C# test files (`*Test.cs`, `*Tests.cs`) and .NET test projects (`X.Tests/`, `X.UnitTests/`, `X.IntegrationTest/`) (#602).
- Bundles the circle-ir changes listed under circle-ir [Unreleased].

## [4.14.2] - 2026-10-12

### Changes

- Bundles circle-ir 4.14.2: a scan no longer fails on a `sql_injection` sink
  pattern supplied without `arg_positions` (#683). Java `setSecure(true)`
  credits that cookie only (#595), Undertow `ResourceManager.getResource` is a
  path sink (#622), and a sanitizer on one operand no longer clears the whole
  sink (#641). Go `r.PostForm.Get` / `r.Form.Get` are sources (#492). Secrets:
  OpenAI `sk-proj-` keys (#551) and GitHub fine-grained PATs (#553) are
  detected, and a Stripe `pk_live_` key is reported at `low` (#552).

## [4.14.1] - 2026-10-11

### Changes

- Bundles circle-ir 4.14.1: Java `exec(cmd + tainted)` with a constant prefix
  (#627) and TypeScript destructured parameters (#664) now carry taint.

## [4.14.0] - 2026-10-11

### Changes

- Bundles circle-ir 4.14.0. See the circle-ir CHANGELOG for the analysis fixes.

### Fixed

- **SARIF reports a truncated project scan (#615).** When the project size
  ceiling skips files, the run carries a `warning` tool notification
  (`Project size ceiling reached — analysed X of Y files.`) and
  `executionSuccessful: false`. A complete scan is unchanged.
- **Suppressions can anchor on source text (#575).** An optional `snippet`
  matches the finding's own line (whitespace collapsed), so a moved finding
  stays suppressed. `line` is a hint in that case. `{pass}`, `{pass,file}`,
  and `{pass,file,line}` are unchanged. A suppression that matches nothing
  is warned on stderr and does not fail the scan. Cross-file taint paths
  use the same anchor.

## [4.13.2] - 2026-10-08

### Changes

- Bundles circle-ir 4.13.2: a C# sanitizer helper inside a property-assignment
  sink (`searcher.Filter = "(uid=" + EscapeFilter(input) + ")"`) is credited
  again; 4.13.1 reported it (#643). See the circle-ir CHANGELOG.

## [4.13.1] - 2026-10-08

### Changes

- Bundles circle-ir 4.13.1: fixes three defects found re-testing 4.13.0. A C#
  sanitizer on one operand no longer clears a sink that also receives a raw
  value; a JS/TS `switch` whose arms assign only literals is no longer
  reported; C# `if (false)` / `if (5 != 5)` branches are treated as dead
  (#640). See the circle-ir CHANGELOG.

## [4.13.0] - 2026-10-08

### Changes

- Bundles circle-ir 4.13.0: C# taint and sanitizer credit are scoped to the
  declaring method, C# `switch` and sibling-branch assignments keep their
  taint, and sanitizers, dominating guards and constant hosts are credited, so
  C# scans report more real flows and far fewer safe ones (#631, #632, #634).
  See the circle-ir CHANGELOG.

## [4.12.0] - 2026-10-07

### Changes

- Bundles circle-ir 4.12.0: Java response-writer xss defers to taint (OWASP
  BenchmarkJava FPR 17.4% -> 3.0%), and the entry-path gate follows servlets
  behind an in-project base class, so `scan <dir>` no longer drops their
  findings (#608, #609). See the circle-ir CHANGELOG.

## [4.11.0] - 2026-10-07

### Changes

- chore(deps-dev): bump the eslint group across 1 directory with 3 updates (#499)
- chore(deps-dev): bump the dev-tooling group with 3 updates

## [4.10.0] - 2026-10-02

### Changes

- fix(cli,mcp): parse .ts with the TypeScript grammar, not JavaScript (#409) (#487)
- docs: fold #530 and #503 part 2 into the 4.9.29 entry (#546)
- chore: release circle-ir@4.9.29, cognium-dev@4.9.29, @cognium/mcp-server@0.1.21 (#544)
- docs: correct the 4.9.28 consumer-impact numbers against measurement (#537)
- chore: release circle-ir@4.9.28, cognium-dev@4.9.28, @cognium/mcp-server@0.1.20 (#536)
- chore: release circle-ir@4.9.27, cognium-dev@4.9.27, @cognium/mcp-server@0.1.19 (#519)
- fix(analyzer,cli): bound the analyzeProject per-file phase by project size (#424) (#512)
- chore(deps-dev): bump the dev-tooling group with 3 updates (#498)

### Fixed
- **#409: `.ts` files are parsed with the TypeScript grammar.** The CLI passed
  `circle-ir` an explicit grammar map that loaded the JavaScript grammar for
  `typescript`, in both the npm and the standalone build, overriding the
  library's own default. TypeScript-only syntax then parsed as error-recovered
  garbage: an interface method signature `query(text: string): Promise<T>;`
  became a `query(...)` call and was reported as `sql_injection` and
  `missing-await` on the signature line. `.js` files are unaffected, and `.tsx`
  already used its own grammar.

#### Consumer Impact
- **`cognium-dev scan` results for TypeScript files change, in both directions,
  with no error.** On 20,988 `.ts` files from public repositories, comparing the
  two grammars: **550 taint flows removed and 502 added**; sinks 1,433 removed
  and 1,953 added. Sampled removals were misparses of casts, generics and type
  annotations read as calls. They were not all labelled, so a removed flow is
  not guaranteed to have been a false positive.
- **Many more note-level findings on TypeScript**: 38,437 added against 2,432
  removed on that corpus, mostly `missing-public-doc`, `variable-shadowing` and
  `leaked-global`. The JavaScript grammar dropped whole functions and classes
  that used TypeScript-only syntax, so those passes never saw them.
- A CI job that gates on a TypeScript finding count or a stored baseline should
  regenerate it. JavaScript, and every other language, is unchanged.

## [4.9.29] - 2026-09-30

### Changed
- Adopts `circle-ir@4.9.29`, a C# recall release. **C# scans report
  substantially more**, and for the first time report **cross-file** C# taint
  flows at all — 4.9.28 produced none.

  Measured over the NIST Juliet C# baselines, 123 `_01` files across the 10
  scored CWEs, on the default taint config:

  | | 4.9.28 | 4.9.29 |
  | --- | --- | --- |
  | families detected | 97 / 123 (78.9%) | **105 / 123 (85.4%)** |
  | CWE-81 XSS error message | 0 / 9 | **8 / 9** |

  In project mode — which is what `scan` does — cross-file C# detection on the
  Juliet `_5xx` and `_7xx` cross-file sets goes from **0** paths to 505, of which
  272 are true positives. Nothing is lost: no detection present in 4.9.28 is
  removed on any corpus measured.

  What changed underneath:
  - **#539** — a `#if` directive was dropping every method from the IR, which
    silently disabled method-scoped pairing *and* parameter-derived sources. Any
    C# using `#if DEBUG` or `#if NET6_0_OR_GREATER` was affected.
  - **#502** — console, file, socket, HTTP-client and database reads are now
    taint sources, mirroring the Java model.
  - **#542** — a response sink now follows the receiver's declared type rather
    than its name, so `resp.StatusDescription = …` reports where previously only
    a receiver literally named `Response` did.

  Also in this release: **CWE-94 code injection goes from undetectable to
  complete.** Taint now rides a `StringBuilder` from `Append` through
  `ToString()` (#530), and CodeDOM/Roslyn runtime compilation are code-injection
  sinks (#503 part 2). Those land together because the two are useless apart —
  the sink had nothing reaching it while taint could not cross the builder.

  | | 4.9.28 | 4.9.29 |
  | --- | --- | --- |
  | CWE-94 code generation | 0 / 10 | **10 / 10** |
  | all 10 scored families | 97 / 123 (78.9%) | **115 / 123 (93.5%)** |

  **No scored C# family is at zero any more**, and three are at 100%: CWE-89,
  CWE-643, CWE-94. Building a statement with a `StringBuilder` is idiomatic C#,
  so this affects ordinary code and not only the benchmark.

  **Expect more C# findings after upgrading.** False positives on these corpora
  are concentrated in one known shape — a tainted value reaching a *sanitized*
  sink, because the reported flow surface does not consult sanitizers.

## [4.9.28] - 2026-09-30

### Changed
- Adopts `circle-ir@4.9.28`, a C# precision and recall pass.
  **C# scans report about 30% fewer security findings** — measured 506 → 355
  reported flows over ten NIST Juliet C# taint families (1,500 files). All 225
  removed flows are `external_taint_escape` (CWE-668) noise: escapes on files
  with no sink (#474), sinks taint-gated on a compile-time constant such as
  `new SqlCommand(null, conn)` (#502), and credited early-return guards (#272).
  **No `sql_injection`, `command_injection`, `xss` or `xpath_injection` flow is
  lost.**

  The release also **adds 74 classical detections** in that sample — 48
  `xpath_injection`, 8 `ldap_injection`, 8 `command_injection`, 6 `xss`, 3
  `format_string`, 1 `crlf` — 44 of them in Juliet `Bad` methods. CWE643 Xpath
  injection nets upward, 72 → 90.

  Two fixes in this release (#508 argument-less sink flow backing, #509
  one-vulnerability-one-finding) apply to the library's `generateFindings`
  surface, which the CLI does not call. **A tainted `new SqlCommand(...)`
  followed by `cmd.ExecuteReader()` is still reported twice by `scan`.**

  Newly detected: `Response.StatusDescription`, `(MarkupString)x` and a tainted
  `HttpClient.BaseAddress` (#503 part 1, #340, #336).

  TypeScript scans lose **130 false `variable-shadowing` findings** — every one
  was a declaration reported as shadowing itself.

  Where a file's only finding was a mistyped CWE-20 escape it now reports
  nothing; on Juliet C# that is 174 cross-file pairs whose real detection was
  never produced (#533). See the circle-ir changelog for the full note.

## [4.9.27] - 2026-09-29

### Added
- **`--max-project-source-chars <n>` (#424).** Caps a project scan by total
  source characters so a project large enough to exhaust the V8 heap returns
  partial results with a warning instead of aborting the process with no
  output at all. `0` disables the cap.

  The default is **derived from the process's own V8 heap limit**
  (~7,000 chars per MB, so ~29.3M at Node's default 4 GB heap), not a fixed
  number, because the binding constraint is the heap: `analyzeProject` retains
  every file's full IR for the whole run, so a character count that is safe
  under `--max-old-space-size=12288` aborts at the default. Raising the heap
  raises the cap automatically.

  Measured on NIST Juliet Java (40,845 files, ~216M chars) at a 4,192 MB heap:
  16M and 32M complete; 48M, 56M and 64M all die with
  `FATAL ERROR: Ineffective mark-compacts` and SIGABRT. At the derived default
  the same scan completes, analysing 4,869 files and reporting 9,808 security
  findings, where it previously produced no output at all.

### Changed
- Adopts `circle-ir@4.9.27`. C# scans gain `HttpRequest`-typed request sources
  (#501), sources inside a single-line `try` (#504) and the ASP.NET Core
  `Response.WriteAsync` xss sink (#503). Findings no longer pair a sink with a
  variable unrelated to the source (#508). See the circle-ir changelog.
- When a scan is truncated by that cap, the text summary now reports
  `N of M file(s) analysed` rather than the discovered file count, and the
  JSON output carries `project_size_budget_exceeded`. Previously a truncated
  scan printed the total file count, which reads as a clean scan of files that
  were never opened.
- Project scans no longer read every file into memory before analysis begins.
  Files past the cap are never read, so the source itself does not contribute
  to the peak the cap exists to stay under.

## [4.9.26] - 2026-09-24

### Changed
- Adopts `circle-ir@4.9.26`. Go scans lose cross-function false positives
  (#472) and gain `bufio`-over-request-body sources (#343). C# scans gain bare
  expression-statement sinks with an inline request read (#339). See the
  circle-ir changelog.
- Adopts `@cognium/project-profile-detect@1.1.2`: project-shape detection is
  about 3.6× faster on many-module Maven repos (#304), with identical results.

### Consumer Impact
**Findings change for Go and C#; no CLI flag or output-shape changes.** Go
results drop cross-function false positives, and some keep their sink with a
corrected source line. C# gains findings for `File.Create(... file.FileName);`-style
statements.

## [4.9.25] - 2026-09-23

### Fixed
- **#441 — `NO_COLOR` and `TERM=dumb` are honored.** Text output and the
  spinner emitted ANSI codes unconditionally; they are now plain when
  `NO_COLOR` is set (non-empty) or `TERM=dumb`.
- **#443 — an unknown `--language` is an error.** `--language ruby` used to
  match no files and exit 0, which looked like a clean scan. It now exits 1 and
  lists the accepted values.
- **#412 — suppressions apply to cross-file taint paths.** Suppressions muted
  per-file findings but left cross-file taint paths in JSON/SARIF output and in
  the exit-code count, so a fully suppressed scan still exited 1. Cross-file
  paths are now filtered by the same `pass` / `file` / `line` rules; `pass`
  accepts either the sink type or the `cross-file-<type>` SARIF rule id.
- **#412 — a failed SARIF upload no longer fails the GitHub Action.** A repo
  without GitHub Advanced Security answers `upload-sarif` with 403; that step is
  now `continue-on-error`. The scan step's exit code still gates the job.
- **#434 — a malformed `cognium.config.json` fails the scan.** It used to warn
  and fall back to defaults, running the scan with unintended settings. It now
  exits non-zero with the parse error. A missing config is still a no-op.
- **#432 — glob matching no longer hangs on repeated `**`.** `--include` /
  `--exclude` patterns with a run of `**/` backtracked super-linearly (`'**/'`×15
  took 32s). Redundant globstars are collapsed and `**/` compiles to a
  segment-anchored regex; such patterns now return in under 1ms.
- **#403 / #435 — no broken programmatic entrypoints.** `package.json` declared
  `main` / `types` pointing at `dist/index.js` / `dist/index.d.ts`, which the
  build never emits. `cognium-dev` is a bin-only CLI, so both fields are removed
  (use `circle-ir` for the library API). CI's entrypoint check now gates the CLI
  too.

### Changed
- Adopts `circle-ir@4.9.25` (lockstep; no library changes).
- #438 — removed dead workflow files under `packages/circle-ir/.github/` and
  `packages/cli/.github/`. GitHub only runs root workflows, so they never
  executed. Repository-only; nothing shipped changes.

### Consumer Impact

**CLI and GitHub Action only.** Findings are unchanged.
- A script that passed an unsupported `--language` value and relied on exit 0
  now fails with exit 1.
- A malformed `cognium.config.json` now fails the scan instead of being ignored.
- Scans whose only remaining results are suppressed cross-file paths now exit 0,
  and those paths no longer appear in JSON/SARIF.
- An `--include` / `--exclude` pattern with more than four `**` is treated as
  matching nothing.
- `require('cognium-dev')` / its TypeScript types were already broken (the
  files never shipped); the package now stops advertising them.
- Colored output is suppressed under `NO_COLOR` / `TERM=dumb`.

## [4.9.24] - 2026-09-22

### Changed
- Adopts `circle-ir@4.9.24`. No CLI flag or output-shape changes.

### Consumer Impact

**Robustness only.** Two `circle-ir` fixes to the project-analysis path: a
Python `*args`/`**kwargs` function no longer crashes a cross-file scan, and
minified / bundled files (any line >10,000 chars, e.g. vendored `*.min.js`) no
longer hang or crawl a directory scan — they are skipped with empty analysis.
Findings on ordinary source are
unchanged.

## [4.9.23] - 2026-09-22

### Changed
- Adopts `circle-ir@4.9.23`. No CLI flag or output-shape changes.

### Consumer Impact

**Go scans only.** `cognium-dev scan` on Go code reports **far fewer
low-confidence CWE-668 findings** (builtins, errors, formatters, loggers and
pure stdlib helpers are no longer taint escapes — ≈43% removed), and **more
real findings** on HTTP request bodies (`json.NewDecoder(r.Body).Decode`),
gRPC request messages, and reflected xss written to a response writer with
`fmt.Fprintf(w, …)`. Re-take any Go baseline expressed as finding counts.
Other languages are unchanged.

## [4.9.22] - 2026-09-21

### Changed
- Adopts `circle-ir@4.9.22`. No CLI flag or output-shape changes. (Its new
  `getModelledCwes()` library API is not used by the CLI.)

### Consumer Impact

**`xml-entity-expansion` findings on Java and Python `lxml` now report CWE-611
instead of CWE-776.** Label only: the rule id, the finding set and exit codes
are unchanged by this. Update any `--format sarif` / JSON consumer, suppression
or baseline that matches this rule by CWE — a `CWE-776` match stops seeing the
Java and lxml findings, a `CWE-611` match starts. `xml.etree.ElementTree`
findings keep CWE-776.

**A few more `xml-entity-expansion` findings on Java.** A hardened XML factory
no longer hides an unhardened one in the same file. Narrow by design: 5 files
added and 0 removed across 102 real Java repositories. A baseline expressed as
finding counts may move by a handful on code that mixes hardened and unhardened
factories.

## [4.9.21] - 2026-09-20

### Fixed

**SARIF output is now schema-valid on every finding (#399).** SARIF requires
`region.startLine >= 1`, and a region with no `startLine`/`charOffset`/
`byteOffset` is invalid outright. Findings do not always carry a usable line —
`0` and `undefined` both occur — and the formatter passed the value through
unguarded. GitHub code scanning rejects an invalid upload wholesale, so **one
such finding silently dropped every finding alongside it.**

- A finding without a usable line now emits a file-level location instead of an
  invalid region. Less precise, but it survives the upload.
- The emitted `$schema` URL was a 404 (OASIS moved the file); it now points at
  `main/sarif-2.1/schema/sarif-schema-2.1.0.json`.

Locked by a conformance test that validates whole documents against the vendored
SARIF 2.1.0 schema plus the stricter invariants GitHub code scanning enforces.

### Changed
- Adopts `circle-ir@4.9.21`. No CLI flag changes.

### Consumer Impact

**SARIF only.** If a `--format sarif` upload to GitHub code scanning was being
rejected, or showing no results, re-run it on this version. Anything that
string-matches the `$schema` URL needs updating. Text and JSON output, finding
counts and exit codes are identical to 4.9.20 — `circle-ir@4.9.21`'s new
`verification.flow_backed` field lives on the library's `generateFindings`
surface, which `cognium-dev scan` does not use. No baseline needs re-taking.

## [4.9.20] - 2026-09-19

### Changed
- Adopts `circle-ir@4.9.20`. No CLI flag or output-shape changes.

### Consumer Impact

**`cognium-dev scan` reports fewer `path_traversal` (CWE-22) findings on Java.**
False-positive removal, not lost detection: `File`/`Path` path projections
(`getName`, `getPath`, `getAbsolutePath`, `Path.toString`, `Path.getFileName`)
are no longer taint sources, because they hand back a path the object already
holds and so cannot introduce taint that propagation would not already carry.

Measured on real Java repositories: plexus-archiver 229 -> 162 signatures,
commons-io 684 -> 559, with findings whose source line sits *after* their own
sink roughly halving in both. Detection on genuinely tainted paths is unchanged,
and Zip/Tar Slip and upload-filename sources are unaffected.

Re-take any Java baseline expressed as finding counts.

## [4.9.19] - 2026-09-19

### Changed
- Adopts `circle-ir@4.9.19`.

### Consumer Impact

**If you are upgrading from `cognium-dev@4.9.17` — the last published CLI — this is a
large change, because 4.9.17's bundle shipped a stale engine.**

`cognium-dev` 4.9.12 through 4.9.17 embedded **circle-ir 4.9.11** (#383): a physical
`packages/cli/node_modules/circle-ir` shadowed the workspace symlink, and since
`circle-ir` is bundled into `dist/cli.js` rather than left external, that copy — not
the exact dependency pin — was the engine that shipped. The `circle-ir` npm package
itself was never affected, so library consumers always had the correct engine.

So `cognium-dev scan` now gains every engine change from circle-ir 4.9.12 through
4.9.19 at once. **Re-baseline before comparing.** Notably:

- **Severities move upward** (#281): on SecuriBench, 152 of 175 medium findings became
  high. Any baseline expressed as critical+high counts must be re-taken.
- **New findings** on Go CWE-22 (#374), Python trust-boundary CWE-501 (#363) and
  Python return-value XSS (#368), plus C# source shapes that previously bound nothing
  (#359, #302, #308).
- **Fewer findings** on Java: `System.out`/`System.err` prints are no longer XSS
  (#387) — false-positive removal with zero measured true-positive loss. Also fewer
  FPs from #350, #351, #353, #305, #310, #311.

None of it is a regression. No CLI flags, output shapes or exit codes changed.

`4.9.18` was tagged for the #383 fix but never published; it is superseded by this
release, which contains it.

### Fixed
- Carries #383: the CLI no longer bundles a stale `circle-ir`, and
  `packages/cli/scripts/build.mjs` now fails the build when the `circle-ir` that would
  be bundled is not the workspace one. It compares the resolved **path**, not the
  version string — a downloaded copy of the matching version is still the wrong
  artifact, since it cannot contain anything unreleased.

## [4.9.18] - 2026-09-19

### Fixed

- **The CLI bundle shipped a stale engine for six releases (#383).**
  `packages/cli/node_modules/circle-ir` was a physical install of circle-ir
  **4.9.11** dated 2026-09-10, shadowing the root workspace symlink. `circle-ir`
  is *bundled* into `dist/cli.js` rather than left external, so that copy — not
  the exact pin in `package.json` — was the engine that shipped. Every
  `cognium-dev` from **4.9.12 through 4.9.17 embedded circle-ir 4.9.11**.

  Nothing in the pipeline could see it: `--version` reported the correct
  version and build SHA, the dependency pin and published tarball were correct,
  `package-lock.json` held only the right workspace symlink, all 147 CLI tests
  passed (and still pass against the fresh engine), and clean rebuilds were
  byte-identical. The stale copy is a valid install of a real published version,
  so nothing looked broken. The likely origin is a `bun install` inside
  `packages/cli`, which resolves a registry-published exact pin by downloading
  it instead of linking the workspace sibling.

  Fixes absent from the CLI until now: #302, #316, #308, #310, #311, #305,
  #350, #351, #353, #358, #359, #363, #366, #368, #288, #374, #361/#372, and
  the #281 severity re-tiering.

- **`packages/cli/scripts/build.mjs` now fails the build** when the `circle-ir`
  that would be bundled is not the workspace one. The check compares the
  resolved **path**, not the version string: a downloaded copy of the matching
  version number is still the wrong artifact, since it cannot contain anything
  unreleased — which is the state during every release build.

### Consumer Impact

**`cognium-dev scan` gains every engine fix from circle-ir 4.9.12–4.9.17 at
once.** This is a large, additive detection change for CLI users, and a rescan
will surface findings that previous CLI versions could not see — none of it a
regression. Notable shifts:

- **Severities move upward** (#281): on SecuriBench, 152 of 175 medium findings
  became high. Any baseline expressed as critical+high counts must be re-taken.
- **New findings** on Go CWE-22 (#374), Python trust-boundary CWE-501 (#363)
  and Python return-value XSS (#368), plus C# source shapes that previously
  bound nothing (#359, #302, #308).
- **Fewer false positives** from #350, #351, #353, #305, #310, #311.

Measured on five reduced cases spanning Go and C#, the rebuilt CLI now matches
the library surface exactly, where four of the five previously reported nothing.

No CLI flags, output shapes or exit codes changed. `circle-ir` stays at 4.9.17
(exact) — its published artifact was always correct; only the CLI's embedded
copy was stale, so there is no engine change to publish alongside this.

## [4.9.17] - 2026-09-19

### Changed
- Adopts `circle-ir@4.9.17`. No CLI flag or output-shape changes.

### Consumer Impact

**New `path_traversal` (CWE-22) findings on Go code** (circle-ir #374) — additive. Go
previously modelled only `os.Open` as a path sink; the write/delete side, Zip/Tar Slip, and
the multipart upload-filename source were unmodelled. A baseline rescan of Go projects will
show new findings that are not a regression.

**`xss` flows on Python return-value sinks** (circle-ir #368) — also additive.

The source-line attribution changes in circle-ir #361/#372 are **opt-in at the library
level** and are not yet wired into the CLI, so `cognium-dev scan` output is unchanged by
them. Sink lines and finding counts are unaffected either way.

## [4.9.16] - 2026-09-18

### Changed
- Adopts `circle-ir@4.9.16`. No CLI flag or output-shape changes.

### Consumer Impact

Inherits the new `trust_boundary` (CWE-501) findings from `circle-ir@4.9.16` on Python code
writing untrusted data into a Flask session (#363). Purely additive — 17 findings added on
OWASP BenchmarkPython, all on genuinely vulnerable files, none removed.

## [4.9.15] - 2026-09-18

### Changed
- Adopts `circle-ir@4.9.15`. No CLI flag or output-shape changes.

### Consumer Impact

Inherits the finding-count changes in `circle-ir@4.9.15`, which move in **both** directions:
fewer `code_injection` / `xss` / `sql_injection` from three JS/TS sink-shape
misclassifications (#358), and **new** C# CWE-502 findings where a `using` declaration now
binds a taint source (#359). A rescan against an existing baseline will show movement that
is not a regression; see the `circle-ir` changelog for the measured numbers.

## [4.9.14] - 2026-09-14

### Changed
- Adopts `circle-ir@4.9.14`. No CLI flag or output-shape changes.

### Consumer Impact

Inherits the finding-count changes in `circle-ir@4.9.14`, which move in **both**
directions — new CWE-78 on `ProcessBuilder` shell wrappers (#351), a CWE-668 becoming a
CWE-89 on try-with-resources JDBC (#350), and fewer `xss` / `log_injection` findings where
a source variable's name merely appeared inside a string literal at the sink (#353), plus
fewer `plugin_param` sources from never-written map keys (#346). A rescan against an
existing baseline will show movement that is not a regression; see the `circle-ir`
changelog for the measured numbers.

## [4.9.13] - 2026-09-11

### Changed
- Adopts `circle-ir@4.9.13`. No CLI flag or output-shape changes.

### Consumer Impact
- **Finding counts move in both directions this release** — re-baseline rather than assuming a one-way shift.
  - **New rows appear:** `blocking-main-thread` now reports blocking calls inside inline Express/Koa route handlers (`app.get('/x', (req, res) => …)`), which were silently exempt; and `path_traversal` now reports where a canonicalize-then-contain guard logs instead of rejecting.
  - **Rows disappear:** C# `path_traversal` on the canonicalize-then-contain defence, C# `ssrf` on an `HttpClient` with a constant `BaseAddress` and a relative path, Java/Python `log_injection` where the CRLF strip lives in a helper function, and C# `ldap_injection` / `xpath_injection` / `command_injection` / `sql_injection` where an allowlist character strip (`Regex.Replace(x, "[^a-zA-Z0-9]", "")`) is applied.

The published `cognium-dev@4.9.13` adopts a `circle-ir@4.9.13` that includes circle-ir #272 (the allowlist strip), which merged after the release tag was cut. See the circle-ir 4.9.13 entry for the tag-vs-artifact note.
- If you gate CI on total finding counts, expect movement on JS/TS (up) and on C#, Java and Python (down). Severity distribution is unaffected — no rule changed tier this release.
- Benchmark scores are unchanged: zero signature delta across OWASP Benchmark, SecuriBench Micro, BenchmarkPython, Juliet-C#, nodegoat and dvna, with identical OWASP TPR/FPR.

## [4.9.12] - 2026-09-10

### Changed
- Adopts `circle-ir@4.9.12`. No CLI flag or output-shape changes.

### Consumer Impact
- **Severities move upward.** circle-ir #281 threads finding confidence into the severity rules, which were previously unable to rate `xss`, `path_traversal`, `xxe`, `ssrf`, `ldap_injection` or `xpath_injection` above `medium`. Scans will report more `high` rows for identical code — 152 of 175 findings shifted `medium` → `high` on SecuriBench Micro, with none added, removed or lowered. If you filter with `--severity high` or gate CI on high-or-critical counts, re-baseline the threshold.
- `res.redirect('/relative?x=' + tainted)` no longer reports `open_redirect` (it still reports `crlf`).

## [4.9.11] - 2026-09-10

### Fixed
- **Duplicate vulnerabilities in scan output (#284 defect 3).** `taint.flows` was mapped 1:1 to vulnerabilities, so two flows reaching the same sink (same type and line, different source lines) reported the same defect twice. `dedupeVulnerabilities` now collapses by `(type, line)`, keeping the highest severity and preserving order.

### Changed
- Adopts `circle-ir@4.9.11` (five taint-precision fixes: C# object-carried SQL duplicates, cross-method alias leakage, C# signature-line co-tainting, `RegExp.exec` as command injection, Python `compile` as code injection) and `@cognium/project-profile-detect@1.1.1` (deterministic Maven parent inheritance). No CLI flag or output-shape changes.

## [4.9.10] - 2026-09-01

### Changes

- (no commits since last release)

## [4.9.9] - 2026-08-26

### Changed
- Bump `circle-ir` to 4.9.9, which removes quadratic slowdowns when analyzing large C#/Java files (scans that previously appeared to hang on very large repos now complete in seconds). No CLI behavior or output changes.

## [4.9.8] - 2026-08-25

### Added
- Build provenance in `--version`: the build now stamps the git commit SHA and UTC timestamp (via `bun --define`), printed as a `build <sha> · <time>` line so it is verifiable which source a build ran from. Source (unbuilt) runs omit the line. (#279)

### Changed
- Internal runtime dependencies (`circle-ir`, `@cognium/project-profile-detect`) are now exact-pinned instead of caret ranges, so a published `cognium-dev@X` always resolves the exact `circle-ir@X` it was built and tested against rather than silently adopting a newer, untested version. `release.sh` keeps runtime deps exact each release. Adopts circle-ir@4.9.8.

### Fixed
- Regenerated `package-lock.json` (was stale at 4.4.0), removing two nested stale circle-ir 3.x copies so `npm ci` resolves a tree that matches the checked-out sources. (#279)

## [4.9.7] - 2026-08-22

Adopts [`circle-ir@4.9.7`](https://www.npmjs.com/package/circle-ir) — C#/.NET (experimental): `[FromQuery]`/`[FromBody]` controller parameters are now confirmed request sources, so cross-file taint (controller → helper-file sink) is detected. No CLI surface change.

## [4.9.6] - 2026-08-22

Adopts [`circle-ir@4.9.6`](https://www.npmjs.com/package/circle-ir) — C#/.NET (experimental): ASP.NET Minimal-API route-handler lambda parameters (`app.MapGet("/u/{id}", (string id) => …)`) are now taint sources; framework/DI parameters are not. No CLI surface change.

## [4.9.5] - 2026-08-22

Adopts [`circle-ir@4.9.5`](https://www.npmjs.com/package/circle-ir) — C#/.NET (experimental): `[FromBody]`/`[FromQuery]` DTO parameters are now taint sources, so tainted DTO properties (`d.Name`) reaching a sink are detected. No CLI surface change.

## [4.9.4] - 2026-08-22

Adopts [`circle-ir@4.9.4`](https://www.npmjs.com/package/circle-ir) — C#/.NET (experimental): flags AES/3DES ECB mode (`CipherMode.ECB`) as weak crypto (CWE-327). No CLI surface change.

## [4.9.3] - 2026-08-22

Adopts [`circle-ir@4.9.3`](https://www.npmjs.com/package/circle-ir) — C#/.NET (experimental): flags JWT signature verification disabled (`RequireSignedTokens = false` / bypass `SignatureValidator`, CWE-347) and insecure cookies (`CookieOptions { Secure = false / HttpOnly = false }`, CWE-614). No CLI surface change.

## [4.9.2] - 2026-08-21

Adopts [`circle-ir@4.9.2`](https://www.npmjs.com/package/circle-ir) — C#/.NET (experimental): flags TLS certificate verification disabled via an always-true `ServerCertificateValidationCallback` / `DangerousAcceptAnyServerCertificateValidator` (CWE-295). No CLI surface change.

## [4.9.1] - 2026-08-21

Adopts [`circle-ir@4.9.1`](https://www.npmjs.com/package/circle-ir) — C#/.NET (experimental): server-side template injection (RazorEngine `RunCompile`, RazorLight `CompileRenderStringAsync`, Handlebars `Compile`) now reported as code injection (CWE-94), taint-gated. No CLI surface change.

## [4.9.0] - 2026-08-21

Adopts [`circle-ir@4.9.0`](https://www.npmjs.com/package/circle-ir) — C#/.NET (experimental): field/property extraction unblocks cohesion metrics (`LCOM`) and god-class detection for C#, so `cognium-dev metrics` now reports them for C# code. No CLI surface change.

## [4.8.3] - 2026-08-21

Adopts [`circle-ir@4.8.3`](https://www.npmjs.com/package/circle-ir) — C#/.NET (experimental): an SSRF sink guarded by an inline exact-equality host allowlist (`if (host == "…") sink` / `if (host != "…") return; sink`) no longer false-positives (cognium-ai#328 shape 1, structurally distinguished from blocklist forms that still fire). No CLI surface change.

## [4.8.2] - 2026-08-21

Adopts [`circle-ir@4.8.2`](https://www.npmjs.com/package/circle-ir) — C#/.NET (experimental): `Process.Start(new ProcessStartInfo("grep", tainted) { UseShellExecute = false })` argv calls no longer false-positive as command injection (cognium-ai#328 shape 2). No CLI surface change.

## [4.8.1] - 2026-08-21

Adopts [`circle-ir@4.8.1`](https://www.npmjs.com/package/circle-ir) — C#/.NET (experimental): `DirectorySearcher.Filter` → LDAP injection (CWE-90), class-gated to avoid false positives on unrelated `.Filter` properties. No CLI surface change.

## [4.8.0] - 2026-08-21

Adopts [`circle-ir@4.8.0`](https://www.npmjs.com/package/circle-ir) — C#/.NET (experimental) now has a real control-flow graph, so `cognium-dev metrics` reports cyclomatic / loop / condition complexity and WMC for C# code (previously under-counted or absent). No CLI surface change.

## [4.7.4] - 2026-08-21

Adopts [`circle-ir@4.7.4`](https://www.npmjs.com/package/circle-ir) — C#/.NET (experimental): Blazor `MarkupString` → XSS, tainted `String.Format` → CWE-134, and Json.NET `TypeNameHandling` deserialization-config detection (CWE-502). No CLI surface change.

## [4.7.3] - 2026-08-21

Adopts [`circle-ir@4.7.3`](https://www.npmjs.com/package/circle-ir) — C#/.NET (experimental): three more canonical taint sinks (`PhysicalFile` → path traversal, `XPathNavigator.Select`/`Evaluate` → XPath injection, P/Invoke `system` → command injection). No CLI surface change.

## [4.7.2] - 2026-08-20

**Fixes C#/.NET scanning via the CLI.** `initWasm` registered grammar paths for 8 languages but omitted `csharp` (and `tsx`), so `cognium-dev scan` on a `.cs` file failed with `ENOENT: wasm/tree-sitter-csharp.wasm` — the C# engine support (shipped since 4.0.0) was unreachable through the CLI. Added `csharp` and `tsx` to both the npm and standalone `languagePaths`. `.cs` files now scan; `.tsx` files now parse.

Adopts [`circle-ir@4.7.2`](https://www.npmjs.com/package/circle-ir) — C#/.NET (experimental): xxe/deserialization sinks now convert to findings (cognium-ai#317), and `Process.Start(constNonShellExe, args)` argv calls no longer false-positive as command injection (cognium-ai#328). No CLI surface change.

## [4.7.1] - 2026-08-14

Adopts [`circle-ir@4.7.1`](https://www.npmjs.com/package/circle-ir) — performance: removes three O(n²) hot spots on large files (`unused-variable`, `computeChains`, `unrestricted-file-upload`); a realistic 46k-LOC C# file drops to ~2.4s (cognium-ai#305). Also adds Go `os.Args` as a taint source (cognium-dev#213). No CLI surface change.

## [4.7.0] - 2026-08-12

Adopts [`circle-ir@4.7.0`](https://www.npmjs.com/package/circle-ir) — C#/.NET (experimental) Phase-2 audit: `weak-hash` (CWE-328) and `weak-crypto` (CWE-327/326) flag MD5/SHA-1, DES/3DES/RC2 and weak RSA key sizes; `Process.Start(fileName, arguments)` argv overload now fires command-injection (cognium-dev#276); `Environment.GetEnvironmentVariable` is now a taint source (cognium-dev#277); XXE hardening (`XmlResolver=null`/`DtdProcessing=Prohibit`) is credited (cognium-dev#272); `missing-public-doc` covers C# (cognium-dev#274); and three new C# sink categories — open_redirect, CRLF/header-injection, and NoSQL (cognium-dev#273/#275). No CLI surface change.

## [4.6.0] - 2026-08-11

Adopts [`circle-ir@4.6.0`](https://www.npmjs.com/package/circle-ir) — new Java pass `insecure-deserialization-config` (CWE-502) deterministically flags XStream configured with a grant-all `AnyTypePermission` (cognium-dev#225). No CLI surface change.

## [4.5.0] - 2026-08-11

Adopts [`circle-ir@4.5.0`](https://www.npmjs.com/package/circle-ir) — C#/.NET (experimental) now detects object-carried SQL injection through ADO.NET command objects (`cmd.CommandText = tainted; … cmd.ExecuteScalar()`, the dominant Juliet C# shape; cognium-dev#271). No CLI surface change.

## [4.4.0] - 2026-08-11

Adopts [`circle-ir@4.4.0`](https://www.npmjs.com/package/circle-ir) — C#/.NET (experimental) now detects the ADO.NET `cmd.CommandText = "…" + x` SQL sink (cognium-ai#289). No CLI surface change.

## [4.3.1] - 2026-08-10

Adopts [`circle-ir@4.3.1`](https://www.npmjs.com/package/circle-ir) — fixes the root-exported `SupportedLanguage` type, which was missing `'csharp'` (a type-only bug; the engine already analyzed C#). No CLI surface change.

## [4.3.0] - 2026-08-10

Adopts [`circle-ir@4.3.0`](https://www.npmjs.com/package/circle-ir) — the redundant clickjacking-header finding pair (`missing-x-frame-options` + `missing-csp-frame-ancestors`) now emits as one finding (cognium-dev#262). Experimental C#/.NET support documented. No CLI surface change.

## [4.2.0] - 2026-08-10

Adopts [`circle-ir@4.2.0`](https://www.npmjs.com/package/circle-ir) — SSRF via Next.js/Remix destructured route params (`params.<seg>`) is now detected (cognium-ai#277). No CLI surface change.

## [4.1.0] - 2026-08-10

Adopts [`circle-ir@4.1.0`](https://www.npmjs.com/package/circle-ir) — `scan` now emits `prompt_injection` (CWE-1427 / OWASP LLM01) findings, which were previously only surfaced by the trust pass (cognium-ai#281). No CLI surface change.

## [4.0.0] - 2026-08-10

Adopts [`circle-ir@4.0.0`](https://www.npmjs.com/package/circle-ir) — **experimental C#/.NET support**. The CLI now recognizes `.cs` files (`.cs` → `csharp`) and scans them for the 10 supported C# CWE families. Major bump tracks circle-ir 4.0.0 (`SupportedLanguage` widening + ~5.4 MB grammar). Experimental / not yet benchmark-verified (see the circle-ir 4.0.0 notes).

## [3.218.0] - 2026-08-10

Adopts [`circle-ir@3.218.0`](https://www.npmjs.com/package/circle-ir) — `fetch`/`axios` in a browser client component is no longer flagged as SSRF (cognium-ai#279 R-3), gated to leave server-side fetches firing. No CLI surface change.

## [3.217.0] - 2026-08-10

Adopts [`circle-ir@3.217.0`](https://www.npmjs.com/package/circle-ir) — JS/TS FP round 2 (cognium-ai#279): `Array.find(fn)` and ORM query-builder objects no longer flagged as injection, and fixed-host URL templates no longer flagged as SSRF. No CLI surface change.

## [3.216.0] - 2026-08-09

Adopts [`circle-ir@3.216.0`](https://www.npmjs.com/package/circle-ir) — SSRF no longer fires when the URL is pinned to a fixed host by an anchored allow-list reject-guard (skillsregistry#49b). No CLI surface change.

## [3.215.0] - 2026-08-09

Adopts [`circle-ir@3.215.0`](https://www.npmjs.com/package/circle-ir) — two precision fixes from the skillsregistry audit: XSS no longer fires on Python `print()` (skillsregistry#51), and SSRF no longer fires on SDK entity lookups like `client.channels.fetch(id)` (skillsregistry#49). No CLI surface change.

## [3.214.0] - 2026-08-07

Adopts [`circle-ir@3.214.0`](https://www.npmjs.com/package/circle-ir) — language-scopes the Rust web-framework extractor so Java `Path`/`Form`/`Query` params are no longer mis-tagged as HTTP sources (cognium-ai#264 "Defect A"). No CLI surface change.

## [3.213.0] - 2026-08-06

Adopts [`circle-ir@3.213.0`](https://www.npmjs.com/package/circle-ir).

### Fixed

- **Fewer path-traversal false positives** — `new File(x).getName()` (basename
  strip) and `!file.getCanonicalPath().startsWith(base)` (containment guard) are
  now recognized as safe (circle-ir cognium-dev#269). Unguarded paths still fire.

4517 circle-ir tests pass, 143 CLI tests pass.

## [3.212.0] - 2026-08-06

Adopts [`circle-ir@3.212.0`](https://www.npmjs.com/package/circle-ir).

Library-only change — `generateFindings` gains optional sanitizer-awareness for
downstream scan consumers. No CLI-visible behavior change (the CLI reports from
the pass pipeline, which was already sanitizer-aware).

4515 circle-ir tests pass, 143 CLI tests pass.

## [3.211.0] - 2026-08-06

Adopts [`circle-ir@3.211.0`](https://www.npmjs.com/package/circle-ir).

### Fixed

- **Fewer XSS false positives** — `request.getAttribute()` / `getSession().getAttribute()`
  reads are no longer flagged as CWE-79 (circle-ir cognium-dev#270). A genuine
  reflected-XSS write still fires.

4509 circle-ir tests pass, 143 CLI tests pass.

## [3.210.0] - 2026-08-06

Adopts [`circle-ir@3.210.0`](https://www.npmjs.com/package/circle-ir).

### Fixed

- **Fewer path-traversal false positives** — a user path rejected by an
  `if (x.contains("..")) throw` guard before filesystem use is no longer
  flagged as CWE-22 (circle-ir cognium-dev#269). A genuinely unguarded path
  still fires.

4506 circle-ir tests pass, 143 CLI tests pass.

## [3.209.0] - 2026-08-04

Adopts [`circle-ir@3.209.0`](https://www.npmjs.com/package/circle-ir).

### Fixed

- **Two Java false-positive classes gone** (circle-ir cognium-ai#247): a
  parameterized `prepareStatement(q.replaceAll(…, "?"))` is no longer
  `sql_injection`, and a JSON API response `.body(…)` is no longer `xss`.
  Genuine concatenated SQL and text/html responses still fire.

4502 circle-ir tests pass, 143 CLI tests pass.

## [3.208.0] - 2026-08-04

Adopts [`circle-ir@3.208.0`](https://www.npmjs.com/package/circle-ir).

### Fixed

- **Far fewer XSS false positives** — `StringBuilder.append` / `StringBuffer.append`
  are no longer flagged as CWE-79 (circle-ir cognium-dev#268). String
  construction isn't an HTML-output sink; a genuine reflected-XSS write still
  fires.

4498 circle-ir tests pass, 143 CLI tests pass.

## [3.207.0] - 2026-08-04

Adopts [`circle-ir@3.207.0`](https://www.npmjs.com/package/circle-ir).

### Fixed

- **Secrets scan now catches credentials in connection strings** — a hardcoded
  password in a `postgres://` / `mysql://` / `mongodb://` / `redis://` / `amqp://`
  URL is now reported (circle-ir cognium-ai#253).

4494 circle-ir tests pass, 143 CLI tests pass.

## [3.206.0] - 2026-08-04

Adopts [`circle-ir@3.206.0`](https://www.npmjs.com/package/circle-ir).

### Fixed

- **`log_injection` / `format_string` / `nosql_injection` findings now surface**
  through the `generateFindings` path (circle-ir cognium-ai#129) — previously
  the taint engine produced the flow but the finding layer dropped it.

4489 circle-ir tests pass, 143 CLI tests pass.

## [3.205.0] - 2026-08-03

Adopts [`circle-ir@3.205.0`](https://www.npmjs.com/package/circle-ir).

### Fixed

- Fewer false positives — a `logger.query(...)` call no longer reports as SQL
  injection (circle-ir classless-`query` safe-receiver fix).

### Added

- **`sbom` emits license fields** — the project's own license (from
  package.json) and per-dependency licenses recorded in `package-lock.json`
  now appear in CycloneDX (`licenses`) and SPDX (`licenseDeclared`) output.

4485 circle-ir tests pass, 143 CLI tests pass.

## [3.204.0] - 2026-08-03

Adopts [`circle-ir@3.204.0`](https://www.npmjs.com/package/circle-ir).

### Added

- **`sbom` now reads lockfiles** — `package-lock.json` / `npm-shrinkwrap.json`,
  `poetry.lock`, and `Cargo.lock` — for exact, transitive dependency versions.
  A lockfile **supersedes** its sibling manifest (e.g. `package-lock.json`
  drops `package.json`), so packages are listed once at their resolved version
  rather than both as a range and an exact.

4473 circle-ir tests pass, 142 CLI tests pass.

## [3.203.0] - 2026-08-03

Adopts [`circle-ir@3.203.0`](https://www.npmjs.com/package/circle-ir).

### Added

- **`sbom` now discovers `pyproject.toml` and `build.gradle`(`.kts`)** in
  addition to package.json / requirements.txt / pom.xml / Cargo.toml / go.mod
  — seven manifest forms across six ecosystems.

4468 circle-ir tests pass, 140 CLI tests pass.

## [3.202.0] - 2026-08-03

Adopts [`circle-ir@3.202.0`](https://www.npmjs.com/package/circle-ir).

### Added

- **`cognium-dev sbom <path>`** — generate a Software Bill of Materials from a
  project's manifests. Discovers `package.json` / `requirements.txt` /
  `pom.xml` / `Cargo.toml` / `go.mod` (skipping `node_modules`, `vendor`,
  `target`, `dist`, `build`, `out`), aggregates + de-dupes their dependencies,
  and writes **CycloneDX 1.5** (`-f cyclonedx`, default) or **SPDX 2.3**
  (`-f spdx`) to stdout or `--output <file>`.
  - `--prod-only` excludes dev/test dependencies.
  - `--deterministic` omits the timestamp / serialNumber / namespace for
    reproducible output.
  - Payload to stdout, status to stderr. CVE matching is out of scope
    (deterministic SAST — no network).

4464 circle-ir tests pass, 140 CLI tests pass.

## [3.201.0] - 2026-08-02

Adopts [`circle-ir@3.201.0`](https://www.npmjs.com/package/circle-ir).

Completes DOM `.value` source coverage — reads off `getElementsByName` /
`getElementsByClassName` / `getElementsByTagName` / `querySelectorAll` now
surface DOM-based XSS flows in browser-JS scans.

**No CLI-side code changes.** 4452 circle-ir tests pass, 133 CLI tests pass.

## [3.200.0] - 2026-08-02

Adopts [`circle-ir@3.200.0`](https://www.npmjs.com/package/circle-ir).

Framework taint-coverage expansion — new SQL-injection sinks (TypeORM
QueryBuilder fragments, Django `RawSQL`) and Micronaut/Quarkus annotation
sources surface as additional findings in scans of those stacks.

**No CLI-side code changes.** 4446 circle-ir tests pass, 133 CLI tests pass.

## [3.199.0] - 2026-08-02

Adopts [`circle-ir@3.199.0`](https://www.npmjs.com/package/circle-ir).

### Fixed

- **`SINK_SEVERITY` / `SINK_CWE` now cover all sink types.** Four sink types
  in circle-ir's `SinkType` union — `insecure_storage` (medium, CWE-922),
  `prototype_pollution` (high, CWE-1321), `regex_dos` (high, CWE-1333) and
  `unsafe_memory` (high, CWE-119) — were absent from both maps. A cross-file
  taint flow of one of these types rendered with a defaulted `high` severity
  and an undefined CWE. Both maps are now exhaustive over `SinkType`.

### Notes

- **`ir.types` now includes TypeScript `interface` declarations** (new
  `kind: 'interface'` entries) where earlier versions emitted none. Text/JSON/
  SARIF scan output is unaffected — the CLI does not surface `ir.types`.

4425 circle-ir tests pass, 133 CLI tests pass.

## [3.198.0] - 2026-08-02

Adopts [`circle-ir@3.198.0`](https://www.npmjs.com/package/circle-ir).

### Consumer Impact

- **`SOURCE_TYPES` was not actually exported in 3.197.0** despite that
  release's notes — fixed here, along with a new `SINK_TYPES`. Both are
  runtime arrays importable from the package entry.
- `language: 'tsx'` passed programmatically to `analyze()` is now normalized
  to `'typescript'`; such callers previously got a clean parse with almost no
  findings. CLI scans were never affected — `.tsx` has always mapped to
  `'typescript'`.

**No CLI-side code changes.** 4418 circle-ir tests pass, 133 CLI tests pass.

## [3.197.0] - 2026-08-01

Adopts [`circle-ir@3.197.0`](https://www.npmjs.com/package/circle-ir).

### Consumer Impact

- **Four sink types gained rule metadata** — `insecure_storage` (medium),
  `prototype_pollution` (high), `regex_dos` (high), `unsafe_memory` (high).
  They previously resolved to a CWE-20 placeholder. Consumers that skip
  severity policy for placeholder types will now apply their ceiling to these
  four; with a cap of one tier above `severityLevel`, only `insecure_storage`
  can demote an existing finding. Expect this in a baseline diff — the
  findings are unchanged, their permitted ceiling is not.
- **Correcting 3.195.0:** `user_input` / `env_var` are still emitted by
  JavaScript (and Go/Rust for `env_var`). Only the Python duplicates were
  removed. Keep any fallback.
- Nothing is removed in this release; all union changes are additive.

**No CLI-side code changes** — this release propagates engine changes from the
pinned `circle-ir` dependency. 4410 circle-ir tests pass, 133 CLI tests pass.

## [3.196.0] - 2026-07-31

Adopts [`circle-ir@3.196.0`](https://www.npmjs.com/package/circle-ir): the
OWASP BenchmarkPython false-positive audit — flow-level false positives on
that corpus go **72 → 0** (9.3% → 0.0% FPR) with every true positive
preserved, via per-element list taint, constant-branch folding, four narrow
Python guard sanitizers, inline XPath quote-escape recognition, and a fix to
the Python XPath filter stage.

**No CLI-side code changes** — this release only propagates the engine
improvements from the pinned `circle-ir` dependency. Suite 4391 pass,
2 skipped, 1 todo, 0 regressions vs 3.195.0.

**Reading the numbers:** these are flow-level results. A scorer that flags a
file whenever it contains both a source and a sink, without consulting
`taint.flows`, cannot observe a sanitized flow and will show far less
movement.

## [3.195.0] - 2026-07-31

Adopts [`circle-ir@3.195.0`](https://www.npmjs.com/package/circle-ir):
taint-registry consolidation (#4 follow-up) — `DEFAULT_SINKS` /
`DEFAULT_SOURCES` are now the canonical registries, 77 duplicate
registrations removed, Python `exec` no longer double-reports as CWE-78,
and a new Python traversal-guard sanitizer cuts BenchmarkPython pathtraver
false positives from 28 to 10 with no true-positive loss.

**No CLI-side code changes** — this release only propagates the engine
improvements from the pinned `circle-ir` dependency. Suite 4354 pass,
2 skipped, 1 todo, 0 regressions vs 3.194.0.

> **Correction (2026-08-01).** The claim below that `user_input` / `env_var`
> are "no longer emitted" is wrong: 3.195.0 removed only the *Python*
> duplicates. JavaScript still emits `user_input`, and JavaScript, Go and Rust
> still emit `env_var`. Consumers keeping a fallback for those values need it
> for current engines, not only for older ones. Both are now `@deprecated`
> members of the published `SourceType` union and will not be removed outside a
> release that says so. See the next release's notes.

**Output note:** `ir.taint.sources` no longer emits the `user_input` or
`env_var` type strings (neither was a member of the published `SourceType`
union); Python `input()` / `os.getenv()` now report `io_input` /
`env_input`. JSON and SARIF consumers keying on those values should update.

## [3.194.0] - 2026-07-30

Adopts [`circle-ir@3.194.0`](https://www.npmjs.com/package/circle-ir):
OWASP-LLM01 prompt-injection (#267) — delimiter-wrap safety gate
(precision, all languages), Go struct-field recall (multi-line composite
literals), and an opt-in off-by-default speculative param-source +
client-less construction detector for library/agent code.

**No CLI-side code changes** — this release only propagates the engine
improvements from the pinned `circle-ir` dependency. Suite 4323 pass,
2 skipped, 1 todo, 0 default-path regressions vs 3.193.0. The speculative
mode is OFF by default; the prompt-injection heuristics are verified via
`trust-regression`.

See the [circle-ir 3.194.0 changelog](https://www.npmjs.com/package/circle-ir/v/3.194.0) for full engine detail.

## [3.193.0] - 2026-07-27

Adopts [`circle-ir@3.193.0`](https://www.npmjs.com/package/circle-ir):
Rust cross-file taint (#146) + multi-hop recall, def-precise cross-file
reassignment clobber for Java/JS/Rust/Go (#266), and a #265 JSON.parse
precision lock.

**No CLI-side code changes** — this release only propagates the engine
improvements from the pinned `circle-ir` dependency. Suite 4295 pass,
2 skipped, 1 todo, 0 regressions vs 3.192.0. The cross-file changes touch
shared infrastructure across all six languages; benchmark verification is
the authoritative regression signal — see the circle-ir 3.193.0 changelog.

See the [circle-ir 3.193.0 changelog](https://www.npmjs.com/package/circle-ir/v/3.193.0) for full engine detail.

## [3.192.0] - 2026-07-24

Adopts [`circle-ir@3.192.0`](https://www.npmjs.com/package/circle-ir),
which ships the twelfth #213 slice — bash shell-quote sanitizers
(`printf '%q'` + `${var@Q}` recognized as command_injection /
code_injection sanitizers).

**No CLI-side code changes** — this release only propagates the
engine improvements from the pinned `circle-ir` dependency. Suite
4277 pass, 2 skipped, 0 regressions vs 3.191.0.

See the [circle-ir 3.192.0 changelog](https://www.npmjs.com/package/circle-ir/v/3.192.0) for full engine detail.

## [3.191.0] - 2026-07-24

Adopts [`circle-ir@3.191.0`](https://www.npmjs.com/package/circle-ir),
which ships the eleventh #213 slice — async Python framework source
parity (aiohttp `request.rel_url`/`remote`/`raw_headers`/`transport`
+ Quart `Request.get_json`/`get_data`/`form`/`files`).

**No CLI-side code changes** — this release only propagates the
engine improvements from the pinned `circle-ir` dependency. Suite
4274 pass, 2 skipped, 0 regressions vs 3.190.0.

See the [circle-ir 3.191.0 changelog](https://www.npmjs.com/package/circle-ir/v/3.191.0) for full engine detail.

## [3.190.0] - 2026-07-24

Adopts [`circle-ir@3.190.0`](https://www.npmjs.com/package/circle-ir),
which ships the tenth #213 slice — modern JS/TS framework sources
(NextJS App Router `req.nextUrl`, Angular ActivatedRoute, Remix
LoaderArgs, SvelteKit event.params/url).

**No CLI-side code changes** — this release only propagates the
engine improvements from the pinned `circle-ir` dependency. Suite
4269 pass, 2 skipped, 0 regressions vs 3.189.0.

See the [circle-ir 3.190.0 changelog](https://www.npmjs.com/package/circle-ir/v/3.190.0) for full engine detail.

## [3.189.0] - 2026-07-24

Adopts [`circle-ir@3.189.0`](https://www.npmjs.com/package/circle-ir),
which ships the ninth #213 slice — Go web framework sources
(Gin/Echo/Fiber/Chi/Beego/mux) + Go body-binder DFG hooks
(BindJSON/BodyParser/etc.) modeled as opaque-codec destination
re-defs.

**No CLI-side code changes** — this release only propagates the
engine improvements from the pinned `circle-ir` dependency. Suite
4264 pass, 2 skipped, 0 regressions vs 3.188.0.

See the [circle-ir 3.189.0 changelog](https://www.npmjs.com/package/circle-ir/v/3.189.0) for full engine detail.

## [3.188.0] - 2026-07-24

Adopts [`circle-ir@3.188.0`](https://www.npmjs.com/package/circle-ir),
which ships the eighth #213 slice — NestJS controller param decorator
sources (@Param, @Req, @Session, @Ip, @HostParam, @UploadedFile).

**No CLI-side code changes** — this release only propagates the
engine improvements from the pinned `circle-ir` dependency. Suite
4258 pass, 2 skipped, 0 regressions vs 3.187.0.

See the [circle-ir 3.188.0 changelog](https://www.npmjs.com/package/circle-ir/v/3.188.0) for full engine detail.

## [3.187.0] - 2026-07-24

Adopts [`circle-ir@3.187.0`](https://www.npmjs.com/package/circle-ir),
which ships the seventh #213 slice — Java sanitizer parity. Rounds
out PreparedStatement setter coverage to the full JDBC 4.x surface,
adds Apache Commons Text / Guava / OWASP HTML sanitizer XSS helpers,
and registers Base64 / Hex / MessageDigest as taint barriers.

**No CLI-side code changes** — this release only propagates the
engine improvements from the pinned `circle-ir` dependency. Suite
4253 pass, 2 skipped, 0 regressions vs 3.186.0.

See the [circle-ir 3.187.0 changelog](https://www.npmjs.com/package/circle-ir/v/3.187.0) for full engine detail.

## [3.186.0] - 2026-07-24

Adopts [`circle-ir@3.186.0`](https://www.npmjs.com/package/circle-ir),
which ships the sixth #213 slice — JS/Node and Go sanitizer coverage.
Parallel to the 3.185.0 Python slice.

**No CLI-side code changes** — this release only propagates the
engine improvements from the pinned `circle-ir` dependency. Suite
4246 pass, 2 skipped, 0 regressions vs 3.185.0.

See the [circle-ir 3.186.0 changelog](https://www.npmjs.com/package/circle-ir/v/3.186.0) for full engine detail.

## [3.185.0] - 2026-07-23

Adopts [`circle-ir@3.185.0`](https://www.npmjs.com/package/circle-ir),
which ships the fifth slice of #213 — Python sanitizer coverage:
adds urllib.parse URL encoders, bleach.linkify, Django `html.escape`
/ `strip_tags`, jinja2/flask escape, xml.sax.saxutils, `re.escape`
(ReDoS + code_injection), and SQLAlchemy/psycopg2 SQL helpers, plus
a narrow bare-import call-resolution fix in the sanitizer matcher.

**No CLI-side code changes** — this release only propagates the
engine improvements from the pinned `circle-ir` dependency. Suite
4238 pass, 2 skipped, 0 regressions vs 3.184.0.

See the [circle-ir 3.185.0 changelog](https://www.npmjs.com/package/circle-ir/v/3.185.0) for full engine detail.

## [3.184.0] - 2026-07-23

Adopts [`circle-ir@3.184.0`](https://www.npmjs.com/package/circle-ir),
which ships the third and fourth slices of #213: JS/TS WebSocket
callback-parameter sources (closes the 3.183.0 deferral) and bash
`read` / `mapfile` / `readarray` / `getopts` builtin sources.

**No CLI-side code changes** — this release only propagates the
engine improvements from the pinned `circle-ir` dependency. Suite
4232 pass, 2 skipped, 0 regressions vs 3.183.0.

See the [circle-ir 3.184.0 changelog](https://www.npmjs.com/package/circle-ir/v/3.184.0) for full engine detail.

## [3.183.0] - 2026-07-23

Adopts [`circle-ir@3.183.0`](https://www.npmjs.com/package/circle-ir),
which ships the second slice of the #213 transport-channel matrix —
WebSocket handler payload sources for Python (FastAPI / Starlette /
Django Channels), Go (gorilla/websocket + nhooyr), and Java (Jakarta
WebSocket + Spring STOMP). Additive-only.

**No CLI-side code changes** — this release only propagates the
engine improvements from the pinned `circle-ir` dependency. Suite
4219 pass, 2 skipped, 0 regressions vs 3.182.0.

See the [circle-ir 3.183.0 changelog](https://www.npmjs.com/package/circle-ir/v/3.183.0) for full engine detail.

## [3.182.0] - 2026-07-23

Adopts [`circle-ir@3.182.0`](https://www.npmjs.com/package/circle-ir),
which closes the `#243` Go taint-propagation ticket by shipping all
four benchmark shapes: closure capture (test lock), range-clause
loop-carried taint, opaque-codec roundtrip (json/xml/yaml/gob
Unmarshal + Decoder.Decode), and package-global store/read across
functions. A companion compound-expression sink-match fix in
`taint-propagation.ts` catches `sink("..." + v)` shapes where the
sink arg is a concat expression rather than a bare identifier.

**No CLI-side code changes** — this release only propagates the
engine improvements from the pinned `circle-ir` dependency. Suite
4212 pass, 2 skipped, 0 regressions vs 3.181.0.

See the [circle-ir 3.182.0 changelog](https://www.npmjs.com/package/circle-ir/v/3.182.0) for full engine detail.

## [3.181.0] - 2026-07-23

Adopts [`circle-ir@3.181.0`](https://www.npmjs.com/package/circle-ir),
which bundles three engine commits since 3.180.0: `#264` `.format_map`
extension + PythonReceiverTaintFormatPass rewire to a working taint
signal (the pass shipped in 3.180.0 was dead code; now genuinely
functions as a fallback to Sprint 86 for cases outside the
Flask/Django/FastAPI framework gate), `#261` npm `package.json`
plumbing (mirrors the 3.180.0 Rust plumbing; plumbing-only ship —
no JS deserializer has a clean version-safety story), `#213` first
transport-channel slice (AWS Lambda / API Gateway `event.X` sources
for JS/TS + Python).

**No CLI-side code changes** — this release only propagates the
engine improvements from the pinned `circle-ir` dependency. Suite
4204 pass, 2 skipped, 0 regressions vs 3.180.0.

### API surface additions (for consumers of `analyze()`)

- `AnalyzerOptions.dependencyContext.js?: { packageJson?: string }`

Existing consumers unchanged. See the [circle-ir 3.181.0 changelog](https://www.npmjs.com/package/circle-ir/v/3.181.0) for full engine detail.

## [3.180.0] - 2026-07-23

Adopts [`circle-ir@3.180.0`](https://www.npmjs.com/package/circle-ir),
which bundles five engine commits since 3.179.0: three more `#261`
`dependencyContext` slices (Rust `Cargo.toml` plumbing, Gradle
version-catalog `libs.versions.toml`, Gradle `constraints { version {
strictly } }` sub-block form) and two more `#264` `format_string`
bites (SLF4J / JUL / log4j Logger classification decision documented,
Python receiver-taint pass for `taintedFmt.format(...)` shapes).

**No CLI-side code changes** — this release only propagates the
engine improvements from the pinned `circle-ir` dependency. Suite
4181 pass, 2 skipped, 0 regressions vs 3.179.0.

### API surface additions (for consumers of `analyze()`)

- `AnalyzerOptions.dependencyContext.rust?: { cargoToml?: string }`
- `AnalyzerOptions.dependencyContext.java.libsVersionsToml?: string`

Existing consumers unchanged. See the [circle-ir 3.180.0 changelog](https://www.npmjs.com/package/circle-ir/v/3.180.0) for full engine detail.

## [3.179.0] - 2026-07-23

Adopts [`circle-ir@3.179.0`](https://www.npmjs.com/package/circle-ir),
which bundles five engine commits since 3.178.0: the #260 Go fiber
`c.Redirect` arg[0] flow-gap fix (root cause was a shared-taint-matcher
sinkMap-dedup ordering bug; exact-class-match tiebreaker in
`calculateSinkConfidence` restores the fiber pattern's precedence
over the fuzzy gin `Context` match), the #263 perf harness +
baseline check-in (`packages/circle-ir/perf/`), the #264
`format_string` sink additions (5 Java `MessageFormat` /
`PrintStream` / `PrintWriter` + 3 Go `log.{Printf,Fatalf,Panicf}`),
and two #261 slices extending `dependencyContext`: Gradle
`build.gradle` (Groovy + Kotlin DSL, direct + interpolated forms)
and Python `requirements.txt` / `pyproject.toml` for the new PyYAML
≥ 6.0 default-safe Gate D.

**No CLI-side code changes** — this release only propagates the
engine improvements from the pinned `circle-ir` dependency. Suite
4146 pass, 2 skipped, 0 regressions vs 3.178.0.

### API surface additions (for consumers of `analyze()`)

- `AnalyzerOptions.dependencyContext.java.buildGradle?: string`
- `AnalyzerOptions.dependencyContext.python?: { requirementsTxt?: string; pyprojectToml?: string }`
- `DeserializationSafetyGatePass` result gains `droppedPyYaml: number`

Existing consumers unchanged. See the [circle-ir 3.179.0 changelog](https://www.npmjs.com/package/circle-ir/v/3.179.0) for full engine detail.

## [3.178.0] - 2026-07-23

Adopts [`circle-ir@3.178.0`](https://www.npmjs.com/package/circle-ir),
which lands two Large-group tickets: the new deserialization safety
gate (#258) and the note-level finding coalescer (#143). No CLI-side
code changes; version-bump-only propagation.

### New engine API surface

- `AnalyzerOptions.dependencyContext?: DependencyContext` —
  optional dep-manifest context (currently
  `{ java?: { pomXml?: string } }`). When supplied, the new
  `deserialization-safety-gate` pass drops Fastjson
  `*_noneautotype`-defused sinks. Pillar I: circle-ir never reads
  the filesystem; caller passes raw manifest text.
- Optional `labels?: string[]` on `SastFinding` — carries co-located
  rule_ids when the note-level coalescer folded a group. Consumers
  keying on `rule_id` continue to work unchanged; consumers that
  want every co-located rule union `rule_id` + `labels`.

### CLI consumers to consider

- Reading `dependencyContext.java.pomXml` from the scanned project
  root and passing it through to `analyze()` / `analyzeProject()`
  would unlock the Fastjson FP suppression on real projects. Not
  wired in this ship — separate CLI work.
- Text / JSON / SARIF formatters could surface `finding.labels[]`
  when present (rendering `[rule_id + labels…]`, adding
  `properties.additionalLabels` on SARIF results). Additive; the
  existing single-`rule_id` output stays valid.

See the [circle-ir 3.178.0 changelog](https://www.npmjs.com/package/circle-ir/v/3.178.0)
for full engine detail.

## [3.177.0] - 2026-07-23

Adopts [`circle-ir@3.177.0`](https://www.npmjs.com/package/circle-ir),
which bundles the #254 perf partials (T1#5 `receiverMightBeClass`
memo, T2#7 language-filter hoist, T2#10 `walkBackwardDefs` memo, T1#2
constant-prop tree-walk fusion, T2#9 `buildCFG` Bash + Go nodeCache
reuse), the #257 Java `code_injection` `*Parser` semantic gate (closes
yahoo/elide `ExpressionParser.parse()` FP), and the #240 ship 2
zero-recall framework sink coverage (Python pickle / marshal / dill /
jsonpickle + JS node-serialize deserialization; Python pymongo + Java
Spring Data MongoTemplate + Go mongo-driver `Collection` NoSQL
injection) plus the Go local-receiver type resolver that ship 1
(3.175.0) documented as gated.

**No CLI-side code changes** — this release only propagates the
engine improvements from the pinned `circle-ir` dependency. Suite
4087 pass, 3 skipped, 0 regressions vs 3.176.0.

### IR semantic change (downstream consumers)

`CallInfo.receiver` for Go calls whose operand names a resolvable
local variable now holds the type's last identifier segment instead
of the operand text (e.g. `c` with declared `*gin.Context` →
`"Context"`). Package-qualified operands (`fmt.Sprintf(...)`) keep
the package name as before. Consumers that read
`ProjectAnalysis.files[].taint.sinks[].receiver` or
`FileAnalysis.calls[].receiver` for Go should treat the field as
"resolved type when known, operand text otherwise."

See the [circle-ir 3.177.0 changelog](https://www.npmjs.com/package/circle-ir/v/3.177.0)
for full engine detail.

## [3.176.0] - 2026-07-20

Adopts [`circle-ir@3.176.0`](https://www.npmjs.com/package/circle-ir),
which closes two CRITICAL Java false positives (cognium-dev#256) by
extending the sink-shape gates from #22 (`safe_if_class_literal_at`)
and #179 (`PROCESS_BUILDER_ARGV_FORM_RE`) with a same-file
argument-type resolver. Both gates previously matched only the direct
literal argument form and now recognize bare-identifier (parameter,
field) and same-file method-call return-type indirection:

- `readValue(json, templateClass)` where `templateClass: Class<T>` →
  no longer fires CWE-502 (jib repro).
- `new ProcessBuilder(buildCommand(binary))` where `buildCommand`
  returns `List<String>` → no longer fires CWE-78 (flyingsaucer
  repro).

Recall preserved: `Class.forName(x)`, `getClass()`, and bare
`String`-typed `ProcessBuilder(userCmd)` arguments still fire.

- **CLI.** No CLI-surface changes. The gate refinement flows
  through existing text / JSON / SARIF paths automatically.
- **Naming — Pillar I.** No LLM/AI wording in the CLI, help
  text, or CHANGELOG.

## [3.175.0] - 2026-07-17

Adopts [`circle-ir@3.175.0`](https://www.npmjs.com/package/circle-ir),
which extends framework-sink coverage for two previously zero-recall
vulnerability categories from the variant-coverage matrix:
`open_redirect` (CWE-601) and `trust_boundary` (CWE-501).
Cognium-dev#240 ship 1.

- **CLI formatters.** No changes required — `open_redirect` and
  `trust_boundary` sink categories were already wired in
  `SINK_SEVERITY`, `SINK_CWE`, and `VULNERABILITY_HELP`. The
  additional framework sinks flow through existing text / JSON /
  SARIF output paths automatically.
- **New sink surface (engine).** ~24 new entries added to the
  runtime DEFAULT_SINKS table — Python (Django/FastAPI/Starlette
  redirects, Django cache), JS/TS (Koa/Fastify/Express/Next.js
  redirects, Storage.setItem, Express res.cookie), Java
  (RedirectView/setUrl, Response.seeOther/temporaryRedirect,
  javax.servlet Cookie/setValue, SecurityContext.setAuthentication,
  System.setProperty) and Go (net/http.Redirect + catalog entries
  for gin/fiber gated on Go local-receiver typing).
- **Bug fix (engine).** Classless Rust `Redirect` sink entry was
  hijacking Go `c.Redirect(status, url)` calls with the wrong
  argument position; now scoped to `languages: ['rust']`.
- **Naming — Pillar I.** Categories remain `open_redirect` and
  `trust_boundary` — no LLM/AI wording in CLI source, help text,
  or CHANGELOG.

## [3.174.0] - 2026-07-16

Adopts [`circle-ir@3.174.0`](https://www.npmjs.com/package/circle-ir),
which introduces a new sink category `prompt_injection` (CWE-1427)
covering Python (openai/anthropic/litellm/langchain), JS/TS
(openai/anthropic/vercel-ai/langchain.js), Java (langchain4j/spring-ai/
openai-java) and Go (go-openai/langchaingo) prompt-construction APIs.
Cognium-dev#248.

- **CLI formatters.** `src/formatters.ts` extended with
  `prompt_injection: 'high'` in `SINK_SEVERITY`,
  `prompt_injection: 'CWE-1427'` in `SINK_CWE`, and a new entry in
  `VULNERABILITY_HELP` (description + fix guidance). Existing
  text / JSON / SARIF output paths pick up the new sink category
  automatically.
- **Naming — Pillar I.** Category is named `prompt_injection` (not
  `llm_injection`). No `LLM`/`AI` wording in CLI source, help text,
  or CHANGELOG.

## [3.173.0] - 2026-07-15

Engine bump only — adopts
[`circle-ir@3.173.0`](https://www.npmjs.com/package/circle-ir),
which ships Tier-2 perf fix T2-D (Java `buildResolutionContext`
cache-miss elimination) from cognium-dev#254. On the 500-file
langchain4j benchmark large-tier wall-clock drops 2592.4 ms →
2499.8 ms (-3.6%), throughput climbs 21 600 → 22 400 LOC/s (+3.7%),
`extractCalls` drops 246 ms → 99 ms (-59.8%). Cumulative vs 3.170.0:
**-14.7% wall-clock, +17.2% throughput.** Zero API-surface changes,
zero test regressions (4032 pass).

## [3.172.0] - 2026-07-15

Engine bump only — adopts
[`circle-ir@3.172.0`](https://www.npmjs.com/package/circle-ir),
which ships Tier-2 perf fixes T2-A (`buildCFG` nodeCache) and T2-C
(`extractImports` nodeCache) from cognium-dev#254. On the 500-file
langchain4j benchmark large-tier wall-clock drops 2762.1 ms →
2592.4 ms (-6.1%), throughput climbs 20 273 → 21 600 LOC/s (+6.5%).
Parse+graph phase itself drops 1040 ms → 846 ms (-18.7%).
Cumulative vs 3.170.0: **-11.5% wall-clock, +13.0% throughput.**
Zero API-surface changes, zero test regressions (4032 pass).

## [3.171.0] - 2026-07-15

Engine bump only — adopts
[`circle-ir@3.171.0`](https://www.npmjs.com/package/circle-ir),
which ships Tier-1 perf fixes H1 + H7 + H8 from cognium-dev#254.
On the 500-file langchain4j benchmark large-tier wall-clock drops
2929.8 ms → 2762.1 ms (-5.7%), throughput climbs 19 112 → 20 273
LOC/s (+6.1%), taint-hot passes combined 971 ms → 789 ms (-18.7%).
Zero API-surface changes, zero test regressions (4032 pass).

## [3.170.0] - 2026-07-15

Engine bump only — adopts
[`circle-ir@3.170.0`](https://www.npmjs.com/package/circle-ir), which
extends `DEFAULT_SOURCES` to recognise four previously-silent taint
families (cognium-dev#242): GraphQL resolver arguments (TypeGraphQL,
Strawberry, Netflix DGS, SPQR), gRPC request metadata,
cache reads (Redis / Django cache / Jedis — second-order taint), and
JWT unverified-decode claims. Also fixes a language-filter gap in
the annotation-matching loops that would have caused Java Spring Data
`@Query` to misfire as a GraphQL taint source. All existing benchmark
scores are unchanged; the new sources are additive.

## [3.169.0] - 2026-07-15

Engine bump only — adopts
[`circle-ir@3.169.0`](https://www.npmjs.com/package/circle-ir), which
closes the CWE-Bench-Rust RustTest00015 SQL-injection FN
(cognium-dev#251). The classless second-arg `[…]` shortcut inside
`isParameterizedQueryCall` previously matched empty array literals
(`[]`), silently suppressing the `sql_injection` sink emission on
`conn.execute(&sql, [])` — the standard rusqlite shape when `sql` is
assembled via `format!` interpolation. CWE-Bench-Rust: TPR
94.4% → **100%**, F1 97.1% → **100%**. OWASP Benchmark (Java) and
SecuriBench Micro unchanged.

## [3.168.0] - 2026-07-11

Engine bump only — adopts
[`circle-ir@3.168.0`](https://www.npmjs.com/package/circle-ir), which
hoists the non-executable-source-line gate to `SinkFilterPass`
(cognium-dev#250). The 3.165.0 gate on `generateFindings()` never
covered the `taint.flows[]` / `taint.sources[]` channels; on
openapi-generator the CLI was surfacing 256/317 Critical+High flows
with `source.line` pointing at the Apache-2.0 license comment.
3.168.0 filters at the merged-source choke point so all three
channels (`taint.sources[]`, TaintPropagation flows, Interprocedural
flows) inherit the gate.

## [3.167.0] - 2026-07-11

Engine bump only — adopts
[`circle-ir@3.167.0`](https://www.npmjs.com/package/circle-ir), which
closes the require-entry-path channel mismatch: `taint.flows[]` is
now gated by the same reachability + profile predicate as
`findings[]`. Prior to this ship the CLI was reading SSRF / XSS /
insecure_deserialization / path-traversal flows straight from the
ungated channel, so the #237 classifier work never landed for a
large portion of taint findings. Measured coggiyadmin fixture delta
rises from 4/12 (3.166.1) to **10/13** on the JS + interop + Python
tail; residuals tracked in cognium-dev#252 (JS extractor synthetic
handlers, bash type/method emission).

Also picks up Option B from #252: file-level TIER_1 escalation for
JS/TS files with any express / fastify / koa / nestjs `http_route`
runtime registration.

## [3.166.1] - 2026-07-11

Engine bump only — adopts
[`circle-ir@3.166.1`](https://www.npmjs.com/package/circle-ir), which
adds `xml-entity-expansion` (both spellings) to the
`TAINT_FLOW_RULE_IDS` whitelist so require-entry-path can gate
XXE-adjacent findings on library/helper files. Follow-up to
cognium-dev#237.

## [3.166.0] - 2026-07-10

Engine bump only — adopts
[`circle-ir@3.166.0`](https://www.npmjs.com/package/circle-ir), which
extends the entry-point classifier from Java-only to Python /
JavaScript-TypeScript / Go / Bash and removes the Java-only gate in
`require-entry-path.ts`:

- **cognium-dev#237 — polyglot Tier-2 FPs.** The require-entry-path
  drop policy now applies to Python / JS-TS / Go / Bash findings on
  library-tier files (interop helpers, libapi utilities, benign
  shell scripts) with no reverse-BFS-reachable Tier-1 entry point.
  Closes the 14 polyglot fixtures listed in the ticket.
- Per-language safety guard: unsupported languages (rust, html, …)
  and files with zero Tier-1 keys for the finding's language retain
  findings unchanged — no OWASP Benchmark (Java) or rust-synthetic
  regression.
- No CLI-side changes. All Cognium output formats (text / JSON /
  SARIF) unaffected.

## [3.165.0] - 2026-07-10

Engine bump only — adopts
[`circle-ir@3.165.0`](https://www.npmjs.com/package/circle-ir), which
ships a defense-in-depth non-executable-source-line gate:

- **cognium-dev#250 — source misattribution.** Fabricated LLM-added
  taint sources whose line points at import/package/comment/annotation/
  const-literal declarations are now dropped inside `generateFindings()`
  before emission. Circle-ir standalone scans are unaffected (engine
  never emits such sources); downstream consumers (cognium-ai
  no-verification path) benefit immediately.
- New public utility: `isNonExecutableSourceLine(sourceCode, line,
  language)`.
- No CLI-side changes.

## [3.164.0] - 2026-07-10

Engine bump only — adopts
[`circle-ir@3.164.0`](https://www.npmjs.com/package/circle-ir), which
ships Rust derived-var sanitizer coverage:

- **Rust `aliasSanitizedFor` recording.** Sanitizer wraps around
  tainted Rust vars (`encode_text`, `html_escape`, …) now confer
  coverage to their downstream aliases and format-string
  compositions. Fixes cognium-dev#249 rust-synthetic
  `xss_safe_escaped` FP.
- **rust-synthetic**: TPR 100% unchanged, FPR **15.4% → 7.7%**,
  Score **84.6% → 92.3%**.
- No CLI-side changes.

## [3.163.0] - 2026-07-10

Engine bump only — adopts
[`circle-ir@3.163.0`](https://www.npmjs.com/package/circle-ir), which
ships a targeted `http_path → xss` reach-map fix:

- **`http_path` sources now reach `xss` sinks.** Prior to 3.163.0 the
  `canSourceReachSink` allow-list omitted `xss` from `http_path`, so
  URL path components (`getRequestURI/getRequestURL/getPathInfo/
  getServletPath`) reflected back into HTML output silently dropped
  their inline-colocation flow. SecuriBench Micro `Basic35.java` now
  detects the full 6/6 annotated `/* BAD */` flows.

**Benchmarks:** SecuriBench Micro TPR **97.7%** (was 97.2%), FPR
**6.7%** unchanged. `basic/` category 42/42 (100%). OWASP Benchmark
(Java) 100% TPR / 0% FPR unchanged.

No CLI surface changes. Full engine regression: 3801 pass, 2 skipped.

## [3.162.0] - 2026-07-09

Engine bump only — adopts
[`circle-ir@3.162.0`](https://www.npmjs.com/package/circle-ir), which
ships **cognium-dev #249** ("SecuriBench Micro URL-encoder sanitizer
FPR regression") + **#247** stale-premise close:

- **URL-encoder sanitizers now cover `open_redirect`.** Post-Sprint-82
  reclassification of `sendRedirect` from `ssrf` → `open_redirect`
  left the `encodeForURL/URLEncoder.encode/escapeUrl/urlEncode`
  sanitizer cluster silent on the new sink type. Sanitizer credit
  now applies. Closes SecuriBench Micro sanitizers-category
  FPR regression (66.7% → 0%).
- **Encode-then-decode bypass detection.** New `URLDecoder.decode`
  Java source + symmetric lower-bound guard on both sanitizer-credit
  backward walks correctly flag the
  `sendRedirect(URLDecoder.decode(URLEncoder.encode(userInput)))`
  shape (SecuriBench Micro `Sanitizers5.java`).

**Benchmarks:** SecuriBench Micro TPR 97.2% (was 96.3%), FPR **6.7%**
(was 13.3%). OWASP Benchmark (Java) 100% TPR / 0% FPR unchanged.

No CLI surface changes. Full engine regression: 3795 pass, 2 skipped.

## [3.161.0] - 2026-07-09

Engine bump only — adopts
[`circle-ir@3.161.0`](https://www.npmjs.com/package/circle-ir), which
ships **cognium-dev #241 non-Java** sink-signature FN fix (continuation
of the Java batch from 3.160.0):

- **Python `httpx` SSRF** — `httpx.get/post/request/stream/…` now
  emit `ssrf` CWE-918 (arg 0 or arg 1 depending on signature).
- **Python `asyncpg` SQL injection** —
  `Connection.execute/fetch/fetchrow/fetchval` emit `sql_injection`
  CWE-89 on arg 0.
- **Go `net/http.Redirect` open-redirect** —
  `http.Redirect(w, r, url, code)` emits `open_redirect` CWE-601 on
  arg 2.
- **Go `fasthttp` SSRF** — package-level
  `fasthttp.Get/Post/GetTimeout` (arg 1) and instance
  `Client.Do/DoTimeout` (arg 0) emit `ssrf` CWE-918. Previously fell
  through to generic `external_taint_escape` CWE-20.
- **Engine correctness** — narrow fix in
  `receiverMightBeClass` removes a bare `endsWith` suffix branch that
  caused `'fasthttp'.endsWith('http')` to spuriously collide across
  Go's `net/http` and `github.com/valyala/fasthttp` sink patterns.

No CLI surface changes. Full engine regression: 3790 pass, 2 skipped.

## [3.160.0] - 2026-07-09

Engine bump only — adopts
[`circle-ir@3.160.0`](https://www.npmjs.com/package/circle-ir), which
ships **cognium-dev #241 Java** sink-signature FN fix:

- **MyBatis annotation-string SQLi** — new
  `mybatis-annotation-sql-sink` pass detects `${varname}` interpolation
  in `@Select`/`@Update`/`@Insert`/`@Delete` / `*Provider` annotations
  on Mapper interfaces and emits synthetic `sql_injection` (CWE-89)
  sinks at each call site plus a declaration-site `SastFinding` on
  the annotated method itself (so standalone Mapper interfaces still
  hit). Correlates `${name}` refs via `@Param("name")` → declared
  parameter name → MyBatis positional convention (`${param1}`, `${0}`).
- **Apache HttpClient SSRF (chained-factory receiver)** — added a
  static-factory return-type registry to `TypeHierarchyResolver` so
  `HttpClients.createDefault().execute(new HttpGet(url))` now
  correctly fires `ssrf` (CWE-918), not `external_taint_escape`
  (CWE-20). Registered: `HttpClients.createDefault/createSystem`
  → `CloseableHttpClient`, `HttpClients.createMinimal` →
  `MinimalHttpClient`. Fits behind the pre-registered Apache HttpClient
  4.x + 5.x class-hierarchy facts (already in 3.156.0).

## [3.159.0] - 2026-07-09

Engine bump only — adopts
[`circle-ir@3.159.0`](https://www.npmjs.com/package/circle-ir), which
ships **cognium-dev #239 C4 residual** fix:

- **Java `Path.getFileName()` path-traversal sanitizer** — the aisec
  safe-mirror `SafeToctou.java` idiom
  `String leaf = Paths.get(userIn).getFileName().toString(); Paths.get(BASE, leaf);`
  is now correctly recognized. Prior to 3.159.0 this shape fired a
  cross-file `path_traversal` FP in project-mode scans. Fix ships a
  new `findJavaPathGetFileNameSanitizers()` emitter in
  `language-sources-pass` plus a new sanitizer post-filter step (2b)
  in `cross-file-pass` that consults per-file sanitizers before
  emitting cross-file taint paths.

Full details: [`circle-ir@3.159.0`
CHANGELOG](https://github.com/cogniumhq/circle-ir/blob/main/CHANGELOG.md#31590---2026-07-09).

## [3.158.0] - 2026-07-08

Engine bump only — adopts
[`circle-ir@3.158.0`](https://www.npmjs.com/package/circle-ir), which
ships **cognium-dev #246** regression fixes:

- **REG-155-01** — three Java compiled-template XSS FPs
  (`SafeFreemarkerRender`, `SafeHandlebarsCompile`,
  `SafeCompiledTemplateRender`) suppressed via a new sink-filter
  Stage 9g mirroring the code_injection Stage 9b safety gate for
  `xss`-typed template render/process/merge/apply sinks.
- **REG-155-02** — weak-crypto/Java recall drop on vulnerability
  fixtures (`EcbCipherTp.java` under `src/test/java/fpcorpus/`)
  fixed by tightening `isTestPath` for JVM-family source files
  (require JUnit filename convention) and by restricting
  `require-entry-path` reachability drops to taint-flow rule ids
  only (rule-based crypto/config findings are no longer masked
  under `unknown`/`application` profile).

See `packages/circle-ir/CHANGELOG.md` for details.

CLI surface unchanged.

## [3.157.0] - 2026-07-07

Engine bump only — adopts
[`circle-ir@3.157.0`](https://www.npmjs.com/package/circle-ir), which
ships **cognium-dev #239 C4 residual** — JavaScript sanitizer credit
gap fix (DFG-walk credit for the four supplementary flow generators
that emit `sanitized: false` without consulting the sanitizer registry).
Also adds symmetric/AEAD cipher output as a taint barrier for
Node.js `crypto.Cipher` and Java `javax.crypto.Cipher`. See
`packages/circle-ir/CHANGELOG.md` for details.

CLI surface unchanged.

## [3.156.0] - 2026-07-06

Engine bump only — adopts
[`circle-ir@3.156.0`](https://www.npmjs.com/package/circle-ir), which
ships **cognium-dev #241** Java sink-signature recall gaps:

- **#241 Part A** — MyBatis `${}` annotation SQL sinks: new
  `MyBatisAnnotationSqlSinkPass` emits synthetic `sql_injection`
  (CWE-89) sinks on Mapper interface method call sites when the
  method's `@Select` / `@Update` / `@Insert` / `@Delete` / `@*Provider`
  annotation contains raw `${varname}` interpolation. `#{name}` binding
  is safe and is not scanned. Custom mapper method names
  (`findByName`, `getUserById`) with `${}` are now flagged.
- **#241 Part B** — Apache HttpClient SSRF sink recognition:
  `TypeHierarchyResolver.registerCommonLibraries()` pre-loads Apache
  HttpClient 4.x + 5.x class-hierarchy facts (`CloseableHttpClient
  extends HttpClient`, transitive chain), and `taint-matcher` gained
  two `isSubtypeOf` branches gated on an arg-arity predicate.
  `CloseableHttpClient.execute(request)` now fires as `ssrf` /
  CWE-918 instead of the generic `external_taint_escape` / CWE-668
  fallback.

CLI surface unchanged — no new flags, no output-format changes.

## [3.155.0] - 2026-07-06

Engine bump only — adopts
[`circle-ir@3.155.0`](https://www.npmjs.com/package/circle-ir), which
ships **cognium-dev #238** (sanitizer-credit failure) and
**cognium-dev #239** (type-confusion over-fire).

- **#238** — DFG-walk sanitizer credit at `checkSanitized()` site #2;
  new `walkBackwardDefs()` primitive; new `chainsByToDef` lazy index
  on `CodeGraph.taint.chains`. Idiomatic
  `String safe = escape(x); sink(safe);` now receives credit.
- **#238 A.2** — Five missing XPath sanitizers registered
  (`XPathExpression.setXPathVariableResolver`,
  `Encoder.encodeForXPath`,
  `StringEscapeUtils.escapeXml{,10,11}`).
- **#238 A.3** — `Boolean.parseBoolean` added as
  `hardening_coercion` sanitizer across XSS / SQLi / path-traversal /
  command_injection / code_injection / XXE / LDAP / XPath / CRLF /
  log-injection.
- **#239 C.1** — `Class.forName(literal)` no longer flagged as
  code_injection.
- **#239 C.2** — `WeakCryptoPass` short-circuits on test-file paths
  (KAT fixtures with fixed IVs / hardcoded keys are no longer
  flagged). New reusable `path-classification.ts` predicate.
- **#239 C.4** — `document.write("literal")` /
  `document.writeln("literal")` no longer flagged. Concatenated /
  interpolated shapes preserved.

**#237** (polyglot entry-point classifier) deferred pending
testharness rerun.

## [3.154.0] - 2026-07-06

Engine bump only — adopts
[`circle-ir@3.154.0`](https://www.npmjs.com/package/circle-ir), which
paired-ships two `library/*` sink-narrowing tightenings targeting the
residual H+C false-positive stream on the Tier-2 Java cohort
(cognium-ai#189 §3–§4).

- **cognium-dev #244 — Pass #114 `library-profile-xss-gate`.** Sink-
  side companion to `library-profile-sink-gate` (#112). Under
  `library/*` profile, drops `TaintSink` entries whose `type === 'xss'`
  and whose simple-name receiver class is on a 26-entry XSS non-HTML-
  output denylist (in-memory buffers, CLI stdio, HTTP client builders,
  servlet non-body IO, jedis wire-protocol writers, JSON parsers,
  loggers, router/context stores). Genuine HTML-output classes
  (`HttpServletResponse`, `JspWriter`, `ServletOutputStream`,
  `PrintWriter`) preserved. Projected delta: **−507 CWE-79** H+C
  findings on the 10-repo Java cohort.
- **cognium-dev #245 — CWE-22 fixes** (two orthogonal parts):
  - **RC1 — Pass #115 `library-profile-cwe22-path-gate`.** Post-flow
    belt-and-suspenders companion to `#111 library-profile-source-gate`.
    Under `library/*` profile, drops `TaintFlowInfo` where
    `sink_type === 'path_traversal'` and `source_type ∈
    {'interprocedural_param', 'constructor_field'}` (speculative
    source shapes). Concrete anchors (`http_param`, `annotated_param`)
    preserved.
  - **RC2 — Check-only receiver removal (all profiles).** Deleted
    `Files.exists`, `Files.isDirectory`, `Files.isRegularFile` from
    the `path_traversal` sink registry — these are pure boolean
    queries, they cannot cause traversal escape.

  Projected delta: **−182 CWE-22** H+C findings on the 10-repo cohort.

No CLI-facing changes; scan output for cognium-dev users is unchanged
until the CLI wires `projectProfile` through. Zero recall regressions
on Juliet CWE-22 / -78 / -79 / -89 / -502, OWASP Benchmark Java (100%
TPR / 0% FPR), and SecuriBench Micro (97.7% TPR).

## [3.153.0] - 2026-07-06

Engine bump only — adopts
[`circle-ir@3.153.0`](https://www.npmjs.com/package/circle-ir), which
adds entry-path anchoring on H+C findings (cognium-dev#234) and
tightens sink signatures on four rule families (cognium-dev#233).

- **cognium-dev #234 — Pass #113 `require-entry-path`.** Post-pipeline
  finding-gate helper invoked from `analyzeProject()`. For every H+C
  `SastFinding`, resolves the containing method and reverse-BFS along
  the cross-file call graph to a classified entry point
  (Spring `@RestController`, JAX-RS `@Path`, Servlet lifecycle,
  `main(String[])`, `CommandLineRunner`, …). Preserved findings gain
  a `SastFinding.entryPath?: TaintHop[]` witness plus a machine-readable
  `entryPathTier` (`tier1-entry-point` | `tier2-reachable` |
  `tier3-library-api` | `unknown`). Findings under `application/*`,
  `server/*`, `cli/*`, `plugin/*`, and `unknown` profiles with no
  reachable entry point are dropped. Java-only in v1. Library / *
  profiles never drop (already handled by #232 / #236). No CLI-facing
  changes; scan output for cognium-dev users is unchanged until the
  CLI wires `projectProfile` through.
- **cognium-dev #233 — Sink-signature precision on four rule
  families.** Config + registry + matcher edits, no new pass:
  - `sql_injection`: `JdbcTemplate.{query,queryForObject,queryForList,
    queryForMap,queryForRowSet,update,execute,batchUpdate}` called with
    a compile-time SQL string literal at arg[0] is no longer a sink
    (`?` placeholders enforce parameterisation on that overload).
    Non-literal / concat / format-string forms still fire.
  - `command_injection`: dropped bare `class: "Executor"` (interface
    name collides with `java.util.concurrent.Executor`); kept
    Apache Commons `DefaultExecutor`. 18 new drops in
    `sink-semantics.json` for NoSQL wire protocols
    (`MongoTemplate#execute`, `CqlSession#execute`,
    `RedisTemplate#execute`, `RedissonClient#execute`, …) and JDK /
    Spring executor callbacks (`ExecutorService#execute`,
    `ThreadPoolExecutor#execute`, `TaskExecutor#execute`,
    `TransactionTemplate#execute`, …).
  - `path_traversal`: deleted 9 patterns for
    `ClassLoader.getResource*`, `Class.getResource*`,
    `ResourceLoader.getResource`, unscoped `getResource*` catch-alls,
    and `URL.openStream` (duplicate of the SSRF entry). Classpath
    resource resolution cannot escape via `../`.
  - `deserialization`: extended `argIsClassLiteral()` for
    `new TypeReference<...>() {}` / `new TypeToken<...>() {}` shapes;
    added `ObjectReader#readValue`, `ObjectMapper#convertValue`,
    `Kryo#readObject` defaults with `safe_if_class_literal_at: 1`;
    added six XStream hardening sanitizers
    (`setupDefaultSecurity`, `allowTypes`, `allowTypeHierarchy`,
    `allowTypesByRegExp`, `allowTypesByWildcard`, `denyTypes`).
- **Recall guard.** OWASP Benchmark Java (100% TPR / 0% FPR), Juliet
  (CWE-89 / CWE-78 / CWE-22 / CWE-502), SecuriBench Micro (97.7%),
  and OWASP BenchmarkPython all unchanged. Full circle-ir suite:
  3670 pass / 2 skip (+27 new tests, no regressions).
- **Pillar I.** Clean — no LLM / AI identifiers introduced. New
  behavior is deterministic reachability + config-driven signature
  tightening.

## [3.152.0] - 2026-07-04

Engine bump only — adopts
[`circle-ir@3.152.0`](https://www.npmjs.com/package/circle-ir), which
adds sink-side scoping under the `library/*` project profile
(cognium-dev#232):

- New pass `library-profile-sink-gate` (canonical #112, category
  `security`) drops the entire `log_injection` (CWE-117) sink class
  from the taint graph when the caller-supplied `ProjectProfile`
  begins with `library/`. Every other sink type is preserved
  unconditionally.
- Sink-side companion to #236 (3.151.0). Where the source-side gate
  removed speculative `interprocedural_param` seeds under
  `library/*`, this gate removes an entire vulnerability class
  (log forging / CWE-117) whose exploit is exercised at the
  application-integration boundary, not inside a library. Empirically
  ~10% of H+C findings on the Tier 2 8-repo library cohort were
  `log_injection`.
- No CLI-facing changes — the CLI does not yet supply
  `projectProfile` to the engine, so scan output is unchanged for
  cognium-dev CLI users. Downstream consumers (`cognium-ai`) that
  supply the profile see the `log_injection` FP class removed for
  library codebases.
- Guarded on `disabledPasses: ['library-profile-sink-gate']` at the
  engine.

## [3.151.0] - 2026-07-04

Engine bump only — adopts
[`circle-ir@3.151.0`](https://www.npmjs.com/package/circle-ir), which
adds source-side scoping under the `library/*` project profile
(cognium-dev#236):

- New pass `library-profile-source-gate` (canonical #111, category
  `security`) drops speculative `interprocedural_param` and
  `constructor_field` sources from the taint graph when the
  caller-supplied `ProjectProfile` begins with `library/`. Concrete
  sources (`http_param`, `env_input`, `db_input`, `file_input`, …)
  are preserved unconditionally.
- No CLI-facing changes — the CLI does not yet supply
  `projectProfile` to the engine, so scan output is unchanged for
  cognium-dev CLI users. Downstream consumers (`cognium-ai`) that
  supply the profile see the `external_taint_escape` (CWE-668)
  false-positive class removed for library codebases.
- Guarded on `disabledPasses: ['library-profile-source-gate']` at
  the engine.

## [3.150.1] - 2026-07-04

Engine bump only — adopts
[`circle-ir@3.150.1`](https://www.npmjs.com/package/circle-ir), which
adds observability output for the ADR-008 project-profile transform
(cognium-dev#235):

- `Meta.projectProfile` is now populated on per-file IR when the
  caller supplies `analyzeOptions.projectProfile`.
- `ProjectMeta.projectProfileSummary` is now populated on
  `analyzeProject()` output with per-shape / per-env / total-files
  rollup counts under the same condition.

No CLI-facing changes — the CLI does not yet supply `projectProfile`
to the engine. Downstream consumers (`cognium-ai`) can now read the
profile rollup off `scan.json` to verify what fraction of a repo the
engine classified as `library/*` before treating tagged findings as
caller-driven FPs.

## [3.150.0] - 2026-07-02

Engine bump only — adopts
[`circle-ir@3.150.0`](https://www.npmjs.com/package/circle-ir), which
ships two Java `resource-leak` (Pass #21) false-positive fixes:

- **cognium-dev #226 — wrapper-constructor ownership transfer.**
  Streams passed as constructor argument to a known `java.io` /
  `java.util.zip` wrapper (`GZIPInputStream`, `BufferedReader`,
  `InputStreamReader`, ...) no longer produce a spurious leak on the
  inner reference. Confirmed on calcite-avatica `Sources.java`.

- **cognium-dev #227 — nested-worker field-close.** Resource fields
  closed inside a `Runnable#run` / `Callable#call` / `Consumer#accept`
  / `Supplier#get` / `Function#apply` literal nested in the outer
  method no longer produce a spurious leak. Confirmed on angus-mail
  `IdleManager.java` (`selector = Selector.open()` closed in
  executor's `finally`).

No CLI surface changes.

## [3.149.0] - 2026-07-02

Engine bump only — adopts
[`circle-ir@3.149.0`](https://www.npmjs.com/package/circle-ir), which
ships:

- **cognium-dev #162 — antlr TestRig developer-CLI reflection FP
  (Option B).** New `CliMainReflectionSuppressPass` (canonical #110)
  drops reflection `code_injection` sinks in Java files that declare
  `main(String[])` AND carry no web-framework Tier-1 signal
  (annotation / supertype / method annotation). Blocks 5/49 HIGH FPs
  in the top-100 Java harness. False-negative-safe: any
  `@RestController` / `HttpServlet` / `CommandLineRunner` / Netty
  handler / Kafka listener signal disables the gate.

- Latent pipeline bug fix — post-`SinkFilterPass` sink-gating passes
  (`SinkSemanticsPass`, `CliMainReflectionSuppressPass`) now mutate
  `SinkFilterResult.sinks` (the authoritative array consumed by
  `TaintPropagationPass` and folded into the final `taint.sinks`),
  not `graph.ir.taint.sinks` (which the pipeline never populates).

No CLI-side code changes.

## [3.148.0] - 2026-07-02

Engine bump only — adopts
[`circle-ir@3.148.0`](https://www.npmjs.com/package/circle-ir), which
ships the Java response-writer xss FP fix for the same-file encoder-var
shape (cognium-dev #153).

No CLI-side code changes.

## [3.147.0] - 2026-07-02

Engine bump only — adopts
[`circle-ir@3.147.0`](https://www.npmjs.com/package/circle-ir), which
ships recall recovery for the Go `exec.Command` package-manager
subcommand shape (cognium-dev #218 / CVE-2026-33634).

Now flags `exec.Command("go", "install", url+"@latest")` and the
equivalent shapes on `npm install/exec`, `npx *`, `pip install`,
`gem install`, `cargo install/run`, `yarn add/exec/dlx`, and `pnpm
add/exec/dlx` when any argv slot is attacker-controlled. Recall
guards preserve safe-shape suppression for `git clone`, literal-only
argv, `go version`, and `npm run test`.

## [3.146.0] - 2026-07-02

Engine bump only — adopts
[`circle-ir@3.146.0`](https://www.npmjs.com/package/circle-ir), which
ships precision fixes for three v3.144.0 regressions:

- **cognium-dev #223** — JS/TS aisec safe-mirror false-positives
  (REG-144-17/18/19/20). Two new sanitizer recognizers in
  `LanguageSourcesPass`: `path.resolve/join` + `.startsWith(root)`
  guard (drops `path_traversal`), and command allowlist guard
  (`ALLOWED.includes/has/indexOf`) + `execFile/spawn` (drops
  `command_injection`). Conservative — allowlist name must look
  like an allowlist and guard body must terminate.
- **cognium-dev #156** — Compiled-template `code_injection` FP
  (REG-144-03/04, reopen v3.144.0). Stage 9b in `SinkFilterPass`
  now also gates engine-level `render/merge/process/renderTo` on
  receivers like `VelocityEngine` / `TemplateEngine` when the
  first arg is a string literal, plus `Velocity#evaluate(...)`
  when the last arg is a literal. Recall on tainted template
  names / bodies is unchanged.
- **cognium-dev #157** — Stage 12 throw regex over-broad
  (REG-107-02, reopen v3.107.0). Anchored the
  `throw new *Exception|Error` match to end-of-line so real sinks
  on compound lines
  (`throw new SQLException(...); stmt.executeQuery(sql);`) keep
  firing.

No CLI surface change. Details:
[`circle-ir@3.146.0` CHANGELOG](https://www.npmjs.com/package/circle-ir).

## [3.145.0] - 2026-07-02

Engine bump only — adopts
[`circle-ir@3.145.0`](https://www.npmjs.com/package/circle-ir), which
ships CWE-078 recall recovery:

- **cognium-dev #224** — Restores CWE-078 findings on xstream +
  Jenkins docker-commons shapes regressed by the #128 entry-point
  gate (Sprint 35, ~3.95.0). Extends the Tier 1 seed lists with
  Jenkins Stapler `@DataBoundConstructor` / `@DataBoundSetter`
  annotations and XStream converter supertypes
  (`Converter`, `SingleValueConverter`, `ConverterMatcher`,
  `AbstractReflectionConverter`, `AbstractSingleValueConverter`,
  `AbstractCollectionConverter`). Addresses CVE-2020-26217,
  CVE-2021-21345 (xstream), CVE-2022-20617 (docker-commons).
  Precision unchanged: library-facade short-circuit still trumps
  the new seeds. Details:
  [`circle-ir@3.145.0` CHANGELOG](https://www.npmjs.com/package/circle-ir).

## [3.144.3] - 2026-07-02

Engine bump only — adopts
[`circle-ir@3.144.3`](https://www.npmjs.com/package/circle-ir), which
ships one FN recovery:

- **cognium-dev #220** — Java `Runtime.exec(new String[]{"/bin/sh","-c",cmd})`
  shell-in-string interop. Prior 3.144.2 emitted zero
  `command_injection` flows for tainted parameters/HTTP sources that
  reach the sink through a `String cmd = "prefix " + arg;` alias and
  the argv-form exec sanitizer suppression. Three-part fix: Java-only
  `variable` field on `interprocedural_param` sources, new
  `buildJavaTaintedVars` fixpoint + taint-propagation branch, and
  shell-in-string exclusion in `findJavaArgvFormExecSanitizers`.
  Recall unchanged (non-shell argv exec / single-string exec /
  ProcessBuilder). Details:
  [`circle-ir@3.144.3` CHANGELOG](https://www.npmjs.com/package/circle-ir).

## [3.144.2] - 2026-07-02

Engine bump only — adopts
[`circle-ir@3.144.2`](https://www.npmjs.com/package/circle-ir), which
ships two FP-drop fixes:

- **cognium-dev #219** — Jinja `Environment(autoescape=True)` /
  `select_autoescape(...)` safe-mirror suppression. Prior 3.144.1
  behaviour incorrectly flagged `template.render(**ctx)` on
  autoescape-enabled environments as `code_injection` / `xss`.
- **cognium-dev #222** — Bash `case "$URL" in https://host/*)`
  URL-prefix allowlist sanitizer. The existing case-prefix guard
  (previously path-only) now recognizes literal URL prefixes with
  the same terminating catch-all requirement.

Neither fix touches recall on unguarded shapes. Full suite:
3488 passed | 2 skipped.

## [3.144.1] - 2026-07-02

Engine bump only — adopts
[`circle-ir@3.144.1`](https://www.npmjs.com/package/circle-ir), which
ships cognium-dev #221: a narrow **host-allowlist sanitizer gate**
on the Sprint 85 SSRF detector. Two shapes are now recognized as
sanitizers when they dominate the sink line and reference a tainted
variable:

1. `<ALLOWLIST>.contains(<var>.getHost())` — Set/List membership
2. `<var>.getHost().equals(literal)` /
   `<var>.getHost().equalsIgnoreCase(literal)`

Scheme-only guards (`url.startsWith("https://")`) are still not
recognized (host portion remains attacker-controlled). Recall on
the `openStream` / `openConnection` / `getContent` TP path is
unchanged.

## [3.144.0] - 2026-07-01

Engine bump only — adopts
[`circle-ir@3.144.0`](https://www.npmjs.com/package/circle-ir), which
ships cognium-dev #139 Tier A: a **sink-semantics registry** that
drops sinks whose emitted `SinkType` label disagrees with a curated
`<ClassName>#<methodName>` → real-behavior classification. Fixes
false positives where the sink label did not match the sink's
actual behavior — e.g. `Jedis.executeCommand(...)` flagged as
`command_injection` was actually Redis wire-protocol serialization.

Tier A seed registry covers 8 signatures (Jedis / Connection /
JedisCluster `executeCommand`, RxJava `Func1#exec` / `Action0#call`
/ `Action1#call`, `Unsafe#defineAnonymousClass`,
`MethodHandle#invokeExact`). Every entry is class-scoped so
`Runtime.exec`, `ProcessBuilder.start`, `Statement.execute`,
`Class.forName`, and `Method.invoke` recall paths are unaffected.

Users scanning Java repos with heavy use of Jedis, RxJava, or JDK
internal reflection APIs will see fewer false positives on the
`command_injection` / `code_injection` axes. No CLI flags added; the
gate is on by default and can be disabled per-project via
`cognium.config.json`'s `disabledPasses: ["sink-semantics"]`.

## [3.143.0] - 2026-07-01

Engine bump only — adopts
[`circle-ir@3.143.0`](https://www.npmjs.com/package/circle-ir), which
ships cognium-dev #138: a source-semantics gate that tags every
`TaintSource` with `constant` / `spi` / `demoPath` booleans and
consumes those tags to (a) drop taint flows from compile-time-constant
sources and SPI-loaded (ServiceLoader / Class.forName with META-INF)
sources, and (b) downgrade `hardcoded-credential` findings on demo /
example / samples / integration-tests paths from `high → low` and
`warning|error → note`.

Users scanning Java repos with heavy use of `static final String
CONFIG_KEY = "…";` property-key constants, `ServiceLoader.load(…)`
plugin registration, or credential fixtures under `demo/`, `examples/`,
or `samples/` directories will see a reduction in false-positive
taint flows and a severity-level downgrade (rather than a drop) for
demo-path secrets so they remain visible without escalating pipelines.
The pre-existing `code_injection` recall on reflection is preserved
by an explicit special-case in the sink allowlist.

## [3.142.0] - 2026-07-01

Engine bump only — adopts
[`circle-ir@3.142.0`](https://www.npmjs.com/package/circle-ir), which
closes the remaining cognium-dev #189 Java false negatives from the
Sprint 92 top-100 rerun. The `new X(...)` constructor-receiver form is
now resolved for chained method calls, `Cookie` / `addCookie` gain CRLF
sink patterns, `http_param` / `http_query` reach `deserialization` in
the source-to-sink allowlist, and the inline-colocation flow generator
admits nested-source shapes.

Users scanning Java code with `res.addCookie(new Cookie(k, taint))`,
`new Yaml().load(taint)`, or `Yaml y = new Yaml(); y.load(taint)`
will see new `crlf` (CWE-113) or `deserialization` (CWE-502) findings
that were previously silently dropped. The pre-existing FP-179
ProcessBuilder argv-form recall lock is preserved by extending
Stage 11 suppression to the newly resolved `.start()` sinks.

## [3.141.0] - 2026-07-01

Engine bump only — adopts
[`circle-ir@3.141.0`](https://www.npmjs.com/package/circle-ir), which
partially fixes cognium-dev #189 (Java FN sub-batch, Sprint 92). Java
receiver-type resolution now recurses into multi-level chained factory
calls and the JAXP factory return-type table gains
`DocumentBuilderFactory`, `SAXParserFactory`, `SAXParser`,
`XPathFactory`, `TransformerFactory`, and `XMLInputFactory` entries.

Users scanning Java code with inline JAXP chains such as
`DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(taint)`
or `XPathFactory.newInstance().newXPath().evaluate(taint, doc)` will
now see `xxe` and `xpath_injection` findings that were previously
silently dropped due to unresolved chained-receiver classes.

The `ssrf/URL.openConnection` and `crlf/addCookie + new Cookie(...)`
Java shapes remain FN and are tracked as separate infrastructure work
(receiver-taint on `URL`, constructor-argument propagation through
`Cookie`).

## [3.140.0] - 2026-07-01

Engine bump only — adopts
[`circle-ir@3.140.0`](https://www.npmjs.com/package/circle-ir), which
fixes cognium-dev #117 (CWE-501 Trust Boundary Violation). Java
receiver-type resolution now handles the servlet chained-factory shape
`req.getSession().setAttribute(...)`, so the class-scoped
`HttpSession.setAttribute` trust_boundary sink pattern matches the
inline shape that OWASP Java Benchmark's trustbound category uses in
all 83 test cases. The `canSourceReachSink` compatibility matrix also
gains `trust_boundary` for `http_*` sources so the inline-colocation
flow detector no longer drops these flows at emit time.

Users scanning Java servlet code with the `req.getSession()
.setAttribute("k", req.getParameter("v"))` shape will now see CWE-501
trust_boundary findings on top of the pre-existing CWE-79 xss
findings that the classless `setAttribute` pattern was already firing.

## [3.139.0] - 2026-06-30

Engine bump only — adopts
[`circle-ir@3.139.0`](https://www.npmjs.com/package/circle-ir), which
ships a new engine pass `missing-sanitizer-gate` (#107, CWE-79)
targeting CVE-2023-37908 (xwiki-rendering `XHTMLWikiPrinter`) and the
general "HTML attribute pass-through without sanitizer-call gate"
pattern in Java library helpers.

**Zero CLI surface impact.** The new pass emits every finding at
`confidence: 'medium'`, `level: 'note'`, which the built-in confidence
filter drops from the default output stream. Default `cognium-dev
scan` output (text, JSON, SARIF) is unchanged. Downstream verifiers
(`circle-ir-ai`, `cognium-ai`) receive the speculative stream by
setting `includeSpeculative: true` on the library-level `analyze()`
call.

Closes cognium-dev#153.

## [3.138.0] - 2026-06-30

Engine bump only — adopts
[`circle-ir@3.138.0`](https://www.npmjs.com/package/circle-ir) which
closes all remaining addressable cells across three combined sprints
on the cognium-dev #189 variant-regression scorecard:

- **Sprint 88 — command_injection JS (4 cells)**: All 4 already TP via
  existing `nodejs.json` sinks (execa.command, child_process.execFile
  with sh -c, promisified exec, spawn with sh -c). Regression-pinned
  with 8 new tests; no engine delta.
- **Sprint 89 — deserialization (4) + xpath (3) cluster**: 3 new
  pattern detectors close Go `gob.NewDecoder(req.Body).Decode`,
  JS `JSON.parse(req.body)` with alias tracking, and DOM
  `document.evaluate(<taint>, ...)` with browser-source seeding.
- **Sprint 90 — xxe (3) + ssti (2) + path (1) cluster**: 3 new
  pattern detectors close Go `xml.NewDecoder` with `Strict=false`/
  custom Entity, Python `jinja2.Template(<taint>).render(...)`, and
  JS `Handlebars.compile`/`ejs.render`/`ejs.compile` with tainted
  source.

Six new pattern detectors total. No CLI surface changes.

## [3.137.0] - 2026-06-30

Engine bump only — adopts
[`circle-ir@3.137.0`](https://www.npmjs.com/package/circle-ir) which
closes 8 of 8 corpus cells on the ldap + log_injection cluster of
cognium-dev #189 variant-regression scorecard (Sprint 87). 3 of 8 were
already firing via existing configured logging sinks (Python `logger`,
JS `console`, TS `pino`); 4 new pattern detectors close the remaining
4 LDAP variants (ldapjs/ldapts/go-ldap/ldap3) and the Rust `log` crate
macros. No CLI surface changes.

## [3.136.0] - 2026-06-30

Engine bump only — adopts
[`circle-ir@3.136.0`](https://www.npmjs.com/package/circle-ir) which
closes 8 of 8 corpus cells on the format_string + crlf cluster of
cognium-dev #189 variant-regression scorecard (Sprint 86). 4 of 8 were
already firing via configured Java + Go sinks; 4 new pattern detectors
close the remaining Python `% / .format()`, Node `util.format`, and
Python `response.headers[...]` shapes. No CLI surface changes.

See `circle-ir@3.136.0` notes for detector list, risk controls, and
test coverage (3351 passed / 2 skipped; +11 new tests).

## [3.135.0] - 2026-06-30

Engine bump only — adopts
[`circle-ir@3.135.0`](https://www.npmjs.com/package/circle-ir) which
closes 6 of 6 corpus cells on the ssrf cluster of cognium-dev #189
variant-regression scorecard (Sprint 85). 4 of 6 were already firing
via configured `nodejs.json` sinks (axios.get / got(url) / http.get /
request(url) — the last two match the existing `request` method-name
sink rows by name, no class binding required). One new pattern detector
closes the two Java URL fetch chains:

- `findJavaUrlOpenStreamSsrfFindings` — Java `new URL(<servlet-request
  taint>)` → `.openStream()` / `.openConnection()` / `.getContent()`
  receiver chains across an intermediate `URL u = new URL(url);`
  binding that the cross-statement flow construction misses. Also
  fires for the weak-allowlist variant — `if (url.startsWith
  ("https://"))` is not a sanitizer because the host portion remains
  attacker-controlled. Emits `rule_id: 'ssrf'`, CWE-918, critical.

See `circle-ir@3.135.0` notes for the cumulative #189 closure table
(45 of 47 addressable cells closed across Sprints 81-85).

No user-visible CLI behavior changes; output formatters (text / JSON /
SARIF) gain one additional `rule_id: 'ssrf'` finding line per
Java URL fetch fixture.

## [3.134.0] - 2026-06-30

Engine bump only — adopts
[`circle-ir@3.134.0`](https://www.npmjs.com/package/circle-ir) which
closes 10 of 12 corpus cells on the nosql + sqli cluster of
cognium-dev #189 variant-regression scorecard (Sprint 84). 8 of 12
were already firing via configured Node.js Mongo sinks and Go/Java
SQL flow construction; three new pattern detectors close the
remaining engine-side gaps:

- `findGoMongoNosqlInjectionFindings` — Go MongoDB driver
  `coll.{FindOne|Find|Insert*|Update*|Delete*|FindOneAnd*|Aggregate}
  (ctx, bson.M{...<tainted>})` with `*http.Request` extractors
- `findJavaMongoNosqlInjectionFindings` — Java Mongo driver
  `<recv>.{find*|insert*|update*|delete*|replaceOne|aggregate|
  countDocuments|distinct}(...<tainted servlet input>...)` (covers
  `Filters.eq` and `new Document(...)` payloads)
- `findPythonMongoengineWhereNosqlInjectionFindings` — Python
  mongoengine `__raw__={'$where': <tainted-concat-or-fstring>}`
  payloads — true NoSQL injection via the `$where` JS-eval operator

Two cells remain FN against the corpus tagging but are semantically
correct in the engine's output (engine emits `nosql_injection`;
corpus expects `sql_injection`) and are flagged for upstream
manifest correction rather than engine change. See
`circle-ir@3.134.0` notes for the deferred-cell rationale and the
cumulative #189 closure table (39 of 41 addressable cells closed
across Sprints 81-84).

No user-visible CLI behavior changes; output formatters (text /
JSON / SARIF) gain three additional `rule_id: 'nosql_injection'`
finding lines on affected fixtures.

## [3.133.0] - 2026-06-30

Engine bump only — adopts
[`circle-ir@3.133.0`](https://www.npmjs.com/package/circle-ir) which
closes 8 of 8 code_injection FN cells on cognium-dev #189 variant-
regression scorecard (Sprint 83). Four new pattern detectors:

- `findGoPluginOpenCodeInjectionFindings` — Go `plugin.Open` /
  `plugin.Lookup` with `*http.Request`-derived path
- `findJsIndirectEvalCodeInjectionFindings` — JS indirect eval forms
  (`(0, eval)(x)`, `globalThis.eval(x)`, aliased `const f = eval; f(x)`)
- `findPythonInteractiveInterpreterCodeInjectionFindings` — Python
  `code.InteractiveInterpreter().runsource(s)` /
  `code.InteractiveConsole()` / `code.compile_command(s)` (gated on
  `import code`)
- `findRustEvalCrateCodeInjectionFindings` — Rust `evalexpr::eval`,
  `libloading::Library::new`, `mlua/rlua` `Lua::load().{exec|eval|call}`

#189 progress: 18 of 80 FN cells closed across Sprints 82-83.

## [3.132.0] - 2026-06-30

Engine bump only — adopts
[`circle-ir@3.132.0`](https://www.npmjs.com/package/circle-ir) which
closes 10 of 10 open_redirect FN cells on cognium-dev #189 variant-
regression scorecard (Sprint 82). Three engine fixes
(`canSourceReachSink` reach map, Java `sendRedirect` type-fix,
sink-type-aware flow dedup) plus four new pattern detectors
(Go `Header().Set("Location", ...)`, Python `headers["Location"] = ...`,
Rust Actix `append_header(("Location", ...))`, JS/HTML DOM
`location.href` / `window.location` / `<meta>.content` / `location.assign`
/ `location.replace`).

## [3.131.0] - 2026-06-30

Engine bump only — adopts
[`circle-ir@3.131.0`](https://www.npmjs.com/package/circle-ir) which
closes the last 2 corpus-blocked TS Pattern X interop FPs on
cognium-dev #216 (Sprint 77b). Two new JS/TS sanitizer detectors:

- `findJsArgvFormExecSanitizers` — `execFile`/`spawn`(+Sync) with a
  string-literal program and array-literal argv (excludes shell-via-
  argv `execFile('sh', ['-c', taint])` and tainted-program slots)
- `findJsParameterizedSqlSanitizers` — `.query`/`.execute` with a
  non-interpolating string-literal SQL containing `$N`/`?`
  placeholders and an array-literal bound-parameter argument
  (excludes concat and template-literal interpolation forms)

With Sprint 77b, all 24 corpus FPs originally enumerated on the
v3.107.0 #216 scorecard are now closed.

No CLI surface changes.

## [3.130.0] - 2026-06-30

Engine bump only — adopts
[`circle-ir@3.130.0`](https://www.npmjs.com/package/circle-ir) which
closes 10 of the 11 cognium-dev #189 xss FN regression cells (Sprint
81). New per-language xss pattern detectors:

- Go: `fmt.Fprint(f|ln)` to `http.ResponseWriter` with tainted
  argument (closes 2 cells: `reflected_body`, `attribute_ctx`)
- Java: `HttpServletResponse.getWriter().{print,println,write}`
  receiver-chain that the configured `PrintWriter` sink doesn't
  resolve (closes 2 cells: `V03AttributeCtx`, `V04ScriptCtx`)
- JS: Vue `v-html` directive bound to a tainted template variable
  (closes 1 cell: `v13_vue_vhtml`)
- TS: Angular `DomSanitizer.bypassSecurityTrust{Html,Script,
  ResourceUrl}` on a tainted `ActivatedRoute`/`@Input` source
  (closes 1 cell: `v14_angular_bypass`)
- Python: Flask route returning string with `+`-concat or f-string
  interpolation of a tainted `request.args.get` / `request.form.get`
  param (closes 2 cells: `v01_reflected_body`, `v03_attribute_ctx`)
- Python: Jinja `Markup(<taint>)` flowing to `Template(...).render(...)`
  / `flask.render_template_string(...)` (closes 1 cell:
  `v04_script_ctx`)

The remaining cell (`v10_eval_dom`) is a corpus-manifest mis-tag —
the engine correctly emits `code_injection` for `eval(location.hash)`;
manifest expects `xss`. Tracked separately as a corpus revision.

No CLI surface changes.

## [3.129.0] - 2026-06-30

Engine bump only — adopts
[`circle-ir@3.129.0`](https://www.npmjs.com/package/circle-ir) which
closes 8 of the 14 cognium-dev #190 Tier-2 misconfig regression cells
(the other 6 were already detected on 3.128.0). New per-language
pattern detectors:

- Rust: `hardcoded-credential` (`pub const API_KEY: &str = "..."`),
  `insecure-cookie` (`Cookie::build(...).secure(false).http_only(false)`),
  `jwt-verify-disabled` (`.insecure_disable_signature_validation()`),
  `weak-crypto` (raw `Aes::encrypt_block` / `decrypt_block` ECB)
- Java: `jwt-verify-disabled` (bare `JWT.decode(token)` auth0 API),
  `tls-verify-disabled` (anonymous `X509TrustManager` with empty
  `checkServerTrusted` body)
- Go: `weak-crypto` (raw `aes.NewCipher` + `<v>.Encrypt(...)` ECB)
- JS: `xml-entity-expansion` (`libxmljs.parseXml(buf, { noent: true })`)

No CLI surface changes.

## [3.128.0] - 2026-06-29

Engine bump only — adopts
[`circle-ir@3.128.0`](https://www.npmjs.com/package/circle-ir) which
closes 3 of the 5 remaining FPs on cognium-dev #216 (Pattern X
mixed in-corpus: Java `Runtime.getRuntime().exec(new String[]{...})`
argv-form recognition, Rust `Command::new(literal).arg(...)` argv-form
recognition, Python Jinja2 `Environment(autoescape=...)` + `.render(...)`
recognition). No CLI surface changes.

## [3.127.0] - 2026-06-29

Engine bump only — adopts
[`circle-ir@3.127.0`](https://www.npmjs.com/package/circle-ir) which
closes 2 of the 7 remaining FPs on cognium-dev #216 (Java inline
Pattern B: `Path.resolve(...).normalize()` + `startsWith(ROOT)` guard
recognition and inline `<var>.replaceAll("[\r\n\t]", ...)` at log
sink call site). No CLI surface changes.

## [3.126.0] - 2026-06-29

Engine bump only — adopts
[`circle-ir@3.126.0`](https://www.npmjs.com/package/circle-ir) which
closes 2 of the 9 remaining FPs on cognium-dev #216 (JS SSRF
allow-list Pattern D: `Set.has` / `Array.includes` /
`Array.indexOf` guards on `URL.hostname` or a raw host param,
var-aware). No CLI surface changes.

## [3.125.0] - 2026-06-29

Engine bump only — adopts
[`circle-ir@3.125.0`](https://www.npmjs.com/package/circle-ir) which
closes 3 of the 12 remaining FPs on cognium-dev #216 (Python wrapper
Pattern B: regex-allowlist wrapper, var-aware set-membership xss
guard, and defusedxml import-alias recognition). No CLI surface
changes.

## [3.124.0] - 2026-06-29

Engine bump only — adopts
[`circle-ir@3.124.0`](https://www.npmjs.com/package/circle-ir) which
closes 6 of the 18 remaining FPs on cognium-dev #216 (4 ETE +
2 wrapper) via JS/Java sanitizer-chain recognition. No CLI surface
changes.

## [3.123.0] - 2026-06-29

Engine bump only — adopts [`circle-ir@3.123.0`](https://www.npmjs.com/package/circle-ir)
which closes the last bash FP from cognium-dev #216 (bash slice 5/5
complete), three S-tier FN tickets, and 5 of 14 cells from #190:

**New rules:**
- `unverified-package-install` (CWE-494, bash) — `dpkg`/`rpm`/`apt`/
  `yum`/`dnf`/`zypper install` of a .deb/.rpm file path without a
  signature or checksum verifier present in the script (#199, FN-CVE-
  B03 supply-chain class).
- `external-secret-exfiltration` (CWE-200, Python/JS/TS/Go) — env-
  read secret variable sent in the BODY of an external HTTPS request
  (#151, FN-TQ-01 composed-flow). Internal-host allowlist + body-vs-
  headers split prevent first-party / `Authorization: Bearer …` FPs.

**Rule extensions:**
- bash `weak-hash` — recognises `md5`/`sha1`/`md5sum`/`sha1sum` as a
  pipeline/standalone command (#190 wave 1).
- Python `cors-wildcard-origin` — subscript-assignment shape
  (`resp.headers['Access-Control-Allow-Origin'] = '*'`).
- Python `xfo-csp-mismatch` — correlated XFO + CSP `frame-ancestors`
  subscript assignments.
- Python `tls-verify-disabled` — post-create `ctx.verify_mode = ssl.
  CERT_NONE` / `ctx.check_hostname = False` mutations.
- Rust `tls-verify-disabled` — reqwest `.danger_accept_invalid_certs
  (true)` / `.danger_accept_invalid_hostnames(true)`.
- Python `input()` is now a forward-taint source — closes
  `getattr(obj, input())()` reflection-invocation (#183 residual).

**FP fix:**
- bash `command_injection` (CWE-78) for `sqlite3`/`mysql`/`psql`/
  `mariadb` interprocedural fallback now correctly classifies as
  `sql_injection` (CWE-89) — same flow, correct type (#216 bash 5/5).

No CLI surface change. #190 stays open for 9 remaining cells; #216
stays open for cross-language FPs.

## [3.122.0] - 2026-06-29

Engine bump only — adopts [`circle-ir@3.122.0`](https://www.npmjs.com/package/circle-ir)
which closes 1 more bash false positive from cognium-dev #216
(cumulative 3 of 5 bash FPs across Sprints 65+66): the bash
interprocedural specialization no longer emits a `command_injection`
(CWE-78) sink when a `--` argv terminator precedes every tainted
positional AND every tainted positional is double-quoted (canonical
shape: `grep -- "$pattern" file`). Dangerous shapes (e.g. `ssh "$1"`,
`grep "$1"` without `--`, `grep -- $1` unquoted) continue to fire. No
CLI surface change. #216 remains open for the remaining 21 FPs across
other languages + 1 deferred bash FP (sqlite3 first-arg-is-SQL).

## [3.121.0] - 2026-06-29

Engine bump only — adopts [`circle-ir@3.121.0`](https://www.npmjs.com/package/circle-ir)
which closes 2 of 5 bash false positives from cognium-dev #216
(v3.107.0 FPR scorecard): `predictable-temp-file` (CWE-377) no longer
warns when the same `/tmp/X` literal is checksum-verified later in the
script (`sha256sum -c` family), and no longer warns when the literal
is a recognized archive WRITE target (`tar c*f /tmp/X.tgz`, `zip`,
`gzip -c`, `7z a`, etc.). No CLI surface change. #216 remains open
for the remaining 22 FPs across other languages.

## [3.120.0] - 2026-06-29

Engine bump only — adopts [`circle-ir@3.120.0`](https://www.npmjs.com/package/circle-ir)
which closes the Sprint 63/64 Vue SFC track (cognium-dev #184). The
new `vue-template-xss` pass detects Vue `<template>` attribute
bindings (`v-html`, `v-bind:innerHTML`, `:innerHTML`,
`v-bind:outerHTML`, `:outerHTML`) whose RHS references an identifier
tainted in the file's `<script>` blocks, emitting a CWE-79 finding at
the binding line. `v-text` is correctly treated as safe.

Findings appear under the standard XSS surface — no new CLI flag,
output formats unchanged.

No CLI source change.

## [3.119.0] - 2026-06-29

Engine bump only — adopts [`circle-ir@3.119.0`](https://www.npmjs.com/package/circle-ir)
which adds Sprint 63 Vue SFC scaffolding for cognium-dev #184 (sprint
1 of 2). `.vue` files are now routed through the JS/TS pipeline:
`<script>`, `<script setup>` and `<script lang="ts">` blocks have
their taint flows analyzed end-to-end. Directory scans
(`cognium-dev scan <dir>`) auto-pick up `.vue` files via the
extension registry — no new CLI flag needed.

Template-attribute sinks (`v-html`, `v-text`, `:innerHTML`) remain a
known false-negative; detection lands in Sprint 64.

No CLI source change.

## [3.118.0] - 2026-06-28

Engine bump only — adopts [`circle-ir@3.118.0`](https://www.npmjs.com/package/circle-ir)
which adds a Sprint 62 recall lock for cognium-dev #171 (Java XXE
no-hardening / plantuml `XmlFactories` shape). No source change in the
analyzer or CLI — the behavior was already correct; the new test file
documents and locks the binary-suppression contract from Sprint 44
(#166) against regression.

No CLI source change.

## [3.117.0] - 2026-06-28

Engine bump only — adopts [`circle-ir@3.117.0`](https://www.npmjs.com/package/circle-ir)
which closes the Sprint 60 FP regression cluster (#102 + #113 + #114
+ #115):

- **#113 FP-46 — JS `path.basename(...)` followed by atomic
  `fs.openSync(dest, 'wx')`** no longer triggers three spurious
  `external_taint_escape` flows. The `path.basename` sanitizer now
  also removes `external_taint_escape` (mirroring Go `filepath.Base`).
- **#113 FP-52 — Java `DIGITS.matcher(req.getParameter("text"))`** no
  longer triggers `external_taint_escape`. A class-agnostic `matcher`
  entry was added: regex consumption is in-process and does not
  constitute a sphere escape.

The remaining 15/17 ticket scenarios across #102/#113/#114/#115 were
verified-already-shipped (Sprints 23/24/29/31) and are now locked
against regression in `tests/analysis/passes/fp-cluster-sprint60-recall-lock.test.ts`.

No CLI source change.

## [3.116.0] - 2026-06-28

Engine bump only — adopts [`circle-ir@3.116.0`](https://www.npmjs.com/package/circle-ir)
which closes #201:

- **#201 — Java Servlet `Part.write("<dir>" + part.getSubmittedFileName())`**
  now fires `unrestricted-file-upload` (CWE-434). Extends the
  existing `unrestricted-file-upload-pass` (previously Java-side only
  covered `MultipartFile.transferTo` and `Files.copy`) with a third
  call-shape for the Servlet 3.0 direct-write form. Recall: Spring
  `transferTo`, Python `f.save`, JS `multer({ dest })`, Go
  `os.Create` continue unchanged.

#199 (bash `dpkg -i /tmp/<tainted-file>` supply-chain RCE) was
descoped — it requires bash file-path taint propagation, structural
work outside a config-only release. Direct positional case
(`dpkg -i "$1"`) is already detected via the generic shell-utility
command-injection mechanism.

No CLI source change.

## [3.115.0] - 2026-06-28

Engine bump only — adopts [`circle-ir@3.115.0`](https://www.npmjs.com/package/circle-ir)
which closes the final gap on #188:

- **#188 (final) — JS/TS `const f = eval; f(taint)` /
  `let F = Function; F(taint)`** now flag `code_injection`
  (CWE-94). New `expandIndirectEvalAliases()` follows the same
  config-level alias-expansion pattern as the existing
  `util.promisify` alias handling. Transitive aliases (`const g
  = eval; const f = g`) remain deferred pending DFG-based
  propagation.

No CLI source change.

## [3.114.0] - 2026-06-28

Engine bump only — adopts [`circle-ir@3.114.0`](https://www.npmjs.com/package/circle-ir)
which ships the Sprint 57 bash detector batch:

- **#200 — bash `curl -s "$1"` / `wget "$1"` / `curl -fsSL "${1}/path"`**
  now flag `ssrf` (CWE-918). Two-part fix: added `ssrf` to the
  `io_input` source→sink matrix and widened bash `curl`/`wget` SSRF
  sink `argPositions` to `[]` (scan-all-args) so flag-prefixed URLs
  are no longer missed.
- **#198 (partial) — bash `eval "$RPC_EXPR"` / `eval "$CMD_DATA"` /
  `eval "$XMLRPC_PAYLOAD"` / `eval "$JSONRPC_BODY"`** now flag
  `code_injection` (CWE-94). Expanded `BASH_UNTRUSTED_ENV_PATTERNS`
  with seven RPC/CMD/EXEC/EVAL/SHELL-class name patterns seen in
  recent CVE intake (CVE-2025-67038 HTTP RPC pattern and similar).
  Generic env-var taint inference deferred — still tracked on #198.

No CLI source change.

## [3.113.0] - 2026-06-28

Engine bump only — adopts [`circle-ir@3.113.0`](https://www.npmjs.com/package/circle-ir)
which ships the Sprint 56 #182 + #183 detector batch:

- **#182 Slice A — Rust `log::info!` / `log::warn!` / `log::error!` /
  `log::debug!` / `log::trace!` / `log::log!`** now detected as
  `log_injection` (CWE-117) sinks. Six namespaced variants added to
  complement the existing bare-form entries.
- **#182 Slice B — Go `http.SetCookie(w, &http.Cookie{...})`** now
  flags `insecure-cookie` (CWE-614) when `Secure: true` or `HttpOnly:
  true` is missing from the struct literal.
- **#182 Slice C — Rust `format!("Set-Cookie: …")` / `write!` /
  `writeln!`** now flag `insecure-cookie` (CWE-614) when the format
  string is missing `Secure` or `HttpOnly` tokens.
- **#182 Slice D — TypeScript `console.log/warn/error/info(taint)`**
  regression lock — already shipped, now guarded by a regression test.
- **#183 — Python `importlib.import_module(taint)`** now flags
  `code_injection` (CWE-94) at severity `high`, parallel to Java's
  `Class.forName`. `importlib.__import__` already matched via the
  existing classless `__import__` entry. `getattr(obj, taint)()`
  two-call shape deferred pending alias tracking.

No CLI source change.

## [3.112.0] - 2026-06-28

Engine bump only — adopts [`circle-ir@3.112.0`](https://www.npmjs.com/package/circle-ir)
which ships the Sprint 55 JS/TS framework FN quartet:

- **#185 — JavaScript `got(taint)` / `request(taint, cb)` bare-function
  shapes** now flag `ssrf` (CWE-918). Adds classless `got`/`request`
  variants to complement the existing class-scoped entries.
- **#184 — Angular `DomSanitizer.bypassSecurityTrust*` family** now flags
  `xss` (CWE-79) — all five methods (`Html`/`Script`/`Style`/`Url`/
  `ResourceUrl`) registered as classless sinks.
- **#186 — JavaScript sqlite3 `db.{all,run,each,get,exec}(tainted)`** now
  flag `sql_injection` (CWE-89). Adds `Connection.*` SQLi patterns and
  teaches `matchSink` to consult `call.resolution.target` so the
  JS-plugin-resolved `db → Connection` chain matches.
- **#188 — JavaScript `new vm.Script(taint)` and `setImmediate(taint)`**
  now flag `code_injection` (CWE-94). Indirect-eval (`const f = eval;
  f(taint)`) is deferred to a future sprint pending alias tracking.

No CLI source change.

## [3.111.0] - 2026-06-28

Engine bump only — adopts [`circle-ir@3.111.0`](https://www.npmjs.com/package/circle-ir)
which ships the Sprint 54 FN batch:

- **#194 — Python `col.find({"name": tainted})`** now flags `nosql_injection`
  (CWE-943). Adds `find`/`aggregate` to the classless pymongo sink set.
- **#195 — JavaScript `col.find({name: q})` inline object literal** now
  flags `nosql_injection` when the value position carries an HTTP-derived
  source variable. Refines the Sprint 21 cognium-dev #105 FP-32 filter to
  only suppress non-HTTP value-bound filters.
- **#187 — JavaScript `command_injection` (CWE-78)** now flags four
  previously-missed shapes: `spawn('sh', ['-c', taint])` /
  `execFile('/bin/sh', ['-c', taint])` (with a non-shell program-literal
  guard to preserve recall on `spawn('git', [...])`), `execa.command(taint)`
  / `execa.commandSync(taint)`, and `util.promisify(exec)` alias bindings.

No CLI source change.

## [3.110.0] - 2026-06-27

Engine bump only — adopts [`circle-ir@3.110.0`](https://www.npmjs.com/package/circle-ir)
which ships the Sprint 53 S-bucket batch:

- **#196 — Java JDK `Logger.getLogger("…").warning(msg)`** now flags
  `log_injection` (CWE-117). Adds a conservative receiver heuristic for
  the `Logger.getLogger(...)` / `LoggerFactory.getLogger(...)` factory
  shape in `taint-matcher.ts`.
- **#193 — Python `logging.Logger.<level>(fmt, *args)`** now flags
  `log_injection` (CWE-117) for tainted positional args. Extends
  `arg_positions` from `[0]` to `[0, 1, 2, 3, 4]` on every level
  method and adds missing `warn`/`fatal`/`exception` aliases.
- **#215 — Python `cursor.execute(f"…{safe_col(name)}… = ?", (value,))`**
  no longer false-positives. New Stage 19 in `sink-filter-pass.ts`
  recognises the regex-allowlist+raise quoter helper shape (Python port
  of Java Stage 15) when combined with bind-placeholder values.
- **#217 — Java fluent-builder fixpoint hang (Keycloak)** verified
  already incidentally fixed by Sprint 36 #141 memoization; a new
  regression guard test ships in the engine package.

No CLI source changes — pure dependency bump.

## [3.109.0] - 2026-06-27

Engine bump only — adopts [`circle-ir@3.109.0`](https://www.npmjs.com/package/circle-ir)
which ships the Sprint 52 sanitizer-wrapped FP cluster (#216 subset):

- **#216 — Python `ldap_injection` FP on `re.sub`-based LDAP metachar
  wrappers** (e.g. `def ldap_safe(s): return re.sub(r"[()=*\\]", "", s)`).
  New Stage 17 in `sink-filter-pass.ts` recognises wrapper functions
  whose body strips at least three of the RFC 4515 LDAP-filter metachars
  `( ) = * \`, plus the built-ins `escape_filter_chars`/`filter_format`.
- **#216 — Python `xxe` FP inside hardened-parser scopes** (e.g.
  `safe_parse(xml_bytes)` whose body constructs `XMLParser(resolve_entities=False)`).
  New Stage 18 adds a scope-aware backward scan halted at the enclosing
  `def` boundary — preserves recall on sibling-function unsafe parsers.
- **#216 — JavaScript `log_injection` FP on CRLF-stripping sanitizers**
  (e.g. `stripCrlf`, `.replace(/[\r\n]/g, '')`). New Stage 16 adds a
  `JS_LOG_INJECTION_SANITIZERS` pattern array with the same inline +
  variable-assignment suppression shape as the existing XSS Stage 7.

Phase 0 empirical reproduction confirmed three additional `/wrapped`
routes (JS XSS, JS deserialization, Python SSTI) were already clean on
v3.108.0; those phases were dropped from the sprint.

## [3.108.0] - 2026-06-26

Engine bump only — adopts [`circle-ir@3.108.0`](https://www.npmjs.com/package/circle-ir)
which ships the Sprint 51 Java FN/FP batch:

- **#214** — Java `sql_injection` Stage 15 inline form FP. New inline
  branch in `sink-filter-pass.ts` extends Sprint 50's regex-allowlist
  quoter suppression to cover `c.prepareStatement("…" + quoteIdent(col)
  + " = ?")` (concat passed inline to the exec method).
- **#197, #196, #117** — confirmed firing under v3.107.0 on canonical
  fixture shapes; residual gaps are narrower inline-fluent-receiver /
  same-line-dedup edge cases queued as follow-ups.

## [3.107.0] - 2026-06-25

Engine bump only — adopts [`circle-ir@3.107.0`](https://www.npmjs.com/package/circle-ir)
which ships the Sprint 50 FP triage batch:

- **#152** — JS `setInterval`/`setTimeout` `code_injection` over-fires
  on function-typed parameter references (`function schedule(cb) {
  setTimeout(cb, 1000); }`). Flow-level filter in
  `taint-propagation-pass.ts` drops the `interprocedural_param ×
  code_injection` cross-product when the sink line is a timer method.
- **#181** — Java `xxe` over-matches CommonMark `Parser.parse()`
  (follow-up to closed #155 — same fixture, different sink-rule). New
  Stage 9f in `sink-filter-pass.ts` reuses the `DATA_PARSER_TYPES`
  set to drop `xxe` sinks when the resolvable receiver type is a
  non-XML parser.
- **#191 / FP-77** — Java `sql_injection` over-fires on
  regex-allowlist-quoter wrappers. New Stage 15 in `sink-filter-pass.ts`
  generalises Stage 13 (#163) — drops the `*Dialect|*SqlBuilder` class
  suffix gate and instead recognises the shape directly: SQL concat
  of literals + in-file method calls, with `?` placeholder for value
  binding and at least one helper whose body contains an inline
  `.matches("strict-anchored")` + `throw` guard.

### Changed
- Bumps `circle-ir` dependency `^3.106.0` → `^3.107.0`.

### Unchanged
- No CLI flag, output-format, or behaviour change.
- `@cognium/project-profile-detect` pinned at `^1.1.0`.
- Pillar I: no LLM identifiers.

## [3.106.2] - 2026-06-24

Detector bump only — adopts
[`@cognium/project-profile-detect@1.1.0`](https://www.npmjs.com/package/@cognium/project-profile-detect)
which adds Maven parent-pom inheritance and an implicit Maven library shape
branch (#192). Targets parent-pom-driven Maven repos (e.g. langchain4j) that
previously fell through to `unknown` because their child poms inherited
`<distributionManagement>` from a parent and carried no Gradle-only
`java-library` plugin, JPMS `module-info.java`, or `META-INF/services` SPI
signal. Those modules now resolve to `library/production`, which lets
ADR-008 fire its severity downgrades.

### Changed
- Bumps `@cognium/project-profile-detect` dependency `^1.0.0` → `^1.1.0`.

### Unchanged
- No CLI flag or output-format change. `circle-ir` pinned at `^3.106.0`.
- Pillar I: no LLM identifiers (verified by grep guard).

## [3.106.1] - 2026-06-24

Internal refactor — detector logic extracted to
[`@cognium/project-profile-detect@1.0.0`](https://www.npmjs.com/package/@cognium/project-profile-detect).
No user-visible behavior change. The CLI now consumes the detector as a
workspace dependency so the same code can be shared with downstream consumers
(e.g. cognium-ai) that need caller-side project-profile detection without
re-implementing the Maven/Gradle walker.

### Changed
- `src/project-profile-detect/` directory removed from this package. The
  9 source files (`index.ts`, `types.ts`, `walk.ts`, `maven-parse.ts`,
  `gradle-parse.ts`, `shape-resolve.ts`, `env-resolve.ts`,
  `publication-detect.ts`, `overrides.ts`) and 8 test files moved to the new
  `@cognium/project-profile-detect` package (git history preserved via
  `git mv`).
- `cli.ts` now imports `detectProjectProfiles` from
  `@cognium/project-profile-detect` instead of the local relative path.
- Adds `@cognium/project-profile-detect@^1.0.0` as a dependency alongside
  `circle-ir@^3.106.0`.

### Unchanged
- Detection contract, three-tier resolution (forcedProfile → overrides → walker),
  Hybrid Approach C library gate, public-registry allowlist, and CLI flags
  (`--profile`, `--profile-override`) are byte-identical to 3.106.0.
- Engine dependency (`circle-ir`) version unchanged at `^3.106.0`.
- Bundle size unchanged (~1.38 MB) — the detector was already bundled in.

Pillar I: no LLM identifiers (verified by grep guard).

## [3.106.0] - 2026-06-24

Tracking release for circle-ir@3.106.0 Sprint 48: the new
**project-profile architecture** (#169). Bumps the `circle-ir`
dependency from `^3.105.0` to `^3.106.0`.

End-user-visible CLI surface changes:

- **Per-project profile auto-detection** — `cognium-dev scan` now walks
  the scan root for build files (`pom.xml`, `build.gradle`,
  `build.gradle.kts`), resolves each module to a `ProjectProfile`
  (`shape/env` — e.g. `library/production`, `server/production`,
  `application/dev`), and forwards the per-file profile map to the
  engine. The engine applies shape-conditional severity bucketing
  (ADR-008 C-Yes-Yes policy): `library/...` modules downgrade
  Tier-D-tagged findings (CRIT→MED, HIGH/MED/LOW→LOW), while
  `application/...` modules restore the original severity for findings
  that Sprint 47 had pre-emptively downgraded.

- **Shape resolver — hybrid Approach C** — a module is `library` only
  when it carries a library-signal (`java-library` plugin / JPMS
  `module-info.java` / SPI `META-INF/services/`) **and** its
  `distributionManagement` URL resolves to a strict public-registry
  allowlist (Maven Central, Sonatype OSSRH, Gradle Plugins Portal,
  legacy jcenter). Internal helper modules with library signals but
  no public publication resolve to `application`, preventing the
  library downgrade from masking real bugs in first-party code.
  Corporate Nexus / Artifactory URLs explicitly do **not** promote a
  module to `library/...`.

- **Signal precedence** — `spring-boot` plugin (→ `server`) >
  `war`/`ear` packaging (→ `server`) > `maven-plugin`/`gradle-plugin`
  (→ `plugin`) > Gradle `application` plugin (→ `cli`) >
  `main(String[])` discovery (→ `application`) > library hybrid gate >
  `unknown`.

- **New flags**:
  - `--project-profile <shape/env>` — force a single profile (skips
    auto-detection). Example: `--project-profile library/production`.
  - `--no-project-profile` — disable auto-detection entirely; every
    file resolves to `unknown` (pre-3.106.0 behaviour).
  - `--project-profile-explain` — print the detected per-module
    profiles and reason chain, then exit. Useful for tuning a
    `cognium.config.json`.

- **`cognium.config.json` extensions**:
  - `"profile": "library/production"` — repo-wide forced profile.
  - `"profileOverrides": { "src/main/java/internal/**": "application/production", "third_party/**": "unknown" }` —
    glob-keyed per-path overrides. First matching glob wins.

- **Per-finding `profile` in JSON/SARIF output** — each emitted
  vulnerability now carries a `profile` field showing which profile
  the engine applied. SARIF places it under `properties.profile`. Text
  output adds a top-of-report project-profile summary block.

- **Pillar I — no LLM-themed identifiers** introduced anywhere.
  Flag names, config keys, and tag strings are fully generic.

Backward-compatibility:
- Running without any profile flag and without a `profile` /
  `profileOverrides` config field invokes auto-detection. On scan
  trees with no build files (e.g. a loose `.java` file), every file
  resolves to `unknown` and the engine emits identical findings to
  3.105.0.
- The new `--no-project-profile` flag is the explicit opt-out for
  callers that depend on pre-3.106.0 behaviour.

## [3.105.0] - 2026-06-24

Tracking release for the circle-ir@3.105.0 Sprint 47 Tier-D six-pack:
six Java FP tickets closed under two orthogonal mechanisms
(library-API-surface tag + downgrade, and three narrow suppression
gates). Bumps the `circle-ir` dependency from `^3.104.0` to `^3.105.0`.

End-user-visible CLI surface changes:

- **`[library-api-surface]` badge in text output** — when a
  vulnerability carries the `library-api-surface:caller-responsibility`
  tag (emitted by circle-ir Stages 9e/9f/9g for JEXL/Handlebars,
  SPI Class.forName, and ClassLoader override sinks), the text
  formatter renders a cyan `[library-api-surface]` badge before the
  severity chip. The badge signals to auditors that the finding lives
  at a library-API boundary where the caller (not the library) bears
  trust responsibility.
- **`properties.tags` in SARIF output** — vulnerability tags pass
  through to SARIF `result.properties.tags`, enabling downstream SARIF
  consumers to apply policy-aware rendering.
- **`tags?: string[]` in JSON output** — same field passes through
  verbatim on each `vulnerabilities[]` entry.
- **Severity downgrade** — findings carrying the
  `library-api-surface:caller-responsibility` tag are downgraded to
  MEDIUM (from HIGH/CRITICAL) by circle-ir's central
  `applyLibraryApiSurfaceDowngrade` hook; the CLI's per-flow
  `SINK_SEVERITY` mapping also respects the tag.

End-user effect (six Java rule fixes):

- **cognium-dev#161 — JEXL/Handlebars/template HIGH downgrade** —
  `JexlEngine.createExpression`, `JexlExpression.evaluate`, and
  template-engine `.compile()` callsites (Handlebars, Mustache,
  Pebble, Velocity, Freemarker, Thymeleaf) now surface at MEDIUM with
  the `[library-api-surface]` badge instead of HIGH.
- **cognium-dev#165 — SPI Class.forName HIGH downgrade** —
  `Class.forName(<var>)` callsites near
  `getResources("META-INF/services/...")` patterns now surface at
  MEDIUM. Arbitrary `Class.forName(<user-input>)` outside the SPI
  pattern continues at HIGH.
- **cognium-dev#168 — ClassLoader override HIGH downgrade** — sinks
  inside `ClassLoader` / `URLClassLoader` / `SecureClassLoader`
  subclass `loadClass(String)` / `findClass(String)` overrides now
  surface at MEDIUM.
- **cognium-dev#164 — polymorphic dispatch over typed parser array
  suppressed** — `parser.parseExpression(tainted)` no longer fires
  when `parser` iterates a `private static final X[] PARSERS = {
  new X(), new X() }`-style fully-enumerated typed array of literal
  constructions.
- **cognium-dev#163 — SQL builder/dialect wrapper suppressed** —
  `sql_injection` no longer fires inside `*Dialect` / `*SqlBuilder` /
  `*Quoter` / `*Wrapper` / `*SqlGenerator` / `*QueryBuilder` classes
  when a `.wrap(` / `.quote(` / `.escape(` / `.identifier(` wrapper
  call appears within ±10 lines of the sink. Business classes with
  raw concat continue to fire.
- **cognium-dev#177 — SQL extraction codegen suppressed** —
  `sql_injection` no longer fires inside methods whose signature
  shape is "builder/AST in, String out" (return type ∈ `{String,
  CharSequence, Optional<String>}`, name matches
  `get*Sql*`/`extract*Sql*`/`to*Sql*`/`*Statement*ToString$`/
  `*Query*String$`, first param NOT `String`/`CharSequence`).
  String-in/string-out helpers continue to fire.

### Changed

- `Vulnerability` interface in `src/formatters.ts` gains optional
  `tags?: string[]`. Passes through verbatim from circle-ir
  `TaintFlowInfo.tags`.
- `formatResults()` (text formatter) renders a cyan
  `[library-api-surface]` badge before the severity chip when the
  tag is present.
- `generateSarifResults()` adds `tags: vuln.tags` to SARIF
  `result.properties` when the field is present.
- `cli.ts`: `SastFinding`→`Vulnerability` conversion passes `tags`
  through; sink-severity computation applies the
  `library-api-surface:caller-responsibility` downgrade to MEDIUM
  before formatting.

## [3.104.0] - 2026-06-24

Tracking release for the circle-ir@3.104.0 Sprint 46 fixes closing the
three remaining standalone Tier-1 zero-FP queue items. No CLI surface
changes; bumps the `circle-ir` dependency from `^3.103.0` to `^3.104.0`.
End-user effect (three Java rule fixes packaged under one shared
helper module `_fp-allowlists.ts`):

- **cognium-dev#176 — `hardcoded-credential` CRIT on PEM delimiter
  constants** — Java scans no longer surface CRIT CWE-798
  `hardcoded-credential` findings on PEM-format delimiter string
  literals (`"-----BEGIN PRIVATE KEY-----"`,
  `"-----BEGIN RSA PRIVATE KEY-----"`, etc.) that lack adjacent
  base64-shape body. The new body-adjacency check requires >=30
  base64-shape characters within 5 lines of the BEGIN delimiter; real
  embedded PEM keys always have this body, while parser constants /
  `String.contains()` arguments / error messages don't. Confirmed FP
  repro: `mock-server` `PEMToFile.java:39-43`, `WebhookServer.java:230,239`,
  `CertificateConfigurationValidator.java:59,178` — 7 CRITs suppressed.
  Real embedded keys continue to fire.
- **cognium-dev#174 — `hardcoded-credential` HIGH on CLI option-key
  constants** — Java scans no longer surface HIGH CWE-798
  `hardcoded-credential` findings on JOptSimple / PicoCLI / argparse4j /
  commons-cli kebab-case option-name constants like
  `HTTPS_KEYSTORE_PASSWORD = "keystore-password"`. The new
  `CLI_OPTION_KEY_RE` negative predicate matches all-lowercase
  alphanumeric values with at least one hyphen (length <=48); JVM
  identifiers cannot contain hyphens, so a hyphen-bearing string value
  is structurally not a JVM string secret. Confirmed FP repro:
  `wiremock` `HttpsSettings`-style constants. Real password values
  with uppercase, underscores, dots, or special characters continue
  to fire.
- **cognium-dev#175 — `weak-crypto` / `weak-password-hash` in
  protocol-mandated legacy auth** — Java scans no longer surface
  CWE-327 / CWE-916 findings in protocol-mandated legacy-auth files
  (NTLM / Kerberos pre-auth / SMB1 signing / SASL CRAM-MD5 / HTTP
  Digest). DES/RC4/MD4/MD5 are hardcoded by the protocol specs
  (MS-NLMP, RFC 3961, RFC 2617, RFC 2195); switching algorithms breaks
  interop with conformant peers. The new
  `isProtocolMandatedCryptoFile` predicate suppresses on three
  signals: path segment (`/ntlm/`, `/kerberos/`, `/krb5/`, `/smb1?/`,
  `/sasl/cram-md5/`, `/digest/`), class name (`NtlmEngine`,
  `Krb5Helper`, `KerberosClient`, `Smb*Signing`, `CramMd5*`,
  `DigestScheme`), or inline RFC / MS-NLMP citation. Confirmed FP
  repro: `AsyncHttpClient` `NtlmEngine.java:499/502/530/603` — 6 FPs
  suppressed. Weak crypto in non-protocol files continues to fire.

## [3.103.0] - 2026-06-24

Tracking release for the circle-ir@3.103.0 Sprint 45 fixes closing two
small standalone Tier-1 zero-FP queue items. No CLI surface changes;
bumps the `circle-ir` dependency from `^3.102.0` to `^3.103.0`.
End-user effect (two Java rule fixes — `sql_injection` line-resolution
and `resource-leak` ownership-transfer suppressions):

- **cognium-dev#157 — `sql_injection` sink on `throw new SQLException(...)`** —
  Java scans no longer surface HIGH CWE-89 `sql_injection` findings
  whose sink line is a `throw new SQLException(...)` statement. A
  `throw new <Anything>(...)` statement is structurally never a
  runtime sink: it constructs the exception object and unwinds the
  stack — no SQL execution, no command exec, no XSS, no path I/O
  happens. The new Stage 12 post-emission filter in `sink-filter-pass`
  is sink-type-agnostic and also suppresses sinks on
  `throw new IOException(...)`, `throw new RuntimeException(...)`,
  etc. Confirmed FP repro: `chinabugotech__hutool`
  `DialectRunner.java:208`. Real sinks elsewhere in the same method
  (e.g. a downstream `stmt.executeQuery(sql)` line) continue to fire.
- **cognium-dev#158 — `resource-leak` factory-return / field-store FPs** —
  Java scans no longer surface HIGH CWE-772 `resource-leak` findings
  for three ownership-transfer patterns that the engine previously
  could not see:
    1. **Return-flow** — `URLConnection conn = openConnection(); return (HttpURLConnection) conn;`
       and similar shapes where the opened handle is returned to the
       caller (typically consumed via try-with-resources).
    2. **Field-store with paired close method** —
       `this.camera = OpenCameraInterface.open(id)` paired with a
       `closeDriver()` method that calls `camera.release()` on the
       same field.
    3. **Factory-method-name heuristic** — methods named with the
       prefix family `open` / `create` / `new` / `get` / `make` /
       `build` followed by a capital letter (e.g. `createSocket(...)`)
       AND a non-`void` return type, which by convention transfer
       resource ownership to the caller.
  Approximately 5/49 of the surveyed HIGH `resource-leak` findings
  (~10%) were of this shape. Each suppression requires two
  independent conditions to fire (conservative-bias preserved): a
  real `FileInputStream` / `Socket` open with no close, no return,
  and no field-store continues to fire as a definite leak; a
  field-store with no paired close method in the class continues to
  fire; a method named `process()` / `run()` / `void foo()` continues
  to fire.

## [3.102.0] - 2026-06-24

Tracking release for the circle-ir@3.102.0 Sprint 44 fixes closing the
remaining new-work items on the #179 sink-shape umbrella and #166. No
CLI surface changes; bumps the `circle-ir` dependency from `^3.101.0`
to `^3.102.0`. End-user effect (two Java rule fixes plus regression
locks for two existing gates):

- **cognium-dev#179 Sink 1 — argv-form `ProcessBuilder` constructor** —
  Java scans of projects calling `new ProcessBuilder(Arrays.asList(...))`,
  `new ProcessBuilder(List.of(...))`,
  `new ProcessBuilder(Collections.singletonList(...))`,
  `new ProcessBuilder(new String[]{...})`, or
  `new ProcessBuilder("git", "log", ref)` (varargs ≥2) no longer
  surface CRITICAL CWE-78 `command_injection` FPs. Argv-form
  constructors pass arguments directly to `fork(2)` — the kernel
  treats each slot as a literal, no shell, no metacharacter
  expansion. Single bare-variable `new ProcessBuilder(userCmd)` and
  `Runtime.getRuntime().exec(userCmd)` continue to fire.
- **cognium-dev#166 — XXE JDK 8u121+ hardening recognition** — Java
  scans of projects that use any of the following hardening patterns
  no longer surface CWE-776 / CWE-611 `xml-entity-expansion` FPs:
    - Apache `load-external-dtd` feature URL with `setFeature(..., false)`
    - JDK 8u121+ entity-limit system properties
      (`jdk.xml.totalEntitySizeLimit`, `entityExpansionLimit`,
      `maxGeneralEntitySizeLimit`, `maxParameterEntitySizeLimit`,
      `elementAttributeLimit`) set to 0
    - `XMLConstants.FEATURE_SECURE_PROCESSING` constant or
      `feature/secure-processing` URL string
  Confirmed FP repros: `languagetool` `PatternRuleLoader.java:70`,
  `FalseFriendRuleLoader.java:78`, `DisambiguationRuleLoader.java:45`,
  `BitextPatternRuleLoader.java:41`. SAX parsers / `DocumentBuilder`s
  without any hardening pattern continue to fire.
- **cognium-dev#179 Sinks 2/3 regression locks** — new regression
  tests verify the existing gates for typed Jackson
  `mapper.readValue(json, ConcreteType.class)` (Sink 2, via
  `safe_if_class_literal_at: 1`) and parameterized JdbcTemplate
  `update("...?", args)` / `queryForObject("...?", mapper, id)`
  (Sink 3, via placeholder-aware SQL filter). No behavior change —
  pure regression locks against future drift.

## [3.101.0] - 2026-06-24

Tracking release for the circle-ir@3.101.0 Tier-1 zero-FP queue
cluster release. No CLI surface changes; bumps the `circle-ir`
dependency from `^3.100.0` to `^3.101.0`. End-user effect (three
Java rule fixes — biggest single sprint CRITICAL-severity reduction
to date):

- **cognium-dev#167 — picocli `new CommandLine(...)` constructor** —
  Java scans of projects using picocli no longer surface CWE-78
  command_injection FPs for the annotation-driven CLI parser
  constructor. Apache Commons Exec `CommandLine` continues to fire.
- **cognium-dev#170 — Redis / MQ protocol-client wire-command
  methods** — Java scans of projects using jedis / lettuce /
  spring-data-redis / spring-data-mongodb / spring-amqp / rabbitmq /
  kafka-clients / paho-mqtt no longer surface CWE-78 FPs for
  `executeCommand` / `execute` / `dispatch` / `send` / `publish` /
  `command` / `run`. Real `Runtime.exec` / `ProcessBuilder` calls
  inside the same files continue to fire. Expected 30-60% reduction
  in CRITICAL-severity finding count on Java corpora dominated by
  Redis / MQ client code.
- **cognium-dev#173 — output-only `TransformerFactory` + empty
  `DocumentBuilder`** — Java scans of projects that only serialize
  XML (`DOMSource → StreamResult`) or only construct empty
  `Document` trees (`builder.newDocument()` with no `.parse(...)`)
  no longer surface CWE-776 / CWE-611 xml-entity-expansion FPs.
  `StreamSource` / `SAXSource` / `InputSource` parsing,
  `DocumentBuilder.parse(...)`, and `SAXParserFactory` continue to
  fire.

## [3.100.0] - 2026-06-23

Tracking release for the circle-ir@3.100.0 Tier-1 zero-FP queue cluster
release. No CLI surface changes; bumps the `circle-ir` dependency from
`^3.99.0` to `^3.100.0`. End-user effect (four Java `code_injection`
CWE-094 rule fixes, ~18 fewer HIGH FPs across the Java HIGH FP corpus):

- **cognium-dev#155 — `parser.parse(...)` over-match** — Java scans
  of projects using commonmark `Parser`, hutool `DateParser`, zxing
  `ResultParser`, `SimpleDateFormat`, `DecimalFormat`, picocli /
  airline / jcommander CLI arg parsers no longer surface CWE-094 FPs
  for `.parse(...)` calls on these non-script data-parser types.
- **cognium-dev#156 — compiled-template render/process** — Java
  scans of projects using Freemarker / Jetbrick / Rythm / Velocity /
  Beetl no longer surface CWE-094 FPs for `.render(...)`,
  `.process(...)`, `.merge(...)`, or `.renderTo(...)` on compiled
  `Template` / `JetTemplate` / `ITemplate` receivers. The compile
  step (`engine.getTemplate(tainted)`) continues to fire.
- **cognium-dev#159 — reflection / SpEL with literal / annotation
  arg** — Java scans no longer surface CWE-094 FPs for
  `Class.forName("literal")`, `Class.forName(ann.value())`,
  `spel.parseExpression("literal")`, `method.invoke(target)`
  (one arg), or `clazz.getMethod("literal")`. Tainted variants
  continue to fire.
- **cognium-dev#160 — no-arg `Constructor#newInstance()`** — Java
  scans no longer surface CWE-094 FPs for `ctor.newInstance()` with
  zero args. `ctor.newInstance(arg)` continues to fire.

## [3.99.0] - 2026-06-23

Tracking release for the circle-ir@3.99.0 combined Tier-1 zero-FP queue
release. No CLI surface changes; bumps the `circle-ir` dependency from
`^3.98.0` to `^3.99.0`. End-user effect (two unrelated rule fixes):

- **cognium-dev#132 — JS/TS CRLF / open_redirect** — JS/TS code using
  `Set/Map.has(...)` allowlist guards for `res.redirect(...)`
  (idiomatic in modern Express/Koa apps) no longer produces false
  `crlf` / `open_redirect` findings. Express/Koa
  `res.cookie(name, value, [opts])` calls (with or without security
  flags) no longer produce false `crlf` findings — the cookie helper
  serialises via `cookie.serialize()` which URL-encodes CR (%0D) /
  LF (%0A). Raw-header `setHeader('Set-Cookie', tainted)` and bare
  unguarded `res.redirect(req.query.url)` continue to fire.
- **cognium-dev#133 — info-disclosure-stacktrace (CWE-209)** —
  Returning `err.message` to the client no longer triggers the
  `info-disclosure-stacktrace` rule. The rule now correctly reflects
  its canonical CWE-209 stack-trace-disclosure scope. Returning
  `err.stack`, `err.toString()`, the full error object, or
  `traceback.format_exc()` continues to fire. Python file-handle writes
  (`f.write(SECRET)` where `f = open(...)`) no longer trigger the rule.

## [3.98.0] - 2026-06-23

Tracking release for the circle-ir@3.98.0 Python Jinja2 safe
render-context FP suppression (cognium-dev#147). No CLI surface
changes; bumps the `circle-ir` dependency from `^3.97.0` to `^3.98.0`.
End-user effect: Python scans no longer report XSS (CWE-79) or
SSTI/code-injection (CWE-94) findings for the three safe Jinja2 render
shapes — `render_template_string("lit", **ctx)`, `Template("lit")`,
and `Template("lit").render(**ctx)` — when the template body is a
single quoted string literal. Tainted-template-source variants (string
concat, identifier reference, function-call result, f-string
interpolation) continue to fire. Cross-file `cf-ip-0-*` taint paths
that previously surfaced the FP at the project level are also
suppressed because the upstream sink no longer exists.

## [3.97.0] - 2026-06-23

Tracking release for the circle-ir@3.97.0 Go `json.Unmarshal` /
`json.Decoder.Decode` typed-destination safe-gate (cognium-dev#148). No
CLI surface changes; bumps the `circle-ir` dependency. End-user effect: Go
scans no longer report a `deserialization` (CWE-502) finding on
`json.Unmarshal(body, &typedStruct)` /
`json.NewDecoder(r).Decode(&typedStruct)` calls. Untyped destinations
(`interface{}`, `any`, `map[string]interface{}`,
`make(map[string]interface{})`) and unresolvable shapes continue to emit.
Side benefit: downstream `sql_injection` sinks that were previously masked
by the upstream Unmarshal FP are now visible (closes FN-IL-19 as noted in
the issue body).

### Changed

- `package.json` — `circle-ir` dependency bumped to `^3.97.0`.

## [3.96.0] - 2026-06-23

Tracking release for the circle-ir@3.96.0 `setInterval` / `setTimeout`
CWE-94 sink-shape gate (cognium-dev#152). No CLI surface changes; bumps
the `circle-ir` dependency. End-user effect: JS/TS scans no longer report
a `code_injection` finding on `setInterval` / `setTimeout` calls whose
first argument is a function literal (the common, benign callback shape).
All other CWE-94 sinks (`eval`, `Function`, `new Function(...)`, and
tainted-identifier flows into `setInterval` / `setTimeout`) emit
unchanged.

### Changed

- `package.json` — `circle-ir` dependency bumped to `^3.96.0`.

## [3.95.0] - 2026-06-23

Tracking release for the circle-ir@3.95.0 entry-point gate opt-out toggle
(cognium-dev#137) and Pillar I documentation propagation. No CLI surface
changes; bumps the `circle-ir` dependency.

### Changed

- `package.json` — `circle-ir` dependency bumped to `^3.95.0`. End-user
  effect: **none**. The new `AnalyzerOptions.enableEntryPointGate` knob is
  library-only API surface and defaults to `true`, preserving the
  unconditional Java entry-point gate behaviour that has shipped since
  3.88.0 (#128) and was extended to Netty handlers in 3.93.0 (#154).
- Repository docs — Pillar I (zero LLM in cognium-dev) is now documented
  in `packages/circle-ir/docs/ARCHITECTURE.md` (ADR-007),
  `packages/circle-ir/docs/SPEC.md`, and `packages/circle-ir/docs/PASSES.md`
  in addition to the existing `CLAUDE.md` guardrails.

### Pillar I boundary note

The CLI deliberately does **not** expose any flag for the entry-point gate
toggle. Disabling the gate is a debugging or recall-tuning operation
intended for library consumers; the deterministic CLI keeps the gate on
unconditionally. Guardrail codified in `packages/cli/CLAUDE.md`.

## [3.94.0] - 2026-06-23

Tracking release for the circle-ir@3.94.0 speculative-finding suppression
infrastructure (cognium-dev#153 pre-req). No CLI surface changes; bumps
the `circle-ir` dependency.

### Changed

- `package.json` — `circle-ir` dependency bumped to `^3.94.0`. End-user
  effect: **none**. The new `SastFinding.confidence` field and
  `AnalyzerOptions.includeSpeculative` knob are library-only API surface;
  no pass currently emits speculative findings and the CLI does not expose
  any flag for the toggle. Default deterministic behaviour is byte-
  identical to 3.93.0.

### Pillar I boundary note

The CLI deliberately does **not** expose a `--include-speculative` (or
any `--llm-*`) flag in 3.94.0. cognium-dev is the deterministic SAST entry
point; speculative-finding adjudication is the responsibility of the
downstream consumers that will set the library option directly. Guardrail
codified in `CLAUDE.md`.

## [3.93.0] - 2026-06-23

Tracking release for the circle-ir@3.93.0 Netty entry-point classifier
extension (cognium-dev#154 — closes the recognition gap behind
CVE-2022-26884 dolphinscheduler). No CLI surface changes; bumps the
`circle-ir` dependency.

### Changed

- `package.json` — `circle-ir` dependency bumped to `^3.93.0`. End-user
  effect: Java scans now recognise `SimpleChannelInboundHandler<T>`,
  `ChannelInboundHandler`, `ChannelInboundHandlerAdapter`,
  `ChannelDuplexHandler`, and `NettyRequestProcessor` lifecycle methods
  as TIER_1 entry points, preserving their wire-message parameter taint
  sources through verification. Generalises to Cassandra wire protocol,
  Apache Flink workers, gRPC-over-Netty servers, Twitter Finagle, and
  dolphinscheduler logger / master / worker RPC handlers when their
  handler types weren't previously in the recognised set.

## [3.92.0] - 2026-06-23

Tracking release for the circle-ir@3.92.0 Java-bundle (close cognium-dev#143
as unjustified, ship cognium-dev#142 defensive per-file finding cap, status
update on cognium-dev#141). No CLI surface changes; bumps the `circle-ir`
dependency.

### Changed

- `package.json` — `circle-ir` dependency bumped to `^3.92.0`. End-user
  effect: any single file producing more than 1000 findings is now
  collapsed to a single `saturated-file` advisory in the report
  (`rule_id: 'saturated-file'`, `severity: 'low'`,
  `category: 'maintainability'`, `level: 'note'`). The advisory carries
  the suppressed count and per-rule / per-severity roll-ups in its
  `evidence` field so triagers can recognise the saturation pattern
  without re-running with the cap disabled. Combined with the 3.89.0
  `crossFileBudgetMs` breaker, this closes the residual worst-case
  hang path on langchain4j-shape inputs. Consumers that need the
  uncapped stream can pass `perFileFindingCap: 0` to `analyze()` /
  `analyzeProject()` programmatically (no CLI flag yet — defer until
  empirical need surfaces).

## [3.91.0] - 2026-06-23

Tracking release for the circle-ir@3.91.0 entry-point classifier update
(cognium-dev#136 — Tier 1 heuristic gaps for `@Service` / `@Repository` /
`@Component` stereotype beans). No CLI surface changes; bumps the
`circle-ir` dependency.

### Changed

- `package.json` — `circle-ir` dependency bumped to `^3.91.0` for the
  Tier 1 stereotype-bean classification fix. End-user effect: Java
  library-jar scans where the calling `@RestController` is not in scope
  will now retain `interprocedural_param` taint sources on `@Service` /
  `@Repository` / `@Component` methods (previously dropped at the
  TIER_3 gate). Expect modest recall increase on stereotype-only
  codebases; no precision regression on the jedis / library-facade
  cluster locked by the precision tests.

### Issues closed

- cognium-dev#136 — Sprint 35 step 3: Tier 1 entry-point gate — Java
  heuristic gaps.

## [3.90.2] - 2026-06-23

Documentation-only patch. Formalises the `--format json` / `--format sarif`
stdout contract that 3.89.1 + 3.89.2 implemented but never documented as a
stability promise. Filed as #149 after a downstream consumer (the
`sast-validation` regression harness) discovered the 3.89.2 stdout cleanup
silently broke a `tail -n +2` parser idiom — the fix direction is correct,
but the contract change deserved an explicit migration note.

### Documentation

- `README.md` — new **Output streams (stdout vs stderr)** subsection under
  Output Format. Tabulates every output channel by stream, calls out the
  stable stdout contract for `--format json` and `--format sarif` (pure
  parseable payload starting at character 1, version inside the JSON
  object), and tells pre-3.89.2 consumers to drop any `tail -n +2` /
  `split("\n",1)[1]` skip-the-first-line idioms.

### Contract (retroactive, descriptive — no behavior change)

- **stdout** for `--format json` / `--format sarif`: pure machine-readable
  payload. No banner, no preamble, no log lines. The `.version` field
  carries the engine version; consumers do not need to parse a stdout
  preamble for it.
- **stderr** for everything else: status lines, spinner, errors, library
  log output (silent by default), findings instrumentation
  (`CIRCLE_IR_INSTRUMENT_FINDINGS=1`).
- This contract was implemented across **3.89.1** (library logger to
  stderr, default level silent) and **3.89.2** (CLI status lines, spinner,
  usage hints to stderr). 3.90.2 ships only the documentation.

### Issues closed

- #149 — `scan -f json: stdout contract changed in 3.89.2 (banner
  removed) — broke downstream JSON parsers`. Behavior was already
  correct; this release adds the documentation the issue requested.

## [3.90.1] - 2026-06-23

Tracking release alongside circle-ir 3.90.1. Picks up the per-file perf fix
for the langchain4j #141 hang — single-file scans on deep
`Stream.builder().add(...).add(...)…build()` chains no longer hang in
constant-propagation.

### Changed

- `circle-ir` dep bumped to `^3.90.1`.

### Measured

A previously-hanging single-file scan
(`EmbeddingStoreWithFilteringIT.java`, 1517 LOC) now completes in ~321 ms
end-to-end. See circle-ir 3.90.1 for the underlying root-cause analysis
and the synthetic chain benchmark table.

## [3.90.0] - 2026-06-23

Tracking release alongside circle-ir 3.90.0. Wires the new opt-in findings
instrumentation hook (PR B of #143 split, scoped per cognium-dev #145) to a
CLI environment variable so scans can produce the per-finding data #143
needs to prototype coalesce rules.

### Added

- `src/cli.ts` — reads `CIRCLE_IR_INSTRUMENT_FINDINGS=1` and calls
  `setFindingsInstrumentation(true)` before any `analyze()` invocation.
  Off by default. When enabled, each scanned file emits two JSON-tagged
  lines on **stderr** (`[finding] …`, `[findings-summary] …`); stdout
  output (text / JSON / SARIF) is unchanged. See circle-ir 3.90.0 for the
  payload contract.

### Changed

- `circle-ir` dep bumped to `^3.90.0`.

### Stability

The JSONL payload schema is stable-additive: future circle-ir releases may
add new fields without a major bump. Consumers consuming the stderr stream
should ignore unknown keys.

### Usage

```bash
CIRCLE_IR_INSTRUMENT_FINDINGS=1 cognium-dev scan ./repo --format json --quiet \
  > findings.json 2> findings-instr.jsonl
```

## [3.89.2] - 2026-06-22

CLI-only patch. Finishes the stdout-cleanliness work started in 3.89.1
(which fixed the library logger) by routing the CLI's own status messages
to stderr, and exposes the circle-ir cross-file budget knob on the command
line. `circle-ir` dep stays at `^3.89.1` (no library changes).

### Fixed

- `src/cli.ts` — pre-existing stdout pollution: `Loaded config: …`,
  `Suppressed N finding(s) via config`, and `Results written to …` now
  write to **stderr** via `console.error` instead of `console.log`. This
  was latent before 3.89.1 (text scans pipe the same payload either way),
  but became a real corruption risk for `--format json` / `--format sarif`
  consumers whenever a `cognium.config.json` is loaded or `--profile` is
  used. The text-format summary block (`Found N security finding(s) …`)
  is unchanged — it was already gated on `format === 'text'` and is part
  of the text payload.
- `src/cli.ts` — error usage hints (`Usage: cognium-dev …`,
  `Run 'cognium-dev --help' …`) now write to stderr alongside their
  accompanying error message instead of stdout. Match standard CLI
  convention (errors + diagnostics on stderr, payload on stdout).
- `src/utils/spinner.ts` — spinner output (animation frames, cursor
  hide/show, line clear, and `succeed`/`fail`/`warn` final status lines)
  now writes to **stderr** instead of stdout. Previously the
  `✔ Scanned N file(s)` and similar terminal lines used `console.log`
  unconditionally, corrupting `--format json`/`--format sarif` stdout
  whenever the spinner ran without `--quiet`. TTY detection now keys off
  `process.stderr.isTTY` to match the new output stream.

### Added

- `src/cli.ts` — new `--cross-file-budget-ms <n>` flag, forwarded to
  `analyzeProject({ crossFileBudgetMs: n })` (circle-ir 3.89.0+). `0`
  means unlimited (legacy pre-3.89.0 behaviour). When the flag is omitted
  the library default (`300_000` ms / 5 min) applies. Invalid input
  (non-integer, negative) warns on stderr and the library default is used.
- `src/utils/args.ts` — help text documents the flag with two examples
  (60 s cap; unlimited).

### Migration

- Any consumer that was scraping `cognium-dev scan` **stdout** for the
  status lines `Loaded config: …`, `Suppressed N finding(s) via config`,
  or `Results written to …` must now read them from **stderr**.
- Users who relied on the implicit unlimited cross-file budget from
  pre-3.89.0 can restore it with `--cross-file-budget-ms 0`.

## [3.89.1] - 2026-06-22

Patch follow-up to 3.89.0. Tracks the circle-ir 3.89.1 stdout-pollution
fix and adds a first-class CLI hook for controlling library log output.

### Fixed

- Tracks circle-ir 3.89.1 — `--format json` / `--format sarif` output is no
  longer corrupted by the new cross-file phase markers. circle-ir now routes
  all log output to stderr and defaults to `silent` level, so JSON/SARIF
  stdout pipelines are safe by default without any flag.

### Added

- `src/cli.ts` — new `--log-level <level>` flag and `COGNIUM_LOG_LEVEL` env
  var to control circle-ir logger verbosity (`silent` | `trace` | `debug` |
  `info` | `warn` | `error` | `fatal`). Precedence: CLI flag > env var >
  default (`silent`). Applied before the first analyzer call so phase
  markers and budget warnings are emitted at the requested level. Invalid
  values are ignored with a stderr warning.
- `src/utils/args.ts` — help text documents the new flag + env var, with
  two examples showing stderr-only verbose output.

### Changed

- Bumps `circle-ir` dep to `^3.89.1`.

## [3.89.0] - 2026-06-22

### Changed

- Tracks circle-ir 3.89.0 — Sprint 36 cross-file phase pre-indexing +
  defensive budget breaker (#141). CLI now relies on the new analyzer
  default `crossFileBudgetMs: 300_000` (5 min) for cross-file taint
  resolution. On clean corpora the cross-file phase completes well under
  the budget; on pathological corpora the breaker returns partial paths
  rather than hanging the scan.

### Added

- `src/formatters.ts` — `CrossFileData.budgetExceeded?: boolean` field
  propagated from `ProjectAnalysis.cross_file_budget_exceeded`.
- Text output: yellow warning lines after the cross-file section when
  `budgetExceeded === true`, advising the user that some cross-file
  taint paths may be missing and pointing at the `crossFileBudgetMs`
  analyzer option.
- JSON output: top-level `cross_file_budget_exceeded` boolean and
  `summary.crossFileBudgetExceeded` mirror of the same flag, so CI
  pipelines and downstream consumers can detect partial results without
  parsing log text.

## [3.88.0] - 2026-06-22

### Changed

- Tracks circle-ir 3.88.0 — Sprint 35 ship of cognium-dev #128
  entry-point-anchored taint sources. The new tier classifier in
  `src/analysis/entry-point-detection.ts` (verbatim port from
  cognium-ai@2.14.0, PR #135) is now wired into
  `interprocedural-pass.ts` Scenario A, dropping speculative
  `interprocedural_param` flows on Java library-facade methods
  (`*Util` / `*Utils` / `*Helper(s)` classes, `*.template.*` /
  `*.engine.*` packages, direct JDK-facade implementers, and all
  non-entry-point Java methods). Suppresses the residual portion of
  the Java OSS top-25 CWE-78 FP cluster that #129's receiver-class
  allowlist did not catch. CLI surface unchanged; bump dep
  `circle-ir@^3.88.0`.

## [3.87.0] - 2026-06-22

### Changed

- Tracks circle-ir 3.87.0 — Sprint 35 prep additive `Finding` schema
  fix (#134). `Finding.source.type` and `Finding.sink.type` now expose
  the engine-internal taint classifications (e.g.
  `'interprocedural_param'`, `'sql_injection'`), and `Finding.line`
  becomes a canonical top-level "go-to-line" coordinate mirroring
  `sink.line`. Unblocks #128 triage by letting downstream consumers
  filter by source kind directly. CLI surface unchanged; bump dep
  `circle-ir@^3.87.0`.

## [3.86.0] - 2026-06-21

### Changed

- Tracks circle-ir 3.86.0 — Sprint 34 Java OSS top-25 FP cluster
  cleanup shipping two independent precision gates:
  - **#129** CWE-78 receiver-class allowlist in `findSinks()`.
    Statically-resolved non-allowlist receivers (e.g.
    `UnifiedJedis.executeCommand`) are suppressed; unresolved
    receivers (JS `child_process.exec`, Python `subprocess.run`)
    fall through to preserve recall. Allowlist covers java.lang,
    Apache Commons Exec, Gradle, Jenkins, Spring, hutool.
    Expected -86% high CWE-78 findings on Java OSS top-25.
  - **#130** hardcoded-credential value-shape gate raising the
    minimum credential value length from 3 to 12 chars and adding
    three negative shape predicates (dotted property keys, plain
    identifier strings, short numeric placeholders). Layer 1
    provider regexes and Layer 2 entropy gate unaffected. Expected
    -100% on cluster-2 highs (11 → 0).
- CLI surface unchanged; bump dep `circle-ir@^3.86.0`.

## [3.85.1] - 2026-06-20

### Changed

- Tracks circle-ir 3.85.1 — Sprint 33 P0 perf hotfix closing **#126**
  (perf regression introduced by 3.85.0's Sprint 32 release). The two new
  Gate 1 / Gate 3 file-level pre-scans (`findAnnotationLineRanges`,
  `findStringArrayLineRanges`) ran unconditionally on every file. On
  string-constant-heavy Java repos (gson 14.5×, Hystrix ≥17.7×,
  openapi-generator ≥7.1×, hutool 2.66×), paren-/brace-walking dominated
  runtime even when the entropy layer could not possibly fire.
- Fast-path **`FAST_CANDIDATE_PROBE_RE`** (cheap regex matching any
  quoted run of ≥32 base64-shape chars,
  `[A-Za-z0-9+/=_-]{32,}`) short-circuits both pre-scans and the entire
  Layer 2 loop when
  the file contains zero ≥32-char base64-shape literals. Conservative
  superset of every shape that would clear the Gate 4 length floor —
  zero recall loss. Provider patterns (Layer 1) and named-credential
  matcher (Layer 1b) are unaffected. Gate 3 walker `lineBudget` also
  tightened 500 → 100 as defense-in-depth.
- +2 regression tests (5000-line annotation-dense Java fixture: fast-path
  & recall locks). Full circle-ir suite **2664 pass | 1 skipped** (was
  2662 / 1). See `packages/circle-ir/CHANGELOG.md` for the full
  implementation breakdown.

## [3.85.0] - 2026-06-20

### Changed

- Tracks circle-ir 3.85.0 — Sprint 32 closing **#125**
  (`hardcoded-credential-entropy` 96.3% FP rate on top-20 Java OSS
  harness). Four context gates added to the pass-#90 entropy layer:
  - **Gate 1** annotation-arg suppression
    (`@Annotation(...)` / `#[...]`)
  - **Gate 2** generated-file wholesale skip (path + filename heuristics
    including `gen/`, `generated/`, `*__c.java`, `*.pb.go`, `*_pb2.py`,
    `*.generated.tsx`)
  - **Gate 3** string-array constant-table suppression (≥3 string
    literals inside `=\s*[{\[]` span)
  - **Gate 4** field-name strengthening — credential-keyword identifier
    on LHS now **required** for entropy emit; literal length floor raised
    8 → 32 chars
  Recall preserved via Layer 1 (16 provider regexes) and Layer 1b
  (named-credential matcher). +10 regression tests; full circle-ir suite
  **2662 pass | 1 skipped** (was 2652 / 1). See
  `packages/circle-ir/CHANGELOG.md` for the full implementation
  breakdown.

## [3.84.0] - 2026-06-19

### Changed

- Tracks circle-ir 3.84.0 — Sprint 31 bundle closing **#114** (Python
  safe-handler FPs) and **#115** (Rust safe-handler FPs). Five new
  shape/guard recognizers across two languages:
  - Python: `findPythonNetlocAllowlistGuardSanitizers` (Flask host
    allow-list `if urlparse(t).netloc not in ALLOWED_HOSTS: return`) and
    `findPythonRangeCheckGuardSanitizers` (numeric range guard
    `if x < N or x > MAX: return`).
  - Rust: `isSafeRustCommandCall` (literal non-shell `Command::new` with
    chained `.arg`/`.args`/`.spawn`/`.output`),
    `findRustCanonicalizeGuardSanitizers` (path guard
    `if !p.canonicalize()?.starts_with(&ROOT) { return Err(...) }`), and
    `findRustSetAllowlistGuardSanitizers` (HashSet/HashMap allow-list
    guards).
  - Closes parent **#102** — Go (3.82.0), Bash (3.82.0), Rust (3.84.0) all
    have parallel safe-handler shape filters.
  See `packages/circle-ir/CHANGELOG.md` for the full implementation
  breakdown.

## [3.83.0] - 2026-06-19

### Changed

- Tracks circle-ir 3.83.0 — Sprint 30 bundle closing **#124** (Java
  sink-type mis-categorization on `Pattern.compile` / `Process.waitFor` /
  `ProcessBuilder.inheritIO` / `redirectOutput` / `redirectInput`). Five
  spurious `JAVA_SINK_RULES` entries removed; the real command-exec sinks
  (`Runtime.exec`, `ProcessBuilder.start`, `ProcessBuilder.command(List)`,
  `new ProcessBuilder(cmd)`) continue to fire on tainted args. See
  `packages/circle-ir/CHANGELOG.md` for the full rule-removal breakdown.

## [3.82.0] - 2026-06-19

### Changed

- Tracks circle-ir 3.82.0 — Sprint 29 bundle closing **#113**
  (`external_taint_escape` over-fires on sanitized-input shapes — numeric
  casts, `Math.min`/`Math.max` bounds-clamps, and allow-list/membership
  guards `Array.includes` / `Set.has` / `.contains` / `indexOf` now declare
  `external_taint_escape` in their sanitizer `removes:` set) and the
  remaining 2 of 9 **#86** CWE coverage gaps via two new security passes:
  - **#103 `info-disclosure-stacktrace`** (CWE-209, warning) — exception
    detail returned to a client via an HTTP response handle in Java
    (`e.printStackTrace(response.getWriter())`), JS/TS (`res.send(err.stack)`,
    `res.json(err)`), Python (`return traceback.format_exc()` in a Flask /
    Django / FastAPI handler), Go (`http.Error(w, err.Error())`,
    `fmt.Fprintln(w, err)`). Logger receivers (`console`/`logger`/`log`/
    `slog`/`pino`/`winston`) are suppressed.
  - **#104 `unrestricted-file-upload`** (CWE-434, error) — HTTP-uploaded
    file saved with its untrusted original name (`getOriginalFilename`,
    `originalname`, `.filename`, `header.Filename`) with no extension
    allow-list or canonicalization. Per-function FP-guard suppresses
    findings inside any function whose body contains a `secure_filename`,
    `FilenameUtils.getExtension`, `ALLOWED_EXT`, `fileFilter`,
    `path.extname`, or `filepath.Ext` reference.

## [3.81.0] - 2026-06-19

### Changed

- Tracks circle-ir 3.81.0 — Sprint 28 bundle closing **#110** (xss
  mistyping of every non-XSS `.write()` call across all languages — root
  cause was an unscoped `{ method: "write", type: "xss" }` entry in
  `configs/sinks/xss.yaml` + its mirror in `config-loader.ts`) and the
  remaining CWEs of **#109**: CWE-916 `weak-password-hash`, CWE-256
  `plaintext-password-storage`, CWE-523 `cleartext-credential-transport`,
  CWE-261 `weak-password-encoding`. Four new pattern passes, one shared
  `_credential-helpers.ts` module, 23 new regression tests (full suite
  2607 pass). See `packages/circle-ir/CHANGELOG.md` for the full
  breakdown.

## [3.80.0] - 2026-06-19

### Changed

- Tracks circle-ir 3.80.0 — Sprint 26 bundle closing **#117**
  (CWE-501 Trust Boundary under-fire on OWASP shape), **#118**
  (CWE-614 Insecure Cookie missed FQ `new javax.servlet.http.Cookie(...)`
  constructor), and **#109** (CWE-260/798 Hardcoded Credentials missed
  config-style constants like `DB_PASSWORD = "Pr0d-DB-pass!2024"`).
  See `packages/circle-ir/CHANGELOG.md` for the full breakdown. **#113**
  deferred — probes did not reproduce the issue body's FP set.

## [3.79.0] - 2026-06-19

### Changed

- Tracks circle-ir 3.79.0 — **#116** CWE-327 weak-crypto Java precision
  was 58.3% (130 TP / 93 FP) on OWASP Java benchmark v3.67.0 — 85% of
  all Java FPs. Root cause: `KeyGenerator.getInstance("AES")` (the
  canonical, safe AES key-derivation API) was treated identically to
  `Cipher.getInstance("AES")`, including the "AES with no mode → ECB"
  rule. `KeyGenerator` has no cipher mode — the mode is chosen later by
  `Cipher.getInstance("AES/CBC/...")`. Fix splits the gate into
  `isCipherInstance` (full Cipher logic) and `isKeyGenInstance`
  (weak-base only); `KeyGenerator.getInstance("DES" | "RC4" | "Blowfish")`
  still flags. Cipher detection unchanged. No CLI changes — version
  bump only.

## [3.78.0] - 2026-06-19

### Changed

- Tracks circle-ir 3.78.0 — **#119** CWE-328 weak-hash Java recall
  was 69% (89 TP / 40 FN) on OWASP Java benchmark v3.67.0. Fix adds
  three resolution paths missing from the existing pass:
  Apache Commons getter form (`DigestUtils.getMd5Digest()` /
  `.getSha1Digest()` / `.getShaDigest()`), Apache Commons algorithm
  constants (`MessageDigest.getInstance(MessageDigestAlgorithms.MD5)`),
  and variable / field / final-local algorithm names resolved via
  constant propagation with a regex-bound fallback for
  `String NAME = "MD5";` declarations the const-prop pass does not
  yet track. SHA-256 and dynamic-parameter cases remain unflagged.
  No CLI changes — version bump only.

## [3.77.0] - 2026-06-19

### Changed

- Tracks circle-ir 3.77.0 — **#121** `jwt-verify-disabled` Java branch
  was firing on any `<receiver-containing-"parser">.parse(...)` call
  (20 critical FPs across 12 popular Java OSS repos, zero TPs in the
  same sample, three repos forced to BLOCKED trust score). Fix anchors
  the receiver gate to the explicit `Jwts.parser()` JJWT chain. No CLI
  changes — version bump only.

## [3.76.0] - 2026-06-19

### Changed

- Tracks circle-ir 3.76.0 — **#120** Python sanitizer state dropped
  across intraprocedural alias hop. Fix: `aliasSanitizedFor` now
  propagates through pure `lhs = upstreamIdentifier` copies via a
  fixpoint, gated by latest-origin to preserve re-tainting recall. No
  CLI changes — version bump only.

## [3.75.0] - 2026-06-19

### Changed

- Tracks circle-ir 3.75.0 — Sprint 25 fast wins:
  - **#112** Java `new Random().nextInt(...)` chained-constructor pattern
    now fires `weak-random` (CWE-331). Typed-local form was already
    detected; chained form was missed because the IR emits the method
    call with `receiver_type=null`.
  - **#111** Go `w.Header().Set/Add(k, tainted)` and Python
    `resp.headers.set/add/setdefault/__setitem__/extend(...)` and
    `resp.set_cookie(name, tainted)` now fire `crlf` (CWE-113). Go
    sinks already existed but `receiverMightBeClass` didn't recognise
    the `<expr>.ClassName()` chained-method shape; Python had no CRLF
    sinks at all.
- Known limitation: Python subscript assignment
  `resp.headers['X-A'] = value` is not covered because the IR does not
  emit subscript writes as calls.

## [3.74.0] - 2026-06-18

### Changed

- Tracks circle-ir 3.74.0 which closes the Go portion of cognium-dev #102
  (five Go safe-handler false positives left open after Sprint 23):
  - **FP-19a** parameterised `db.Query`/`db.Exec` no longer triggers
    `external_taint_escape`.
  - **FP-19b** `html/template.Execute` auto-escape recognised via
    import-aware sanitizer emission.
  - **FP-20** map-allowlist host guard
    (`if !allowedHosts[host] { return }`) suppresses downstream `ssrf`
    flow.
  - **FP-25** `exec.Command("ping", "-c", "1", host)` (literal non-shell
    program) no longer fires `command_injection`. Sprint 23 #53
    shell-shape lock preserved.
  - **FP-27** `html.EscapeString` → `fmt.Fprintf` sanitization correctly
    suppresses the synthetic CWE-668 fallback.
- No CLI behaviour change; existing severity mappings cover all affected
  sink types.

## [3.73.0] - 2026-06-18

### Changed

- Tracks circle-ir 3.73.0 which closes the Sprint 23 bundled "S" set:
  - **#53** Go string-concat taint preservation across `+` (right-,
    left-, and middle-concat into `exec.Command`/`os.ReadFile`).
  - **#102** Bash realpath + case prefix-guard FP suppression
    (`resolved=$(realpath); case "$resolved" in "$ROOT"/*) ...; *) exit;;`).
  - **#107** Go `log_injection` sink config for
    `log.{Print,Println,Printf,Fatal,Fatalln,Fatalf,Panic,Panicln,Panicf}`.
  - **#108** Go `code_injection`/SSTI sink config for `text/template`
    and `html/template` `Parse`/`ParseFiles`/`ParseGlob`/`ParseFS`.
- No CLI behaviour change; severity mapping for `code_injection` and
  `log_injection` was already in place from Sprint 22 (#104).

## [3.72.0] - 2026-06-18

### Changed

- Tracks circle-ir 3.72.0 which closes #104 (Sprint 22) — OOP object-flow
  taint FN, sink-agnostic. Sixteen new positive-recall fixtures across
  Python (9) and JavaScript (7) covering path_traversal, open_redirect,
  log_injection, ldap_injection, xpath_injection, nosql_injection, xxe,
  deserialization, and code_injection/SSTI from constructor-injected
  fields (`self.X` / `this.X`) consumed by sibling methods.
- New sink-config coverage:
  - Python `logging.{info,warning,error,debug,critical,log,exception}`
    (CWE-117 log_injection) module-level functions.
  - Python pymongo classless `find_one`/`update_one`/`delete_one`/...
    (CWE-943 nosql_injection) for `db.users.find_one({...})` dynamic
    attribute access.
  - JS ldapjs `ldap.search`/`searchSync` (CWE-90 ldap_injection).
  - JS xpath module `xpath.select`/`select1`/`evaluate`/`parse`
    (CWE-643 xpath_injection).
  - JS libxmljs `parseXml`/`parseXmlString` and xmldom
    `parseFromString` (CWE-611 xxe).
  - JS ejs/handlebars/pug/mustache/nunjucks template render/compile
    (CWE-94 code_injection — SSTI).
- No CLI surface changes; output formats unchanged.

## [3.71.0] - 2026-06-18

### Changed

- Tracks circle-ir 3.71.0 which closes #105 (Sprint 21) — OOP safe-mirror
  sanitizer false positives:
  - **FP-31** — allowlist-guarded getters
    (`if x not in self.ALLOWED: raise; return self.url`) no longer fire
    `ssrf` when called from a sink. Cache-shape lookups and plain getters
    still propagate (regression-locked).
  - **FP-32** — MongoDB value-bound filter dicts
    (`findOne({ user: name })`) no longer fire `nosql_injection`.
    Operator-injection shapes (`findOne(filter)`,
    `findOne({$where: ...})`) still fire.
  - Regression locks for FP-33 (hardened lxml parser), FP-34 (EJS `<%=`
    auto-escape), and FN-INV (direct `self.url` read) — all
    already-correct behavior pinned by `repro-sprint21.test.ts`.
- No CLI surface changes; output formats unchanged.

## [3.70.0] - 2026-06-18

### Changed

- Tracks circle-ir 3.70.0 which ships Sprint 20 — `cache-no-vary` pass
  (#98 in PASSES.md, CWE-524, severity `medium`, level `warning`):
  - **#96 L91** — Python (Flask/Django/FastAPI) and cross-language
    (JS/TS Express, Go net/http, Java Spring) handlers that set
    `Cache-Control: public` (or `max-age>0` / `s-maxage>0`) on a
    response in a handler that also reads authenticated / user-scoped
    state (cookies, `Authorization`, session, `@CookieValue`,
    `Principal`, `Authentication`) but do not set a covering
    `Vary: Cookie` / `Vary: Authorization` are now flagged.
  - Strict auth-qualifier mode — `/health`, `/version`, and static-asset
    endpoints (no auth signal) do **not** fire.
  - Covered by `res.vary('Cookie')` (JS), `@vary_on_cookie` (Python),
    `w.Header().Set("Vary", "Cookie")` (Go), or
    `response.addHeader("Vary", "Cookie")` (Java).

## [3.69.0] - 2026-06-18

### Changed

- Tracks circle-ir 3.69.0 which ships Sprint 19 — `module-side-effect`
  pass (#97 in PASSES.md):
  - **#93** — npm `postinstall` / `preinstall` lifecycle droppers
    (`scripts.{pre,post}install` invoking curl/wget/node -e/sh -c/eval)
    and JS module-top `child_process` / `https.request` /
    `fetch(process.env)` are now flagged. Benign install scripts
    (`node-gyp rebuild`, `prebuild-install`, `husky install`,
    `patch-package`) are allowlisted.
  - **#96 L47** — Python module-import-time credential POST harvest
    (`requests.post(URL, data=dict(os.environ))` at module top) now
    fires `module-side-effect` (CWE-829). Same call inside a function
    body does not.
  - **#98** — Go `func init()` running `exec.Command` / `http.{Post,Get}`
    / `net.LookupTXT` / `os.Setenv` and Rust `build.rs` invoking
    `Command::new` are now flagged. `println!("cargo:...")` directives
    in `build.rs` continue to produce no finding.

## [3.68.0] - 2026-06-18

### Changed

- Tracks circle-ir 3.68.0 which ships Sprint 18 (Python consolidation):
  - **#65 (bug fix)** — Python f-string interpolation
    (`cur.execute(f"... {uid}")`) now propagates taint correctly. The
    `extractPythonLiteral` helper previously treated f-strings as
    compile-time literals and silently dropped the interpolated
    variables; sinks behind f-strings now fire as expected.
  - **#96 (FN, partial)** — `urllib.request.urlretrieve(url, dest)`
    registered as a dual sink: `ssrf`/CWE-918 on arg 0 (URL) and
    `path_traversal`/CWE-22 on arg 1 (destination filename).
  - **#100 (FP, regression locks)** — 7 fixtures lock the Python safe
    corpus (parameterized SQL, `int()` type-cast barrier,
    `realpath()` + `startswith()` guard, sanitizer-wrapper
    interproc recognition) plus two negative locks for wrong-context
    and identity-function sanitizers.

## [3.67.0] - 2026-06-18

### Changed

- Tracks circle-ir 3.67.0 which ships Sprint 17 (JS/TS/JSX consolidation):
  - **#94** — `protobufjs.parse(taint)` / `Root.parse(taint)` now emit
    `code_injection`/CWE-94 (CVE-2026-41242).
  - **#88.2** — `.tsx` files with `dangerouslySetInnerHTML={{__html: taint}}`
    now fire the React XSS sink (typescript → javascript plugin fallback
    in the language registry).
  - **#95** — Per-sink `allow_unresolved_receiver: true` flag detects
    Express runtime-decorated receivers (`req.db.query(taint)`,
    `req.db.execute(taint)`) for `Connection`/`Pool`/`Client` SQL sinks.
  - **#97** — Lock test for TS partial-parse robustness
    (`execSync(\`git diff \${branch}\`)` at L18 with noisy
    `process.env.npm_package_*` access in scope).
  - **#99** — Stage-8 FP filter in `sink-filter-pass.ts` drops JS/TS
    `open_redirect` and `crlf` findings under conditional-allowlist
    guards (`if (allowed.includes(url))`), `encodeURIComponent`
    sanitizers, and constant-literal `setHeader` calls.
  - **#68** — `mass_assignment` / CWE-1321 verification lock for
    `Object.assign({}, req.body)` and `_.merge({}, req.body)`.
- See `packages/circle-ir/CHANGELOG.md` for detail.

## [3.66.0] - 2026-06-18

### Changed

- Tracks circle-ir 3.66.0 which ships Sprint 16:
  - **#78 round 2 (OOP field-sensitivity)** — Java static field stores
    (`Config.dbHost = req.getParameter(...)` flowed to
    `Runtime.exec(dbHost)`), non-bean setter/getter pairs
    (`u.setCred(taint)` → `u.getCred()` in SQL sink), and cross-instance
    aliasing via constructor-stored receivers (`Service` writes
    `this.repo.sql = taint`, `Repo.run()` executes it).
  - **#74 follow-up (cross-file Java taint)** — `CrossFileResolver` now
    consults `call.receiver_type_fqn` first, unlocking SymbolTable FQN
    lookups for direct-instance, `import static`, and Spring `@Autowired`
    cross-file dispatch. Interface dispatch falls through to polymorphic
    candidates when the resolved parent type is an `interface`.
  - **#52** — FreeMarker `Configuration.getTemplate(filename)` SSTI
    fixture locked.
- Cross-file Java taint paths now render in the standard cross-file
  section of text/JSON/SARIF output for the above patterns.
- See `packages/circle-ir/CHANGELOG.md` for detail.

## [3.65.0] - 2026-06-17

### Changed

- Tracks circle-ir 3.65.0 which closes the dedup sub-gap of #49:
  unsanitized Java fixtures no longer emit the same
  `(source_line, sink_line, sink_type)` triple twice from independent
  internal detectors (DFG propagator + four supplementary detectors). A
  final dedup pass in `TaintPropagationPass.run()` retains the
  highest-confidence flow per triple. Real `xxe` and `path_traversal`
  flows still fire on unsanitized code. See
  `packages/circle-ir/CHANGELOG.md` for detail.

## [3.64.0] - 2026-06-17

### Changed

- Tracks circle-ir 3.64.0 which closes Sprint 14 (cognium-dev #101 — Java
  FP corpus regression). Four false-positives from
  `coggiyadmin/java-vuln-demo` are suppressed without regressing the 2402
  pre-existing tests:
  - FP-01 `path_traversal` on `new File(base, filename)` inside a method
    using the canonical-path-startsWith-throw idiom.
  - FP-02 `xxe` inside methods that harden `DocumentBuilderFactory` /
    `SAXParserFactory` via `setFeature("disallow-doctype-decl", true)` /
    `setFeature("external-general-entities", false)` /
    `setFeature("external-parameter-entities", false)` /
    `setFeature("load-external-dtd", false)` or
    `setProperty(SUPPORT_DTD, false)`.
  - FP-03 `command_injection` on the switch→constant pattern
    (`String cmd; switch(type){ case "x": cmd = "/bin/x"; ...} exec(cmd);`).
  - FP-04 `sql_injection` on the bounded-allowlist pattern
    (`if (!ALLOWLIST.contains(col)) col = "name";`) — already suppressed
    in 3.63.0, now locked behind a regression test.

  See `packages/circle-ir/CHANGELOG.md` for the detailed engine-level
  changes (new `isInJavaSanitizedMethod()` helper, `TaintSource.in_method`
  method-scope plumbing across all seven source-emission sites,
  cross-method bleed gate in `detectCollectionFlows`, switch-case
  literal-reassignment pattern in `isReassignedToLiteralBetween`).

## [3.63.0] - 2026-06-17

### Changed

- Tracks circle-ir 3.63.0 which closes Sprint 13 (issues #70, #74):
  taint-flow source lines emitted by `detectCollectionFlows` and
  `detectArrayElementFlows` are now reported correctly per method scope
  (previously every collection/array-element flow in a multi-method file
  pointed at the file's first source). Cross-file Python taint paths
  (source in `controller.py` → sink in `db_helper.py` /
  `shell_helper.py`) are locked in with positive regression fixtures —
  `analyzeProject()` already wires `CrossFilePass` →
  `CrossFileResolver` → `findCrossFileTaintFlows` correctly. See
  `packages/circle-ir/CHANGELOG.md` for detail.

## [3.62.0] - 2026-06-17

### Changed

- Tracks circle-ir 3.62.0 which closes the Python batch (issues #66, #59):
  `zipfile.ZipFile($p).extractall(...)` now produces a `path_traversal`
  flow via new lowercase Python-scoped `extractall` and `ZipFile`
  constructor sinks; Flask `send_from_directory('/dir', $f)` is detected
  as CWE-22; Flask method/property sources `request.get_data()`,
  `request.get_json()`, and `request.stream` are recognised
  (`pickle.loads(request.get_data())` → `deserialization`);
  bare-imported functions like `from urllib.request import urlopen` are
  now matched against class-qualified patterns via
  `call.resolution.target` (recovers SSRF flow); non-ASCII identifiers
  such as `café` propagate taint correctly (Python alias map and the
  word-boundary regex in `taint-propagation-pass` are now Unicode-aware,
  using `[\p{L}\p{N}_]+` with the `u` flag). See
  `packages/circle-ir/CHANGELOG.md` for detail.

## [3.61.0] - 2026-06-17

### Changed

- Tracks circle-ir 3.61.0 which closes the Bash batch (issues #72, #73):
  bash `bash -c "$1"` / `host=$1; bash -c "$host"` now produce
  `command_injection` flows (sink dedup collision repaired + positional-param
  seeding fixed); `source "$URL"` / `. "$URL"` are detected as CWE-98 file
  inclusion sinks; tainted args into unknown shell utilities (`ping`,
  `whois`, `curl`, …) are re-classified from generic `external_taint_escape`
  to CWE-78 `command_injection`; the idiomatic
  `if [[ ! "$var" =~ ^[a-zA-Z0-9_]+$ ]]; then exit; fi` regex-allowlist
  guard is now recognised as a sanitizer. CLI formatters gain
  SINK_SEVERITY / SINK_CWE entries for `redos`, `format_string`, `crlf`,
  and `mass_assignment` (unblocks `tsc --noEmit`). See
  `packages/circle-ir/CHANGELOG.md` for detail.

## [3.60.0] - 2026-06-17

### Changed

- Tracks circle-ir 3.60.0 which closes the JS/TS batch (issues #88, #80, #69,
  #68): HTML `<script>` taint flows now propagate through the HTML merge step,
  `.tsx` / `.jsx` files route to the JSX-aware `tree-sitter-tsx` grammar,
  React's `dangerouslySetInnerHTML` is recognised as an XSS sink, DOM-XSS via
  `el.innerHTML` / `el.outerHTML` property assignment is detected,
  `node-serialize.unserialize` is modelled as a deserialization sink, and
  prototype-pollution patterns (`_.merge`, `Object.assign`, `lodash.merge`,
  etc.) now carry CWE-1321. See `packages/circle-ir/CHANGELOG.md` for detail.

## [3.59.0] - 2026-06-17

### Changed

- Tracks circle-ir 3.59.0 which fixes issue #78: OOP constructor-injected
  field flow now propagates taint to sinks in sibling methods of the same
  class, for both direct `(this|self).<field>` reads and getter / `@property`
  indirection. See `packages/circle-ir/CHANGELOG.md` for detail.

## [3.58.0] - 2026-06-16

### Changed

- Tracks circle-ir 3.58.0 which ships the Sprint 9 FP-precision cluster
  (#48, #50, #51, #55, #56, #57, #58, #79, #85, #92): pure-literal sink
  suppression, Rust safe-path/xss sanitizers, type-cast taint barriers,
  path-canonicalization sanitizers, allowlist + reassign-to-literal
  guards, dead-code-by-const-guard suppression, DBAPI XSS misclassification
  suppression, Java regex-allowlist + switch-const guards, security-headers
  global-middleware verification, and interprocedural sanitizer wrappers.
  See `packages/circle-ir/CHANGELOG.md` for per-issue detail.

### Added

- `packages/cli/src/exclude-tests.test.ts` locks in `--exclude-tests`
  behaviour across Go (`_test.go`), Python (`_test.py`, `test_*.py`),
  JS/TS (`.test.ts`, `.spec.js`), Java (`*Test.java`, `*IT.java`),
  Rust (`_test.rs`), and `test/`, `tests/`, `__tests__/`, `spec/`
  directories.

## [3.57.0] - 2026-06-16

### Fixed

- **Issue #85 — `--exclude-tests` now suppresses Go `_test.go` files.**
  `TEST_PATTERNS` in `src/cli.ts` already covered Java (`Test.java`,
  `Tests.java`, `IT.java`), JS/TS (`.test.ts`, `.spec.js`, etc.),
  Python (`_test.py`, `_tests.py`, `test_*.py`), and Rust (`_test.rs`),
  but Go's `_test.go` convention was missing. Adds `/_test\.go$/` so
  `inj_test.go` fires by default and is suppressed under
  `--exclude-tests`, matching the engine-level `scan-secrets-pass.ts`
  regex.

### Changed

- **circle-ir upgraded 3.56.0 → 3.57.0** — Sprint 8 adds Java for-each and
  container taint propagation, plus Go path sanitizers:
  - **#84** `for (String x : taintedList)` now correctly propagates collection
    taint to the loop variable, so downstream uses at sinks fire.
  - **#62-partial** `m.put(k, tainted)` → `m.get(k)` at a sink fires SQLi;
    `StringBuilder.append(tainted)` → `sb.toString()` at a sink fires SQLi.
  - **#51** Go `filepath.Base` / `filepath.Clean` / `path.Clean` /
    `filepath.EvalSymlinks` are now recognized as `path_traversal`
    sanitizers, mirroring the Java `getCanonicalPath` / `Path.toRealPath`
    treatment and the Rust `file_name` / `canonicalize` entries.
  - **#50** `SecurityHeadersPass` now suppresses `missing-x-frame-options`
    and `missing-csp-frame-ancestors` when a global security middleware
    (Express `helmet()`, Spring `SecurityFilterChain`, Flask `Talisman`)
    is detected in the same file.
  - **#73** (part 1) Bash `findBashTaintSources` now tracks brace depth so
    `$1`/`$2` inside function bodies are not conflated with script-CLI
    positionals. The regex-allowlist guard (`[[ $x =~ ^… ]]`) is deferred
    to Sprint 9.

  Sprint 8 also adds a new regression-fixture file
  (`tests/analysis/repro-sprint8.test.ts`, 19 fixtures) that codifies the
  end-to-end contracts for issues #49, #50, #51, #62, #73, #84, #90, and #91.
  See `packages/circle-ir/CHANGELOG.md` for full detail.

## [3.56.0] - 2026-06-16

### Changed

- **circle-ir upgraded 3.55.0 → 3.56.0** — Sprint 7 finishes the cross-
  language `weak-crypto` family (issue #87). Python and Go now detect the
  same set of insecure-cryptographic-config issues already shipped for
  Java in 3.55.0:
  - Python `modes.ECB()` (cryptography.hazmat) — CWE-327
  - Python `AES.new(b"literal", …)` / `algorithms.AES(b"literal")` — CWE-321
  - Python `rsa.generate_private_key(key_size<2048)` — CWE-326
  - Go `aes.NewCipher([]byte("literal"))` — CWE-321
  - Go `rsa.GenerateKey(rand.Reader, <2048)` — CWE-326

  Both languages additionally support a regex-fallback "literal-binding"
  scan so the common two-line idiom
  `key = b"…"` / `c = AES.new(key, …)` is also flagged. Function
  parameters and runtime values are still excluded.

## [3.55.0] - 2026-06-16

### Changed

- **circle-ir upgraded 3.54.0 → 3.55.0** — Sprint 6 closes out the
  cognium-dev#86 9-category gap analysis with four new categories:
  - **CRLF / HTTP response splitting (CWE-113)** — new `crlf` taint sink.
    Header-writing sinks (`HttpServletResponse.setHeader`/`addHeader`,
    Express `res.setHeader`/`writeHead`/`cookie`/`location`/`redirect`,
    Go `http.Header.Set`/`Add`) are re-routed from `xss` to `crlf`.
    `sendRedirect` retains its primary `ssrf` / open-redirect classification.
  - **Mass-assignment / over-posting (CWE-915)** — new `mass_assignment`
    taint sink for `Object.assign(target, req.body)`, lodash `_.merge`/
    `_.extend`, and jQuery `$.extend`. New `mass-assignment` pattern pass
    (#96) flags Python kwargs-splat `User(**request.form)` and JS object
    spread `{...req.body}`.
  - **CSRF protection disabled (CWE-352)** — new `csrf-protection-disabled`
    pattern pass (#94, `critical`). Flags Spring Security `http.csrf().disable()`,
    lambda DSL `http.csrf(c -> c.disable())`, method-ref
    `csrf(CsrfConfigurer::disable)`, `csrfTokenRepository(null)`, and
    Django `@csrf_exempt`.
  - **XML entity expansion (CWE-776)** — new `xml-entity-expansion` pattern
    pass (#95, `high`). Flags Java XML factory `.newInstance()` without
    `disallow-doctype-decl`/`external-general-entities`/`SUPPORT_DTD`/
    `ACCESS_EXTERNAL_DTD` evidence in file, and Python `lxml.etree.parse`/
    `fromstring`/`XML` and `xml.etree.ElementTree.parse`/`fromstring`
    unless `defusedxml` is imported.

  All findings surface through `scan` and the text / JSON / SARIF formatters
  without CLI changes. See circle-ir 3.55.0 CHANGELOG for per-language
  detection details and the `canSourceReachSink` coverage fix that unblocked
  inline source-as-argument flows for the new sink types.

## [3.54.0] - 2026-06-16

### Changed

- **circle-ir upgraded 3.53.0 → 3.54.0** — Sprint 5 coverage additions for
  cognium-dev#86 (9-category gap analysis):
  - **JWT verification disabled (CWE-347)** — new `jwt-verify-disabled`
    pattern pass (#93, `critical`). Flags PyJWT `jwt.decode` with
    `verify_signature: False` / `verify=False` / `algorithms=["none"]`,
    `jsonwebtoken` `jwt.verify` with `algorithms: ['none']` / null key,
    auth0-java `JWT.require(Algorithm.none())`, and jjwt
    `Jwts.parser()...parse(token)` (unverified parse).
  - **ReDoS (CWE-1333)** — new `redos` taint sink type. Tainted regex
    patterns flowing into `re.{match,search,compile,findall,…}` (Python),
    `Pattern.compile` / `String.matches|replaceAll|replaceFirst|split`
    (Java), `new RegExp(...)` (JS), and `regexp.{Compile,MustCompile,Match,
    MatchString}` (Go) are now flagged.
  - **Format-string injection (CWE-134)** — new `format_string` taint sink
    type. Tainted format strings flowing into `String.format` /
    `Formatter.format` / `System.out.printf` (Java), `ctypes.printf` (Python),
    and `fmt.{Sprintf,Printf,Errorf,Fprintf}` (Go) are flagged. Python
    `userFmt.format(...)` (receiver-taint) is deferred to Sprint 6.

  All findings surface through `scan` and the text / JSON / SARIF formatters
  without CLI changes. See circle-ir 3.54.0 CHANGELOG for per-language
  detection details.

## [3.53.0] - 2026-06-16

### Changed

- **circle-ir upgraded 3.52.0 → 3.53.0** — Sprint 4 Java precision/coverage:
  - **Issue #52** — three previously-missed Java patterns now fire:
    Text4Shell (`StringSubstitutor.replace`, CWE-94), FreeMarker SSTI
    (`new Template(...)`, CWE-94), and Zip-Slip (`ZipEntry.getName()` →
    `new File(...)`, CWE-22). The Zip-Slip rule is also re-modeled
    (source instead of sink), eliminating duplicate findings.
  - **Issue #87 (partial)** — `weak-crypto` extended to flag static/zero
    IVs (CWE-329), hardcoded symmetric keys (CWE-321), and weak RSA key
    sizes < 2048 (CWE-326). Per-issue CWE in the SARIF / JSON output.
  - **Matcher fix** — sink and source matchers now use IR-resolved
    `receiver_type` before the receiver-name heuristic, improving Java/TS
    precision across all class-qualified patterns.

  All findings surface through `scan` and the text / JSON / SARIF
  formatters without CLI changes. Closes cognium-dev#52; partial #87.

## [3.52.0] - 2026-06-16

### Changed

- **circle-ir upgraded 3.51.0 → 3.52.0** — replaces broken
  `weak_random` / `weak_hash` / `weak_crypto` / `insecure_cookie`
  taint-sink registrations with four dedicated pattern passes
  (`weak-hash`, `weak-crypto`, `weak-random`, `tls-verify-disabled`)
  and extends `insecure-cookie` to Java + Python.

  Detection now fires across Java, Python, JS/TS, and Go on the
  hard-coded algorithm string / missing flag / disabled TLS
  verification — no source-to-sink taint flow needed. `scan` and the
  text/JSON/SARIF formatters surface these findings without any CLI
  changes. Closes cognium-dev#60. See circle-ir 3.52.0 CHANGELOG for
  per-language detection details.

## [3.51.0] - 2026-06-16

### Added

- **Recognize `.jsx` and `.cjs` as JavaScript** in the CLI `LANG_MAP`
  (`src/cli.ts`). Previously `cognium-dev scan` silently skipped React
  `.jsx` components and CommonJS `.cjs` modules because no entry mapped
  the extension to a circle-ir language. Both now route to the
  `javascript` plugin. Closes part of cognium-dev#88 (sub-issue #88.1).
  Regression coverage in `tests/glob.test.ts`.

### Fixed

- **circle-ir upgraded 3.50.0 → 3.51.0** — Go `text/template` XSS
  sinks (`Template.Execute` / `Template.ExecuteTemplate`) are now
  reported as `xss` findings (CWE-79). HTTP-derived data passed to
  `text/template` reaches the browser un-escaped; `html/template` is
  unaffected (auto-escaping). See circle-ir 3.51.0 CHANGELOG for
  details.

[3.51.0]: https://github.com/cogniumhq/cognium-dev/compare/cognium-dev-v3.50.0...cognium-dev-v3.51.0

## [3.50.0] - 2026-06-16

### Fixed

- **circle-ir upgraded 3.49.0 → 3.50.0** — closes cognium-dev#83
  (subsumes #76). Inline taint sources used as a call/concat
  argument now fire without an intermediate variable: Java
  `exec("echo " + req.getParameter("u"))` / `exec(req.getParameter("u"))`,
  JS `eval(req.query.x)` / `vm.runInThisContext(req.cookies.c)` /
  `child_process.exec(req.body.cmd)`, Python
  `os.system("echo " + request.args.get("u"))` and
  `for p in request.args.getlist("p"): os.system(p)`. CLI text/JSON/SARIF
  output is unchanged; previously-missed flows now appear as normal
  command_injection / code_injection / sql_injection findings.

[3.50.0]: https://github.com/cogniumhq/cognium-dev/compare/cognium-dev-v3.49.0...cognium-dev-v3.50.0

## [3.48.0] - 2026-06-12

### Fixed

- **circle-ir upgraded 3.47.0 → 3.48.0** — fixes `RangeError: Maximum call stack size exceeded` raised by `cognium-dev scan` on Java sources with deeply nested AST shapes (e.g. CoreNLP's `DefaultTeXHyphenData.java` with 4500+ segment `"a" + "b" + …` string concatenation chains parsed as left-associative binary expressions), closes cognium-ai#88. All recursive tree walkers in the hot path are now iterative DFS with an explicit stack: `walkTree`, `BaseLanguagePlugin.findNodes`, the Java plugin's internal `walk`, `ConstantPropagator.visit` / `isTaintedExpression` / `collectClassFields` / `findAllMethods`, and the HTML pre-processing walks (`walkNode`, `walkForSecurityChecks`). The wrapper/step pattern preserves pre-order visit semantics for `isTaintedExpression` (step returns `boolean | undefined`). Regression coverage at 6000- and 10000-segment chains in `tests/core/deep-nesting.test.ts`. CLI text/JSON/SARIF formats are unchanged; previously-crashing scans now complete and report findings normally. Full circle-ir suite at 2102 passing tests.

[3.48.0]: https://github.com/cogniumhq/cognium-dev/compare/cognium-dev-v3.47.0...cognium-dev-v3.48.0

## [3.47.0] - 2026-06-12

### Changed

- **circle-ir upgraded 3.46.0 → 3.47.0** — new pass #91 `spring4shell` detecting Spring4Shell (CVE-2022-22965) implicit form-data binding RCE on Spring MVC controllers, closes cognium-dev#28. Fires (severity `high`, CWE-94, SARIF `error`) when a `@Controller`/`@RestController`/`@ControllerAdvice` class has a route-annotated method (`@RequestMapping`/`@GetMapping`/`@PostMapping`/`@PutMapping`/`@DeleteMapping`/`@PatchMapping`) with a parameter that has no binding annotation (`@RequestBody`, `@RequestParam`, `@PathVariable`, `@ModelAttribute`, `@RequestHeader`, `@CookieValue`, `@MatrixVariable`, `@RequestPart`, `@Valid`, `@Validated`, `@SessionAttribute`, `@RequestAttribute` all suppress), is not a Spring framework-resolved type (`HttpServletRequest`, `Model`, `Principal`, `MultipartFile`, `BindingResult`, `RedirectAttributes`, `WebRequest`, `UriComponentsBuilder`, `HttpEntity`, `ServerWebExchange`, etc.), and is not a scalar (`String`/primitives/`BigDecimal`/`UUID`/`LocalDate`/`List`/`Optional`, etc.). The pass complements the existing `code-injection` (#11) which covers explicit `DataBinder.bind()` / `DataBinder.setPropertyValues()` sinks. CLI text/JSON/SARIF formats are pass-through; the new `spring4shell` rule_id flows through existing rendering. Full circle-ir suite at 2100 passing tests (+71 new in `tests/analysis/passes/spring4shell.test.ts`).

[3.47.0]: https://github.com/cogniumhq/cognium-dev/compare/cognium-dev-v3.46.0...cognium-dev-v3.47.0

## [3.46.0] - 2026-06-12

### Changed

- **circle-ir upgraded 3.45.0 → 3.46.0** — structured parse-failure signal (`CircleIR.parse_status`), closes cognium-dev#27. Previously, intermittent tree-sitter parse failures on top-100 Java repos silently dropped files: the IR looked normal, the CLI reported "0 vulnerabilities found", and there was no signal to the user that coverage had been lost. Every `analyze()` and `analyzeHtmlFile()` return now carries a `parse_status: { success, has_errors, error_count, error_locations[] }` field, and `logger.warn('Partial parse — IR may be incomplete', ...)` is emitted at default log level on partial parses. The CLI text/JSON/SARIF output formats are pass-through; the new field appears in JSON output verbatim and downstream consumers (cognium-dev CI, circle-ir-ai) can surface dropped files instead of treating them as clean scans. Static-path findings are unchanged. Full circle-ir suite at 2029 passing tests.

[3.46.0]: https://github.com/cogniumhq/cognium-dev/compare/cognium-dev-v3.45.0...cognium-dev-v3.46.0

## [3.45.0] - 2026-06-12

### Changed

- **circle-ir upgraded 3.44.0 → 3.45.0** — `discoveryMethod` provenance plumbing on `generateFindings()` (cognium-dev#26 precondition). `TaintSource`, `TaintSink`, and `Finding.verification` carry an optional `discoveryMethod` (`'static' | 'llm'`, with `'mixed'` on findings) so circle-ir-ai's `runReport` can replace its N×M LLM cross-product with a single `generateFindings(mergedSources, mergedSinks, dfg, fileName)` call and inherit the DFG-reachability gate. Static-path findings are unchanged byte-for-byte aside from the new `verification.discoveryMethod: 'static'` field; CLI text/JSON/SARIF output formats are pass-through (the new field appears in JSON output verbatim). Full circle-ir suite at 2018 passing tests.

[3.45.0]: https://github.com/cogniumhq/cognium-dev/compare/cognium-dev-v3.44.0...cognium-dev-v3.45.0

## [3.44.0] - 2026-06-12

### Changed

- **circle-ir upgraded 3.43.0 → 3.44.0** — JSqlParser AST visitor exclusion for SQL-injection sinks (cognium-dev#24, JSqlParser half). `cognium-dev scan` against Java code that uses JSqlParser (`net.sf.jsqlparser.statement.Statement.execute(StatementVisitor)`, `Select.execute(visitor)`, etc.) no longer emits these visitor-pattern AST dispatch calls as `sql_injection` findings. The exclusion is FQN-precise: it only fires when the receiver's resolved type starts with `net.sf.jsqlparser.`. Real JDBC sinks (`java.sql.Statement.execute(sql)`, `executeQuery`, `executeUpdate`, `JdbcTemplate.execute`, …) remain `sql_injection`. Unresolvable receivers and wildcard JSqlParser imports fall back to the simple-name heuristic (recall preserved). CLI output formats unchanged. Full circle-ir suite at 2006 passing tests.

[3.44.0]: https://github.com/cogniumhq/cognium-dev/compare/cognium-dev-v3.43.0...cognium-dev-v3.44.0

## [3.43.0] - 2026-06-12

### Changed

- **circle-ir upgraded 3.42.0 → 3.43.0** — receiver-type resolution on `CallInfo` for Java (cognium-dev#25). Every Java method invocation and constructor call now carries `receiver_type` (the resolved class/interface name of its receiver) and, when statically derivable, `receiver_type_fqn` (the fully-qualified name). Resolution covers local variables typed at declaration, method/constructor parameters, fields (bare `field.foo()` and `this.field.foo()`), static class receivers, and `new Foo(...)`. FQN sources: explicit imports, same-package inference via the `package` declaration, and implicit `java.lang.*` fallback for the common subset. Wildcard imports keep `receiver_type` populated but conservatively set `receiver_type_fqn` to `null` to avoid mis-disambiguation. Generics are stripped (`List<String>` → `List`). The CLI output format is unchanged — the new fields are passthrough on the IR for downstream consumers (circle-ir-ai dead-code/feature-envy/coupling, cross-file taint stitching). Full circle-ir suite at 1996 passing tests.

[3.43.0]: https://github.com/cogniumhq/cognium-dev/compare/cognium-dev-v3.42.0...cognium-dev-v3.43.0

## [3.42.0] - 2026-06-12

### Changed

- **circle-ir upgraded 3.41.0 → 3.42.0** — MyBatis mapper-interface call classification (cognium-dev#24, MyBatis half). `cognium-dev scan` against Java code that uses MyBatis mappers (e.g. `userMapper.insert(user)`, `OrderMapper.selectByExample(criteria)`) no longer emits these as raw `sql_injection` findings; they surface as the new `mybatis_mapper_call` sink type (CWE-89, medium severity) so downstream consumers can resolve the mapper's XML/`@Select` binding before reporting. The CLI's SARIF, JSON, and text output formats include the new type via formatter additions (`SINK_SEVERITY`, `SINK_CWE`, `VULNERABILITY_HELP`). Real SQL execution sinks (Statement.execute, JdbcTemplate.query, …) remain `sql_injection`. Full circle-ir suite at 1978 passing tests.

[3.42.0]: https://github.com/cogniumhq/cognium-dev/compare/cognium-dev-v3.41.0...cognium-dev-v3.42.0

## [3.41.0] - 2026-06-12

### Changed

- **circle-ir upgraded 3.40.0 → 3.41.0** — adds typed-overload-aware deserialization sink classification (cognium-dev#22). `cognium-dev scan` against Java code that uses Jackson `ObjectMapper.readValue(json, User.class)`, Gson `gson.fromJson(json, User.class)`, FastJson `JSON.parseObject(json, User.class)`, or SnakeYAML `yaml.load(stream, User.class)` no longer emits a `deserialization` finding — these typed overloads are safe because the deserialized type is fixed at compile time. The dangerous shapes (`readValue(json)` / `fromJson(json, type)` / `Class.forName(t)` second arg / untyped `yaml.load(stream)`) remain sinks. Output formats unchanged. Also: Python `pickle`/`marshal`/`yaml` deserialization sinks are now language-scoped, eliminating spurious cross-language matches when a Java local is named `yaml`. Full circle-ir suite at 1961 passing tests.

[3.41.0]: https://github.com/cogniumhq/cognium-dev/compare/cognium-dev-v3.40.0...cognium-dev-v3.41.0

## [3.40.0] - 2026-06-12

### Changed

- **circle-ir upgraded 3.39.0 → 3.40.0** — adds the `code` field on every emitted `TaintSource` and `TaintSink` (cognium-dev#23). The trimmed source-line text at each entry's recorded `line` is now available in JSON output without re-reading the file, which matters for downstream pipelines that consume `ir.taint.sources` / `ir.taint.sinks` after the tree-sitter AST has been disposed. SARIF and text output formats are unchanged; the JSON `taint` block carries the new optional `code` string per source and per sink. Backward compatible — consumers that don't need the field can ignore it. Full circle-ir suite at 1946 passing tests.

[3.40.0]: https://github.com/cogniumhq/cognium-dev/compare/cognium-dev-v3.39.0...cognium-dev-v3.40.0

## [3.39.0] - 2026-06-11

### Changed

- **circle-ir upgraded 3.38.0 → 3.39.0** — adds cross-instance field-binding taint propagation. `cognium-dev scan` against multi-file Java projects now emits `taint_paths` for the canonical CWE-Bench-Java Jenkins shape and adjacent framework-DI patterns where the source is bound onto a field by one class (`@DataBoundConstructor`, `@Autowired` / `@Inject` / `@Resource`, or setter chain) and consumed by another class reading that field on an aliased instance. Both direct field reads (`String p = step.path`) and getter-mediated reads (`String p = step.getPath()`) are now closed, and the sink may live either in the caller's own method body (`Files.newInputStream(Paths.get(p))`) or in a downstream cross-file callee. Output formats (text, JSON, SARIF) are unchanged; previously-hidden field-binding chains now surface with `constructor_field` or `autowired_field` source types and confidence-decayed multi-hop paths. No regressions: full circle-ir suite at 1939 passing tests (1935 baseline + 4 new fixtures).

[3.39.0]: https://github.com/cogniumhq/cognium-dev/compare/cognium-dev-v3.38.0...cognium-dev-v3.39.0

## [3.38.0] - 2026-06-11

### Changed

- **circle-ir upgraded 3.37.0 → 3.38.0** — closes the Java cross-file inter-procedural taint gap (#19) that hid CVE-2018-1260 (Spring SpEL injection) and CVE-2011-2732 (Spring open redirect) shapes. `cognium-dev scan` against multi-file Java projects now emits `taint_paths` for the canonical pattern `source-in-callee-A → wrapper-return-in-caller → sink-call-in-caller → sink-in-callee-B`, where neither file in isolation contains both a source and the sink. `cross_file_calls[].args_mapping[].taint_propagates` is now populated from the callee's analyzed `taintedParams` summary (previously hard-coded `false`), giving downstream consumers an at-a-glance view of which arguments carry tainted data across a resolved inter-file call. Output formats (text, JSON, SARIF) are unchanged; previously-hidden multi-hop chains now surface with confidence-decayed paths (0.85 per hop, floor 0.30). The fix also tightens single-hop cross-file flow detection with a variable-connectivity gate that eliminates false positives when a sanitized wrapper sits between the controller-side source and the callee-side sink. Java/JS/Python flows for in-file and pre-existing cross-file shapes are unaffected (verified by full OWASP Benchmark Java + Juliet + SecuriBench Micro suites).

[3.38.0]: https://github.com/cogniumhq/cognium-dev/compare/cognium-dev-v3.37.0...cognium-dev-v3.38.0

## [3.37.0] - 2026-06-11

### Changed

- **circle-ir upgraded 3.36.0 → 3.37.0** — closes the remaining Python false-negative tail uncovered after #18 (#20). `cognium-dev scan` against Python projects now emits flows for multi-hop indirection shapes that 3.36.0 still missed: simple alias chains (`bar = uid; sql = "..." + bar; cur.execute(sql)`), configparser round-trips (`conf.set/.get`), and list/dict round-trips via `.append/.add/.extend` then subscript or membership reads. These were the dominant remaining drivers of OWASP BenchmarkPython false negatives. Output formats (text, JSON, SARIF) are unchanged; previously-hidden flows now surface in all three. Java/JS/Bash flows are unaffected — the alias expansion is gated to Python only and verified by an explicit Java sqli non-regression test plus the full 156-case Juliet suite. Cross-module helper indirection (`helpers.db_sqlite.results(cur, sql)`) is not addressed and requires inter-procedural taint summaries, filed as future work.

[3.37.0]: https://github.com/cogniumhq/cognium-dev/compare/cognium-dev-v3.36.0...cognium-dev-v3.37.0

## [3.36.0] - 2026-06-11

### Changed

- **circle-ir upgraded 3.35.0 → 3.36.0** — fixes a long-standing structural defect that left `result.taint.flows` empty for every Python sink category (#18). `cognium-dev scan` against Python projects now emits cross-source/sink flows for sql_injection, command_injection (`os.system`, `subprocess.call(..., shell=True)`), path_traversal, code_injection (`eval`, `exec`), deserialization (`pickle.loads`), xxe (`ET.fromstring`), ldap_injection, and open_redirect. Output formats (text, JSON, SARIF) are unchanged; previously-hidden flows now surface in all three. Java/JS/Bash flows are unaffected (verified by 156-case Juliet suite + targeted non-regression test).

[3.36.0]: https://github.com/cogniumhq/cognium-dev/compare/cognium-dev-v3.35.0...cognium-dev-v3.36.0

## [3.35.0] - 2026-06-11

### Changed

- **circle-ir upgraded 3.34.0 → 3.35.0** — broadens default `code_injection` sink coverage for the Jenkins Groovy sandbox dispatch surface (#17, CVE-2023-24422). For Java projects, `cognium-dev scan` now flags taint reaching any `org.kohsuke.groovy.sandbox.SandboxInterceptor` / `GroovyInterceptor` dispatch hook (`onMethodCall`, `onStaticCall`, `onGetProperty`, `onSetProperty`, `onGetAttribute`, `onSetAttribute`, `onMethodPointer`, `onSuperCall`, `onSuperConstructor`, plus parent-class entries), `SandboxTransformer.call`, and `GroovySandbox.runInSandbox`. Prior releases only flagged `SandboxInterceptor.onNewInstance`, leaving method/static dispatch (the most common bypass shape) silently uncovered. 16 new sink entries; no CLI flags changed.

[3.35.0]: https://github.com/cogniumhq/cognium-dev/compare/cognium-dev-v3.34.0...cognium-dev-v3.35.0

## [3.34.0] - 2026-06-10

### Changed

- **circle-ir upgraded 3.33.0 → 3.34.0** — extends the `runtime_registrations` IR field with Rust trait-dispatch support (#15, Phase 3). For Rust projects, `cognium-dev scan` now records `impl Trait for Type` blocks (one `kind: 'trait_impl'` entry per method, classified as `stdlib` / `actix` / `axum` / `rocket` / `tokio` / `serde` / `unknown` based on the trait path), `inventory::submit! { … }` collector entries (`framework: 'inventory'`), and `#[linkme::distributed_slice(REGISTRY)]` / `#[distributed_slice(REGISTRY)]` attributes (`framework: 'linkme'`). Plumbing only; no new CLI findings. Phase 3 closes the runtime-registration roadmap from #15.

[3.34.0]: https://github.com/cogniumhq/cognium-dev/compare/cognium-dev-v3.33.0...cognium-dev-v3.34.0

## [3.33.0] - 2026-06-10

### Changed

- **circle-ir upgraded 3.32.0 → 3.33.0** — extends the `runtime_registrations` IR field with Python decorator support (#15, Phase 2). For Python projects, `cognium-dev scan` now records every `@decorator` on a `def`/`async def`: Flask/FastAPI routes (`@app.route`, `@router.get`, …) as `kind: 'http_route'`; `@app.before_request`/`@app.after_request` as `middleware`; `@app.errorhandler` as `event_listener`; `@pytest.fixture`, `@click.command()`, `@property`, etc. as `decorator` with framework tags (`pytest`, `click`, `stdlib`, `numba`, `celery`, `django`, `unknown`). Plumbing only; no new CLI findings. Phase 3 (Rust trait dispatch) is still pending.

[3.33.0]: https://github.com/cogniumhq/cognium-dev/compare/cognium-dev-v3.32.0...cognium-dev-v3.33.0

## [3.32.0] - 2026-06-10

### Changed

- **circle-ir upgraded 3.31.0 → 3.32.0** — adds the `runtime_registrations` IR field (#15, Phase 1). For JS/TS projects, `cognium-dev scan` now records Express-family route registrations (`app.METHOD(path, handler)`), middleware (`app.use`, `router.use`), and event listeners (`server.on`) in the per-file IR. This is plumbing for downstream consumers (e.g. cognium-ai dead-code reachability) that need handler functions treated as virtual entry roots; no new findings are emitted at the CLI layer. Phases 2 (Python decorators) and 3 (Rust trait dispatch) will follow as separate PRs.

[3.32.0]: https://github.com/cogniumhq/cognium-dev/compare/cognium-dev-v3.31.0...cognium-dev-v3.32.0

## [3.31.0] - 2026-06-09

### Changed

- **circle-ir upgraded 3.30.0 → 3.31.0** — adds NiFi Expression Language coverage (#11, CVE-2023-36542) and XWiki rendering-pipeline XSS coverage (#10, CVE-2022-24897 / CVE-2023-29201 / CVE-2023-29528 / CVE-2023-36471 / CVE-2023-37908). `cognium-dev scan` now flags `PropertyValue.evaluateAttributeExpressions(...)` as CWE-94 RCE on NiFi processors, and `XWikiRequest.getParameter/get → WikiPrinter.print*/XHTMLWikiPrinter.println/DefaultBlockRenderer.render` as CWE-79 XSS in XWiki rendering. Per-file findings, cross-file taint paths, and SARIF output all surface the new detections.

[3.31.0]: https://github.com/cogniumhq/cognium-dev/compare/cognium-dev-v3.30.0...cognium-dev-v3.31.0

## [3.30.0] - 2026-06-09

### Changed

- **circle-ir upgraded 3.29.0 → 3.30.0** — adds Apache Shiro path-traversal coverage (#8, CVE-2023-34478 / CVE-2023-46749). `cognium-dev scan` now flags the `WebUtils.getPathWithinApplication(request) → new File(baseDir, path)` shape used in Shiro-fronted applications, and re-taints values that pass through `WebUtils.decodeRequestString` after auth-time path normalization. Per-file findings, cross-file taint paths, and SARIF output all surface the new CWE-22 detections.

[3.30.0]: https://github.com/cogniumhq/cognium-dev/compare/cognium-dev-v3.29.0...cognium-dev-v3.30.0

## [3.29.0] - 2026-06-09

### Changed

- **circle-ir upgraded 3.28.0 → 3.29.0** — fixes two upstream false-negative / false-positive issues that show up in `cognium-dev scan` output:
  - **#14 Java enterprise FPs.** Threadpool dispatch sites like `executor.execute(task)` and `cachedThreadPool.execute(...)` no longer spuriously report `command_injection` / `sql_injection`. The CLI's per-file findings and the cross-file taint-path renderer both drop these on the DBeaver / Dubbo / Ruoyi / JeecgBoot / XXL-JOB corpus (298 → 0 FPs). Legitimate `Runtime.exec` and Apache Commons `DefaultExecutor.execute` detection is preserved.
  - **#12 Apache Camel mail path traversal (CVE-2018-8041).** `new File(safeDir, untrustedHeader)` now triggers a CWE-22 finding, so SARIF / JSON / text output flags the second-argument-controlled traversal the previous release missed.

[3.29.0]: https://github.com/cogniumhq/cognium-dev/compare/cognium-dev-v3.28.0...cognium-dev-v3.29.0

## [3.28.0] - 2026-06-09

### Changed

- **circle-ir upgraded 3.27.1 → 3.28.0** — fixes unbounded tree-sitter WASM heap growth across many `analyze()` calls (#16). The CLI no longer leaks WASM memory when scanning large directories (`cognium scan <dir>` runs `analyzeProject()` which calls `analyze()` once per file). On the 120-Java-project corpus the in-process baseline previously regressed by ~20pp versus subprocess-isolated runs; that gap should close with this release.

[3.28.0]: https://github.com/cogniumhq/cognium-dev/compare/cognium-dev-v3.27.1...cognium-dev-v3.28.0

## [3.27.1] - 2026-06-04

> Versions 3.26.0 and 3.27.0 were prepared locally but never published to npm; their content shipped as part of 3.27.1.

### Changed

- **circle-ir upgraded 3.25.0 → 3.27.1** — adds the `scan-secrets` security pass (Pass #90, CWE-798) detecting hardcoded credentials across all 7 supported languages. Two layers: ~16 high-confidence provider patterns (AWS `AKIA…`, GitHub `ghp_`/`gho_`/`ghs_`/`ghu_`/`ghr_`, Stripe `sk_live_`/`pk_live_`, OpenAI `sk-…`, Anthropic `sk-ant-…`, Slack `xox[baprs]-…`, Google `AIza…`, JWT, PEM private keys, npm `npm_…`) emitting `hardcoded-credential` (critical/error), and Shannon-entropy scan on base64/hex string literals with UUID/hash/placeholder/base64-JSON denylist emitting `hardcoded-credential-entropy` (high/warning). Test-file paths are skipped. Findings dedupe against the legacy Bash detection so existing users see no double-reporting.

### Notes

- Disable per project via `cognium.config.json`: `{ "disabledPasses": ["scan-secrets"] }`. Filter the entropy branch only by excluding the `hardcoded-credential-entropy` rule_id in your downstream tooling.

[3.27.1]: https://github.com/cogniumhq/cognium-dev/compare/cognium-dev-v3.25.0...cognium-dev-v3.27.1

## [3.25.0] - 2026-06-02

### Changes

- (no commits since last release)

## [3.24.0] - 2026-06-02

### Changes

- docs: pre-write 3.24.0 CHANGELOG entries

## [3.23.5] - 2026-05-30

### Changes

- docs: pre-write 3.23.5 CHANGELOG entries

## [3.24.0] - 2026-05-30

### Changed

- **circle-ir upgraded 3.23.5 → 3.24.0** — TypeScript files now parse with the real tree-sitter-typescript grammar instead of falling back to the JavaScript grammar (closes #5). TS-only constructs in parameter positions — inline object types, optional params, type annotations — no longer cause functions to silently disappear from the IR. Parameter type information is now preserved in the IR for TS code (`ParameterInfo.type`) where it was previously always `null`.

### Notes

- **Behavior change for users scanning TypeScript code:** scans may surface additional findings on `.ts` files compared to 3.23.x, because regions that the JS grammar had silently turned into ERROR nodes (and therefore the analysis pipeline could not see) are now visible. This is a correctness improvement, not a regression.
- **`.tsx` files are still affected by the original limitation.** Full TSX/JSX support is tracked as a follow-up; this release ships pure-TS only.
- No CLI surface, output-format, or flag changes. All existing JS/Java/Python/Go/Rust/Bash/HTML behavior is identical to 3.23.5.

[3.24.0]: https://github.com/cogniumhq/cognium-dev/compare/cognium-dev-v3.23.5...cognium-dev-v3.24.0

## [3.23.5] - 2026-05-30

### Changed

- **circle-ir upgraded 3.23.4 → 3.23.5** — `yaml.safe_load` is no longer reported as a CWE-502 deserialization sink, and `yaml.unsafe_load` / `yaml.full_load` are now recognized. Net effect for Python scans: prior false positives on the safe API disappear; the genuinely-unsafe variants are now flagged. Verified on OWASP BenchmarkPython: deserialization FP **24 → 7**, overall FPR **14.8% → 12.6%**, F1 **78.6% → 80.0%**.

### Notes

- This release closes the source-side of Issue #4 (Python over-flagging) and the corresponding direct-to-main review request in Issue #6. The remaining Python FPs (12.6%, target ≤2%) span codeinj / xpathi / pathtraver / redirect / xxe / xss / ldapi / trustbound / cmdi categories — these are tracked as a follow-up.

[3.23.5]: https://github.com/cogniumhq/cognium-dev/compare/cognium-dev-v3.23.4...cognium-dev-v3.23.5

## [3.23.4] - 2026-05-30

### Changed

- **circle-ir upgraded 3.23.3 → 3.23.4** — documentation-only bump (`PUBLISHING.md` rewritten as a pointer to root `release.sh`; `TODO.md` refreshed). No engine, taint-config, or pass-pipeline changes — CLI scan/metrics behavior is identical to 3.23.3.

### Documentation

- **GitHub Action `action.yml` rebranded** — `name`, `description`, `npm install -g` target, CLI binary invocation, and SARIF category all switched from `cognium` to `cognium-dev`. Marketplace listing `cognium-dev/scan@v1` is still pending; current consumable path is `cogniumhq/cognium-dev/packages/cli@cognium-dev-vX.Y.Z`.
- **`RELEASE.md` rewritten** as a thin pointer to the monorepo root `release.sh`. Dropped stale Homebrew, per-platform binary, and `v*`-tag-triggered workflow content.
- **README benchmark table** now split by language and qualified — adds OWASP BenchmarkPython row noting 81.2% TPR / 14.8% FPR on 3.23.3 (tracked as Issue #4, target 3.23.4).
- **`.gitignore`** — `.claude/` (Claude Code per-user skill configs) now ignored to prevent accidental commits.

### Known issues

- **Python over-flagging** (Issue #4) — 14.8% FPR on OWASP BenchmarkPython carries over to this release. Root cause is safe-variant over-matching in `configs/sinks/deserialization.yaml` and friends (e.g. `yaml.safe_load` flagged as CWE-502). A dedicated YAML sink-audit patch is planned for the next release.

[3.23.4]: https://github.com/cogniumhq/cognium-dev/compare/cognium-dev-v3.23.3...cognium-dev-v3.23.4

## [3.23.3] - 2026-05-28

### Changed

- **circle-ir upgraded 3.23.2 → 3.23.3** — adds Jenkins `@DataBoundConstructor` taint-source matcher: every parameter of a constructor annotated with `@DataBoundConstructor` is now reported as a high-confidence `http_param` source. Closes the source-side gap of cognium-dev#1 (Jenkins CVE-2022-25175). No CLI behavior change.

[3.23.3]: https://github.com/cogniumhq/cognium-dev/compare/cognium-dev-v3.23.2...cognium-dev-v3.23.3

## [3.23.2] - 2026-05-28

### Changed

- **circle-ir upgraded 3.23.1 → 3.23.2** — adds Jenkins `SCMFileSystem.child(String)` path-traversal sink (CWE-22), closing the sink side of CWE-Bench-Java miss for `workflow-multibranch-plugin` CVE-2022-25175. No CLI behavior change.

[3.23.2]: https://github.com/cogniumhq/cognium-dev/compare/cognium-dev-v3.23.1...cognium-dev-v3.23.2

## [3.23.1] - 2026-05-28

### Fixed

- **circle-ir upgraded 3.23.0 → 3.23.1** — removes 20 misclassified sink entries from `sql.yaml`, `path.yaml`, and `code_injection.yaml` that had wrong `type` / `cwe` values. Canonical entries remain in the correct sink files. Improves CWE-mapping accuracy in findings with no loss of detection coverage. Closes cognium-dev#3.

[3.23.1]: https://github.com/cogniumhq/cognium-dev/compare/cognium-dev-v3.23.0...cognium-dev-v3.23.1

## [3.23.0] - 2026-05-28

### Changed

- **Version aligned with `circle-ir`** — jumped from `1.8.3` to `3.23.0` so the CLI version always matches the underlying SAST engine. Going forward, both packages share a synchronized version stream.
- **circle-ir upgraded 3.22.3 → 3.23.0** — adds MyBatis ORM SQL injection sinks (12 mapper method patterns: `insert`, `update`, `select*`, `delete*`); raises Node engine to `>=20.19.0`; documents browser-safe dynamic import pattern.
- **Pinned `circle-ir` dependency** from `*` to `^3.23.0` for reproducible npm installs.
- **Node engine** raised to `>=20.19.0` (was `>=18.0.0`) — aligns with the underlying `circle-ir` library and the toolchain we test against.

[3.23.0]: https://github.com/cogniumhq/cognium-dev/compare/cognium-dev-v1.8.3...cognium-dev-v3.23.0

## [1.6.5] - 2026-04-15

### Fixed

- **circle-ir upgraded 3.18.4 → 3.18.5** — fixes runtime matching for cssText/textContent property sinks and Rust `Response::builder().header()` builder pattern

[1.6.5]: https://github.com/cogniumhq/cognium/compare/v1.6.4...v1.6.5

## [1.6.4] - 2026-04-15

### Changed

- **circle-ir upgraded 3.18.3 → 3.18.4** — adds style.textContent sink, JSON.parse() sanitizer, Rust Redirect::see_other/to/temporary/permanent sinks, warp::reply::html() variant; fixes invalid css_injection SinkType

[1.6.4]: https://github.com/cogniumhq/cognium/compare/v1.6.3...v1.6.4

## [1.6.3] - 2026-04-15

### Fixed

- **circle-ir upgraded 3.18.2 → 3.18.3** — fixes property-based taint source matching (location.hash, event.data, document.referrer now correctly detected); fixes invalid SourceType values in JS configs

[1.6.3]: https://github.com/cogniumhq/cognium/compare/v1.6.2...v1.6.3

## [1.6.2] - 2026-04-15

### Changed

- **circle-ir upgraded 3.18.1 → 3.18.2** — adds localStorage/sessionStorage sources, CSS style property sinks, Axum Html + HeaderValue sinks, Rust html_escape/ammonia sanitizers, Java ESAPI Encoder + Jsoup.clean sanitizers

[1.6.2]: https://github.com/cogniumhq/cognium/compare/v1.6.1...v1.6.2

## [1.6.1] - 2026-04-15

### Fixed

- **circle-ir upgraded 3.18.0 → 3.18.1** — setAttribute only flags dangerous attributes (on*, style, srcdoc); Bash literal detection eliminates hardcoded URL FPs in curl/wget

[1.6.1]: https://github.com/cogniumhq/cognium/compare/v1.6.0...v1.6.1

## [1.6.0] - 2026-04-15

### Changed

- **circle-ir upgraded 3.17.3 → 3.18.0** — adds taint sources/sinks/sanitizers from benchmark report: JS (jQuery XSS, postMessage, document.referrer, JSON.parse/URL sanitizers), Java (CORS CWE-942, Guava Escaper), Rust (stdin, Axum Body, Warp html, redirect sinks), Bash (curl/wget supply-chain sources)

[1.6.0]: https://github.com/cogniumhq/cognium/compare/v1.5.5...v1.6.0

## [1.5.5] - 2026-04-14

### Changed

- **circle-ir upgraded 3.17.2 → 3.17.3** — exports `package.json` subpath so `createRequire` resolution works under strict Node.js module resolution

[1.5.5]: https://github.com/cogniumhq/cognium/compare/v1.5.4...v1.5.5

## [1.5.4] - 2026-04-14

### Fixed

- **WASM path resolution when installed via npm** (fixes #11): Replaced `import.meta.url` relative path with `createRequire` to locate circle-ir's `dist/wasm/` directory. The old approach broke when bun bundled the code because `import.meta.url` pointed to cognium's `dist/cli.js` rather than circle-ir's actual location, and npm hoisting placed circle-ir at a different `node_modules` level.

### Changed

- **circle-ir upgraded 3.17.1 → 3.17.2** — adds `dist/wasm/` to WASM auto-detection fallback chain

[1.5.4]: https://github.com/cogniumhq/cognium/compare/v1.5.3...v1.5.4

## [1.5.3] - 2026-04-14

### Changed

- **circle-ir upgraded 3.17.1 → 3.17.2** — fixes WASM auto-detection in nested node_modules (#11)

[1.5.3]: https://github.com/cogniumhq/cognium/compare/v1.5.2...v1.5.3

## [1.5.2] - 2026-04-14

### Fixed

- **weak_hash CWE mapping** (fixes #13): Changed `weak_hash` sink type from CWE-327 to CWE-328 (Use of Weak Hash). CWE-327 is for broken cryptographic algorithms (DES, RC4), while CWE-328 is specifically for weak hash functions (MD5, SHA-1). This fixes OWASP Benchmark scoring discrepancies when using strict CWE matching.

[1.5.2]: https://github.com/cogniumhq/cognium/compare/v1.5.1...v1.5.2

## [1.5.1] - 2026-04-14

### Changed

- **circle-ir upgraded 3.17.0 → 3.17.1** — documentation updates for HTML language support
- Added `html` to CLI `--language` help text for scan and metrics commands
- Added `tree-sitter-html.wasm` to WASM language paths
- Updated README, action.yml with HTML in supported languages list

[1.5.1]: https://github.com/cogniumhq/cognium/compare/v1.5.0...v1.5.1

## [1.5.0] - 2026-04-13

### Added

- **HTML file scanning** — `cognium scan` now picks up `.html` and `.htm` files
  and analyzes them via circle-ir's new web extraction preprocessor:
  - Inline `<script>` blocks analyzed as JavaScript with correct line mapping
  - 8 HTML attribute-level security checks (missing noopener, javascript: URIs,
    missing sandbox/SRI, mixed content, autocomplete on passwords, etc.)

### Changed

- **circle-ir upgraded 3.16.8 → 3.17.0** — adds HTML language support

[1.5.0]: https://github.com/cogniumhq/cognium/compare/v1.4.6...v1.5.0

## [1.4.6] - 2026-04-08

### Changed

- **circle-ir upgraded 3.16.7 -> 3.16.8** — dependency refresh release,
  no source or behavior changes (web-tree-sitter, esbuild, vitest, @types/node
  patch/minor bumps).
- **Dev dependencies refreshed**: `@types/node` 25.5.0 → 25.5.2.

[1.4.6]: https://github.com/cogniumhq/cognium/compare/v1.4.5...v1.4.6

## [1.4.5] - 2026-04-07

### Changed

- **circle-ir upgraded 3.16.5 -> 3.16.7** — n-plus-one false positive fix:
  - `n-plus-one` no longer flags `Map.get()` / `Map.has()` calls on in-memory
    collections (e.g. `rpoIndex.get()` in graph algorithms). Added receiver
    exclusions for `*Index`, `*Map`, `*Lookup`, `*Dict`, `*By*` suffixes and
    bare-name collections like `idom`, `seen`, `visited`, `memo`, `cache`,
    `registry`.

[1.4.5]: https://github.com/cogniumhq/cognium/compare/v1.4.4...v1.4.5

## [1.4.3] - 2026-04-05

### Added

- **125-test suite** — 94 unit tests (formatters, args parsing, config loading, scan/metrics
  command logic) + 31 e2e tests (CLI subprocess via `Bun.spawn` covering text/json/sarif output,
  exit codes, severity/category/CWE filtering, directory mode, metrics, config integration)
- **`npm run dogfood`** — scans cognium's own `src/` directory with the project config; exits
  non-zero on findings, suitable for CI gating

### Changed

- **circle-ir upgraded 3.16.4 -> 3.16.5** — false positive fixes in 4 analysis passes:
  - `naming-convention`: skip synthetic names (`<module>`, `<anonymous>`)
  - `redundant-loop-computation`: don't flag `.length` in JS/TS (O(1) property access)
  - `unhandled-exception`: source-level try/catch detection fallback when CFG builder
    misses exception edges
  - `unbounded-collection`: skip bounded loops (`for...of`, `for...in`, `.forEach()`)
- **Re-enabled 4 passes** in `cognium.config.json` that were previously disabled due to
  false positives now fixed in circle-ir 3.16.5: `naming-convention`,
  `redundant-loop-computation`, `unhandled-exception`, `unbounded-collection`
- **Release script** now gracefully skips Homebrew formula update when `Formula/cognium.rb`
  is not present

[1.4.3]: https://github.com/cogniumhq/cognium/compare/v1.4.2...v1.4.3

## [1.4.0] - 2026-03-29

### Changed

- **circle-ir upgraded 3.14.0 → 3.15.0** — improved accuracy for three high-impact passes:
  - **`null-deref`** — now recognizes Java assertion guards (`assert x != null`), `Objects.requireNonNull()`, Guava `Preconditions.checkNotNull()`, Spring `Assert.notNull()`, and JUnit/TestNG `assertNotNull()` — reducing false positives when developers use assertion-based or utility-method null checks
  - **`n-plus-one`** — expanded medium-confidence receiver detection with suffix matching (`*Repository`, `*Repo`, `*Dao`, `*Service`, `*Client`, `*Store`, `*Cache`, `*Gateway`, `*Mapper`, etc.) — catches `userRepository.find()` and similar custom repository patterns that were previously missed
  - **`sink-filter` (XSS)** — added sanitizer detection (DOMPurify, sanitizeHtml, escapeHtml, validator.escape, Angular bypassSecurityTrust), string literal suppression (`.innerHTML = "static"` no longer flagged), and constant propagation integration — reducing false positives on safe DOM assignments

### Release notes

Version 1.4.0 brings improved pass accuracy from circle-ir 3.15.0, reducing both false positives and false negatives across null-deref, N+1 query, and XSS detection.

[1.4.0]: https://github.com/cogniumhq/cognium/compare/v1.3.2...v1.4.0

## [1.3.2] - 2026-03-28

### Added

- **6 new analysis passes** via circle-ir 3.13.0 — all surface findings during `cognium scan`:
  - **`blocking-main-thread`** (CWE-1050, warning) — synchronous crypto/hashing operations
    (`pbkdf2Sync`, `scryptSync`, `generateKeyPairSync`) and `*Sync` I/O calls inside HTTP request
    handlers (NestJS decorators, Express `(req, res)`, handler method names); JS/TS only
  - **`excessive-allocation`** (CWE-770, warning) — collection or object allocation inside loop
    bodies (`new Map()`, `new ArrayList<>()`, `list()`, `Vec::new()`); all languages except Bash
  - **`missing-stream`** (performance, note) — whole-file reads without streaming:
    `readFileSync`/`response.text()` (JS/TS), `Files.readAllBytes`/`BufferedReader` (Java),
    `f.read()` (Python); skips methods already using `.pipe()`/`createReadStream`/`for await`
  - **`god-class`** (CWE-1060, warning) — class exceeding 2 of 3 CK metric thresholds:
    WMC > 47, LCOM2 > 0.8, CBO > 14; Java/TS/Python
  - **`naming-convention`** (maintainability, note) — PascalCase classes, camelCase methods,
    UPPER_SNAKE_CASE constants (Java/TS), snake_case methods (Python/Bash/Rust); capped at 20
    findings per file

### Changed

- **circle-ir upgraded 3.12.0 → 3.14.0**

- **`missing-guard-dom` removed from the default scan pipeline** — this pass (added in v1.3.0)
  produced high-severity false positives on any Java codebase using framework-level authorization
  (Spring Security annotations, filter chains, servlet filters). Those guards are not visible as
  intra-method call nodes in the CFG, so every sensitive operation was reported as unguarded
  regardless of actual protection. The underlying analysis is being re-implemented in
  circle-ir-ai with LLM-identified auth guards. `cognium scan` output is unaffected for
  codebases not using that pass; users who were acting on `missing-guard-dom` findings should
  treat prior results with caution.

- **`feature-envy` removed from the default scan pipeline** — the call-count heuristic fired on
  legitimate delegation patterns (facades, controllers, service orchestrators). Requires design
  intent reasoning to distinguish from genuine feature envy; reserved for circle-ir-ai.

- **`serial-await` fix hint is now advisory** — the suggestion no longer prescribes
  `Promise.all()` directly; it reads "verify ordering requirements before parallelising" to
  prevent incorrect refactors where the operations have semantic ordering constraints.

[1.3.2]: https://github.com/cogniumhq/cognium/compare/v1.3.1...v1.3.2

## [1.3.1] - 2026-03-28

### Changed

- **circle-ir upgraded 3.11.0 → 3.12.0** — internal improvements to Java receiver-type
  resolution and test coverage:
  - `JavaPlugin.getReceiverType()` now resolves identifier receivers by walking the parse tree
    once and caching the result (`WeakMap<Tree, Map<string, string>>`). Generic types are stripped
    (`List<String>` → `List`). This improves polymorphic sink matching for Java code that
    declares a variable with a concrete type and later calls methods on it (e.g.
    `PreparedStatement ps = …; ps.executeQuery(q)`).
  - No API changes; all existing cognium commands and output formats are unaffected.

[1.3.1]: https://github.com/cogniumhq/cognium/compare/v1.3.0...v1.3.1

## [1.3.0] - 2026-03-28

### Added

- **Phase 4 analysis passes** via circle-ir 3.11.0 — four new passes now surface findings during
  `cognium scan`:
  - **`missing-guard-dom`** (CWE-285, error) — sensitive operations (delete, drop, executeUpdate,
    grantRole, etc.) not dominated by an authentication/authorization check on all CFG paths (Java)
  - **`cleanup-verify`** (CWE-772, warning) — resource cleanup does not post-dominate acquisition;
    resource is left open on at least one CFG path (Java, Python, JS/TS)
  - **`missing-override`** (warning) — method matches a parent class signature without `@Override`
    annotation; typos in method names go undetected at compile time (Java)
  - **`unused-interface-method`** (note) — interface method never called in this file; potential
    dead API surface (Java, TypeScript)
- **Rich help text for 15 additional passes** — `formatResults` now displays descriptions and
  fix hints for all passes introduced since v1.2.3:
  `infinite-loop`, `double-close`, `use-after-close`, `unhandled-exception`, `broad-catch`,
  `swallowed-exception`, `redundant-loop-computation`, `unbounded-collection`, `serial-await`,
  `react-inline-jsx`, `deep-inheritance`, `missing-guard-dom`, `cleanup-verify`,
  `missing-override`, `unused-interface-method`
- **TypeHierarchy wired into taint matching** (circle-ir 3.11.0) — `PreparedStatement.executeQuery()`
  now correctly matches `Statement`-level sink configs; reduces false negatives in polymorphic
  call chains

### Changed

- **circle-ir upgraded 3.9.8 → 3.11.0** — picks up all reliability, performance, and architecture
  passes from v3.9.9 through v3.11.0, plus OWASP command injection fixes from v3.9.10/v3.10.0
- **TypeScript upgraded 5.7 → 6.0.2** — uses latest type-checker; all strict checks remain clean
- **`@types/node` upgraded 22 → 25**, **`bun-types` upgraded 1.2 → 1.3**

[1.3.0]: https://github.com/cogniumhq/cognium/compare/v1.2.3...v1.3.0

## [1.2.3] - 2026-03-26

### Added

- **`cognium metrics <path>` command** — new subcommand that reports software quality metrics for
  files or directories. Supports all languages supported by `scan`. Metrics include cyclomatic
  complexity, Halstead suite, WMC, LOC/NLOC, comment density, CBO, RFC, DIT, NOC, LCOM, doc
  coverage, and four composite scores (maintainability index, code quality index, bug hotspot
  score, refactoring ROI).
  - `--format text|json` — human-readable grouped output (default) or machine-readable JSON
  - `--category <cats>` — filter to specific metric categories (`complexity`, `size`, `coupling`,
    `inheritance`, `cohesion`, `documentation`, `duplication`); comma-separated
  - `--language <lang>` — analyze only files for the given language
  - `--exclude-tests` — skip test files and directories
  - `-o, --output <file>` — write results to a file instead of stdout
  - `-q, --quiet` — suppress per-file progress output
- **Updated help text** (`cognium --help`) — METRICS section added with all options and examples

[1.2.3]: https://github.com/cogniumhq/cognium/compare/v1.2.2...v1.2.3

## [1.2.2] - 2026-03-26

### Fixed

- **`--language` filter now correctly filters files by extension** — previously `--language typescript`
  collected all supported file types (Java, Python, etc.) because the language flag was used as a
  hint rather than a filter. Now only files matching the requested language extension are collected.
- **Standalone binary detection simplified** — removed the `|| !import.meta.url.includes('node_modules')`
  condition from `isStandalone` that could incorrectly activate standalone WASM search when running
  `node dist/cli.js` in environments where the path doesn't include `node_modules`.
- **Spinner no longer emits control characters in CI** — spinner is now disabled when stdout is not a
  TTY (piped output, CI environments), preventing garbled escape sequences in logs.
- **Per-file progress in spinner** — spinner now shows the current file being scanned and a
  `(N/total)` counter, giving better feedback on large codebases.
- **Async file I/O in file collection** — `collectFiles()` now uses non-blocking `fs/promises`
  (`stat`, `readdir`) instead of synchronous `statSync`/`readdirSync`.

[1.2.2]: https://github.com/cogniumhq/cognium/compare/v1.2.1...v1.2.2

## [1.2.1] - 2026-03-26

### Fixed

- **Zero false positives on TypeScript/library code** — circle-ir upgraded to 3.9.7, which
  eliminates all remaining false positives when scanning TypeScript projects:
  1,542 cross-file `sql_injection`, 8 cross-file `log_injection`, and 4 `external_taint_escape`.
  Root causes: a `matchesSourcePattern` bug that allowed bare `get()` calls to match all
  class-qualified source patterns (Map/HashMap/Properties/Request), and `interprocedural_param`
  sources leaking into cross-file and Scenario-B analyses where they don't belong.
  See [circle-ir CHANGELOG](https://github.com/cogniumhq/circle-ir/blob/main/CHANGELOG.md) for details.

[1.2.1]: https://github.com/cogniumhq/cognium/compare/v1.2.0...v1.2.1

## [1.2.0] - 2026-03-26

### Added

- **`--category` filter** — filter findings by ISO 25010 category. Valid values (comma-separated): `security`, `reliability`, `performance`, `maintainability`, `architecture`. Examples: `--category security` (security findings only), `--category reliability,performance` (both categories). Cross-file taint paths (always `security`) are automatically excluded when `security` is not in the requested categories.

- **Category tags in text output** — non-security findings now show their category in brackets (e.g. `[maintainability]`, `[reliability]`) next to the finding type, making it easy to distinguish code quality issues from security vulnerabilities at a glance.

- **Category-aware summary** — the end-of-scan summary now reports security and code quality findings separately:
  - `Found N security finding(s) in M file(s)` (red)
  - `Found/Also found N code quality finding(s) in M file(s)` (yellow)

### Changed

- **Exit code semantics** — the CLI now exits with code `1` only when security findings are present, and exits `0` for quality-only scans. This allows CI pipelines to gate on security vulnerabilities without being blocked by documentation or style findings.

- **circle-ir upgraded** from 3.9.5 → 3.9.6, which eliminates false positives in `variable-shadowing`, `leaked-global`, and `external_taint_escape` passes (see [circle-ir CHANGELOG](https://github.com/cogniumhq/circle-ir/blob/main/CHANGELOG.md) for details).

[1.2.0]: https://github.com/cogniumhq/cognium/compare/v1.1.0...v1.2.0

## [1.1.0] - 2026-03-25

### Added

- **17 new SAST detection passes** (via circle-ir 3.9.0–3.9.4):
  - **Reliability**: `null-deref` (CWE-476), `resource-leak` (CWE-772),
    `unchecked-return` (CWE-252), `dead-code` (CWE-561),
    `variable-shadowing` (CWE-1109), `leaked-global` (CWE-1109),
    `unused-variable` (CWE-561)
  - **Performance**: `missing-await` (CWE-252), `n-plus-one` (CWE-1049),
    `sync-io-async` (CWE-1050), `string-concat-loop` (CWE-1046)
  - **Architecture**: `circular-dependency` (CWE-1047), `orphan-module`,
    `dependency-fan-out`, `stale-doc-ref`
  - **Maintainability**: `missing-public-doc`, `todo-in-prod`
- **Software metrics engine** (via circle-ir 3.9.5): every scan now populates
  `ir.metrics` with 24 quality metrics — cyclomatic complexity (v(G)/WMC),
  Halstead suite, size (LOC/NLOC), CK coupling (CBO/RFC), inheritance (DIT/NOC),
  cohesion (LCOM), doc_coverage, and four composite scores
  (maintainability_index, code_quality_index, bug_hotspot_score, refactoring_roi).

### Changed

- **circle-ir upgraded** from 3.8.x → 3.9.5

[1.1.0]: https://github.com/cogniumhq/cognium/compare/v1.0.9...v1.1.0

## [1.0.9] - 2026-03-17

### Fixed

- **WASM Path Resolution**: Enhanced standalone binary to search for WASM files in multiple locations:
  - Next to the binary executable
  - Current working directory
  - Parent directory of binary
- **Better Error Messages**: Added detailed error message when WASM files cannot be found, showing all searched locations
- Fixes "ENOENT: no such file or directory, open 'wasm/tree-sitter-*.wasm'" errors when running binary from different directories

### Changed

- Version output now shows "Powered by Cognium Labs" instead of "Powered by circle-ir"

[1.0.9]: https://github.com/cogniumhq/cognium/compare/v1.0.8...v1.0.9

## [1.0.8] - 2026-03-17

### Added

- **Bash Support**: Added support for scanning Bash scripts (.sh, .bash files)
- **GitHub Actions Workflow**: Automated binary builds for macOS (arm64/x64) and Linux (x64) on release
- All WASM language parsers now included: bash, java, javascript, python, rust

### Changed

- Updated help text to include bash in supported languages

[1.0.8]: https://github.com/cogniumhq/cognium/compare/v1.0.7...v1.0.8

## [1.0.7] - 2026-03-17

### Fixed

- **WASM Path Resolution**: Fixed standalone binary WASM file loading by using `process.execPath` instead of `import.meta.url` to locate the binary directory
- Resolves "ENOENT: no such file or directory, open 'wasm/tree-sitter-*.wasm'" errors

[1.0.7]: https://github.com/cogniumhq/cognium/compare/v1.0.6...v1.0.7

## [1.0.6] - 2026-03-17

### Added

- **CWE Exclusion**: New `--exclude-cwe` option to filter out specific CWE types
  - Supports single CWE: `--exclude-cwe CWE-330`
  - Supports multiple CWEs: `--exclude-cwe CWE-330,CWE-327,CWE-20`
  - Can be combined with `--severity` filtering

### Changed

- Updated help text with `--exclude-cwe` examples

[1.0.6]: https://github.com/cogniumhq/cognium/compare/v1.0.5...v1.0.6

## [1.0.5] - 2026-02-18

### Changes

- circle-ir upgrade + --ai removal

[1.0.5]: https://github.com/cogniumhq/cognium/compare/v1.0.4...v1.0.5

## [1.0.4] - 2026-02-17

### Changes

- Patched
  * upgrade circle-ir to latest

[1.0.4]: https://github.com/cogniumhq/cognium/compare/v1.0.3...v1.0.4

## [1.0.0] - 2025-02-11

### Added

- **Initial Release**: AI-powered static analysis CLI
- **Multi-language Support**: Java, JavaScript, TypeScript, Python, Rust
- **Vulnerability Detection**: SQL Injection, XSS, Command Injection, Path Traversal, and more
- **Output Formats**: Text, JSON, SARIF for CI/CD integration
- **Configuration**: Project-level `cognium.config.json` support
- **Parallel Analysis**: Multi-threaded scanning for large codebases
- **Severity Filtering**: Filter results by severity level

### Technical

- Built with Bun for fast startup and standalone binary support
- Powered by circle-ir for accurate taint analysis
- SARIF output for GitHub/GitLab integration

[1.0.0]: https://github.com/cogniumhq/cognium/releases/tag/v1.0.0
