# Changelog

## [Unreleased]

### Fixed
- `runRemedyClass` refuses a `pathSet` whose entries were changed after it was computed: one dropped, doubled or rewritten with its digest kept. Such a set gave `sinks: 0` or counted a sink twice. The paths are now always taken from the pair itself, and a `pathSet` has to equal them (#2008).
- `runRemedyClass` refuses a `pathSet` that was computed from other files than the pair it is given. Such a result joined to nothing and the answer was `sinks: 0`, which reads as "no sink closed". The error names both digests; run `path-set-diff` on the pair again (#1804).

## [0.1.1] - 2026-12-07

### Changed
- No behavior change. Published through the tag-based release workflow with npm provenance (`publishConfig.provenance`), and internal references were removed from comments and docs (#1548, #1554).

## [0.1.0] - 2026-10-30

### Added
- First version. `capabilities()` returns `path-set-diff`, `remedy-class` and `dependency-calls`.
- Capability `dependency-calls`: `runDependencyCalls(root, { jar? }, { artifact, language: 'java', jarPath?, mavenRepo? })` over one tree. One anchor per call into the Maven artifact, `covered` or `uncovered` with the tests that reach it, and a `site` anchor with the counts, the packages and their source (`jar` + digest, or `table`), and the unattributed sites — what the Loop's #89 evidence card lists. Finds the jar in the local Maven repository for a versioned coordinate. Needs circle-ir 4.18.0 (`dependencyCalls({ artifact })` and `unattributedSites`).
- `runRemedyClass(…, { outputContext: true })` passes circle-ir's opt-in output context through, and the `site` anchor records that it was asked for. Off by default.
- Java trees: server-side views (`.html`, `.htm`, `.jsp`, `.jspx`, `.tag`, `.tagx`) are read beside the code. Their template facts go to `path-set-diff` and `remedy-class`, so a fix made in a view is observed and matched against template rows. View files linked to a path count in its input digest. The HTML grammar is registered at init.
- `runPathSetDiff(root, views, params)` and `runRemedyClass(root, views, params)` over a pin pair `{ before, after }`.
- `readTree()`, `DRIVER`, `SCHEMA_VERSION` `0.1`.
- Each version is analysed with circle-ir, with branch facts and (for TypeScript and JavaScript) stable ids derived per file. Results are keyed per path or per closed sink, with input digests over the files read and an environment digest.
