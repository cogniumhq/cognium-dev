# Changelog

All notable changes to `@cognium/project-profile-detect` are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.1.3] - 2026-12-07

### Fixed — each Maven module's shape follows its own `<packaging>`
- **A child module no longer takes its parent's build type.** An aggregator parent that lists `maven-plugin-plugin` under `<pluginManagement>` made every child, a plain `jar` included, resolve to `plugin`, and the parent itself too. Now `<packaging>` decides first, per module: `pom` → no shape (an aggregator builds no code; its loose files are `unknown`), `maven-plugin` → `plugin`, `war` / `ear` → `server`, `jar` (also the default when `<packaging>` is absent) → the other signals. `<pluginManagement>` and profile builds apply no plugin, and the per-module tags `war`, `ear`, `maven-plugin` and `application` are not inherited from a parent (`spring-boot` and distribution URLs still are). Coordinates and packaging are read from the project's own elements, not from a dependency, plugin or property, and a missing `groupId` / `version` comes from `<parent>`. A tag name must end where the element's name ends, so a property such as `<build.number>` or `<parent.version>` is not read as `<build>` or `<parent>`. On OWASP BenchmarkUtils (`library/` jar, `plugin/` maven-plugin): `plugin/dev` ×3 → parent `unknown`, library `unknown`, plugin `plugin/dev`.

## [1.1.2] — 2026-09-24

### Performance — module lookup no longer scans every module per file (#304)
- `detectProjectProfiles` resolved each file's owning module by checking
  **every** module (`ownerOf`, O(files × modules)). On a many-module Maven repo
  (1,971 modules, about 26k files) that was about 50M comparisons and 68% of
  detection time. A root → module index is now built once and each file walks its
  ancestors (O(files × depth)). The result is byte-identical; about 17.7s → 4.9s
  on that repo. `ownerOf` is still exported.

## [1.1.1] — 2026-09-10

### Fixed — deterministic Maven parent inheritance (#290)
- **`mergeMavenInheritance` output no longer depends on filesystem discovery order.** `walkParents` read the live `parent.signals` arrays that the same merge loop mutates, so a module processed early absorbed its ancestors' values and wrote them into its own signals; a module processed later walked into it and inherited those too. Two consequences: `MAX_DEPTH` bounded nothing, and the same project could produce different `distributionUrls` on different runs or machines. Each module's own signals are now snapshotted before merging and the walk reads that snapshot, which makes the depth cap a true horizon and the result order-independent. This is the behaviour the existing `depth cap` test and the `MAX_DEPTH` documentation already asserted.

## [1.1.0] — 2026-06-24

### Added — Maven parent-pom inheritance (#192)
- **`mergeMavenInheritance`** — new second-pass that walks the `<parent><relativePath>` chain for each Maven module and merges inherited `<distributionManagement>` URLs and `<build><plugins>` entries into the child's signals.
- **`MavenParentRef`** type on `BuildModule.parentRef` exposing the parsed `<parent>` block (`groupId`, `artifactId`, `version`, `relativePath`, `emptyRelativePath`).
- Chain walk is bounded: depth cap 6, cycle detection, scan-root boundary enforced (never reads filesystem above `scanRoot` — Pillar I sandbox preserved).
- Empty `<relativePath/>` (Maven's "do not walk workspace" signal) stops the chain.

### Added — Modern publish-plugin recognition (#192)
- `parseMavenPom` now recognises two publish-plugins whose mere presence
  implies public-registry publication, even when no
  `<distributionManagement>` block is declared:
  - `central-publishing-maven-plugin` → synthesises `https://central.sonatype.com/`
  - `nexus-staging-maven-plugin` → synthesises `https://oss.sonatype.org/`
- Both URLs hit `PUBLIC_REGISTRY_HOSTS`, so `isPubliclyPublished` fires and
  the inheritance pass propagates the synthetic URL through the parent chain
  to children that declare neither plugin nor block directly (the langchain4j
  shape: parent carries the publish plugin, children inherit via
  `<parent><relativePath>`).

### Added — Implicit Maven library shape (#192)
- `resolveShape` gains a new branch (5b): a module that is publicly published (per `PUBLIC_REGISTRY_HOSTS` allowlist) but carries no application/server/plugin signals now resolves to `library`. Covers Maven libraries (e.g. langchain4j) that don't declare an explicit `java-library` plugin (Gradle-only), JPMS `module-info.java`, or `META-INF/services` SPI directory.
- Reason chain includes `"public-registry distribution"` and `"no application/server/plugin signals → implicit library"` for `--profile-explain` traceability.

### Why both together
Either fix alone is a no-op against parent-pom-driven Maven repos: inheritance without implicit-library still hits `libSignals.length === 0`, and implicit-library without inheritance still sees `distributionUrls: []` on the child.

### Notes
- No `circle-ir` change. ADR-008 contract unchanged.
- Pillar I-safe: no LLM identifiers introduced.

## [1.0.0] — 2026-06-24

### Added
- Initial release. Extracted from `cognium-dev` CLI 3.106.0 (#169) as a standalone workspace package so that downstream consumers (notably `cognium-ai`) can share the same detection logic without copy-paste drift.
- `detectProjectProfiles(scanRoot, opts)` — walks Maven (`pom.xml`) + Gradle (`build.gradle`, `build.gradle.kts`) build files under `scanRoot`, parses module metadata, and produces a per-file `Map<absolutePath, ProjectProfile>`.
- Re-exports `ProjectProfile`, `ProjectShape`, `ProjectEnv` from `circle-ir` (peer dependency).
- Three-tier resolution: glob overrides > forced profile > owner-module-driven detection > unknown.
- Hybrid Approach C library gate: `java-library` plugin only resolves to `library` when paired with a public-registry distribution URL (`PUBLIC_REGISTRY_HOSTS` allowlist).
- Path-based environment axis evaluated per file (production / dev / sample / benchmark / test).

### Notes
- Pillar I-safe: no LLM identifiers anywhere in source or tests.
- Node-only (uses `fs/promises`, `path`). Not browser-compatible by design — caller-side filesystem walk.
