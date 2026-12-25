# bench — navigation and resolution benchmarks

Scripts that produce the resolver's published numbers. Not part of any
published package. Run from the repo root after `npm run build:all`
(`build` alone omits `dist/wasm/`, so the parsers are missing):

    export CIRCLE_IR=$PWD/packages/circle-ir/dist/index.js

    node bench/probe.mjs <repo>              # timings, and the resolve-all tier counts
    node bench/h2h.mjs <repo>                # ripgrep vs findCallers, head to head
    node bench/honest.mjs <repo>             # findCallers split by tier + re-parse timing
    node bench/nav.mjs <repo>                # the navigation index: per-tier answers,
                                             #   unresolved reasons, and a whole-repo census
    node bench/unresolved-audit.mjs <repo>   # the call sites resolveCall does not answer,
                                             #   sampled with a recorded seed
    node bench/unresolved-classify.mjs <repo> <audit.json>
                                             # each sampled site with the evidence needed
                                             #   to classify it, and a proposed reason

Java only (`.java` walk). `h2h.mjs` and `honest.mjs` carry target names for one
specific repository in a `targets` array; edit it for another. Both shell out to
ripgrep — set `RG` to a binary if `rg` is not on `PATH`, or the floor column
reads zero and that zero is an environment artefact, not a result.

## Reproducing the unresolved-site audit

    node bench/unresolved-audit.mjs <repo> > audit.json        # SEED=20261002 N=200 by default
    node bench/unresolved-classify.mjs <repo> audit.json > classified.json

`unresolved-audit.mjs` enumerates call sites in a stable order (files sorted by
path, calls in IR order) and samples with a seeded PRNG, so the same seed gives
the same sample. `unresolved-classify.mjs` *proposes* a reason per site from
fixed rules and records the evidence for each; the proposal is not a
determination — every site in a reported sample is read by a human, and the
classifier's own text says where its rules over-approximate.

One rule worth knowing: "is the target inside the searched tree?" is answered
twice, once from `circle-ir`'s symbol table and once from a regex index built
without it. Where the two disagree, the extractor has a gap — which is how the
missing `record` support was found.

## SAST accuracy (`bench/sast/`)

The scripts behind the published detection numbers. Each one scores a
`cognium scan` JSON report, so it measures the CLI users install, not a
library call with extra configuration. Every number in the READMEs states its
version and comes from these commands. `cognium` 5 replaced `cognium-dev` (now
a forwarder to it) with the same `scan` flags and JSON shape; numbers taken
before that name the `cognium-dev` version they ran.

    npm install -g cognium@<version>
    export CIRCLE_IR=$(npm root -g)/cognium/node_modules/circle-ir/dist/index.js

### OWASP BenchmarkJava 1.2: all 2,740 cases

    cd BenchmarkJava
    cognium scan . --format json --category security -l java > owasp.json
    node bench/sast/score-owasp.mjs expectedresults-1.2.csv owasp.json

Scorecard rule: a test case is flagged when any finding in its file carries the
category's CWE. TPR over the 1,415 vulnerable cases, FPR over the 1,325 safe
ones. `--list fp|fn --cat <category>` names the cases.

### Juliet Test Suite for Java 1.3: `_01` cases, method level

    mkdir juliet01 && find juliet/src/testcases -name '*_01.java' -exec cp {} juliet01/ \;
    cd juliet01
    cognium scan . --format json --category security -l java \
      --disable-pass require-entry-path > juliet.json
    node bench/sast/score-juliet.mjs juliet.json \
      --cwes CWE78,CWE80,CWE81,CWE83,CWE89,CWE90,CWE643,CWE23,CWE36

`bad()` is a true positive when a finding with the directory's CWE lands inside
it. Each `good*()` method (`goodG2B`, `goodB2G`, `goodN`; not the `good()`
dispatcher) is a false positive when one does. Omit `--cwes` for all fourteen
supported CWEs.

`require-entry-path` is disabled because every Juliet `_01` file has a `main()`,
which counts as an entry point, and `main` reaches `bad()` only through
reflection in the harness base class. With the gate on, the CLI drops every
`bad()` flow, so it measures the harness rather than the engine. The gate also
removes the matching entries from `taint_paths`, so a scorer that reads paths
needs it disabled too.

### SecuriBench Micro: 123 annotated cases

    cd securibench-micro/src/securibench/micro
    cognium scan . --format json --category security -l java > sb.json
    node bench/sast/score-securibench.mjs . sb.json

Expected count: the file's `@servlet vuln_count`. A vulnerable file is a TP when
its distinct taint-finding sink lines reach that count, and a partial (credited
0.5) when some but not all are found. A file with `vuln_count = "0"` is a false
positive when anything fires.

### CWE-Bench-Java: 120 real CVEs

    node bench/sast/score-cwe-bench-java.mjs "$(npm root -g)/cognium/dist/bin.js" \
      cwe-bench-java projects out --concurrency 4 --timeout-min 15

`projects/<project_slug>` is each project checked out at the vulnerable tag in
`data/project_info.csv`. A project is detected when a finding with its CWE lands
inside a fix method's line range (`data/fix_info.csv`, re-anchored by method
name). A project that is missing, times out, or fails to scan counts as a miss.

The April 2026 figure (50.8%) used a weaker rule: a *sink-shaped call* of the
expected type inside the fix method, with no source or flow required, on the
fix file alone. Held to that rule, circle-ir 3.19.4 scores 68/120 and 4.12.0
67/120. Requiring a flow, both score 49/120, so the lower published number is
the stricter rule, not an engine regression.

At flow level, 10 CVEs were lost and 10 gained between those versions. Each
loss bisects to one precision change and is tracked in #617–#626. The CLI's
remaining gap to single-file analysis comes from require-entry-path (#613),
the project size ceiling (#615) and two timeouts (#616).

### Juliet Test Suite for C# 1.3: ten injection families

    export CIRCLE_IR=$PWD/packages/circle-ir/dist/index.js
    node bench/sast/score-juliet-csharp.mjs <juliet-csharp root>            # _01, method level
    node bench/sast/score-juliet-csharp.mjs <juliet-csharp root> 45 --files # field-carried variant
    node bench/sast/score-juliet-csharp.mjs <juliet-csharp root> 51         # multi-file, _51a/_51b

Single-file variants are scored on `analyze()` taint flows per file (grouped
mode below). Method level for `_01`: `Bad()` is a TP when an on-family flow's sink is
inside it, and each `Good*()` method is an FP when one is. `xLeak` counts flows
whose source and sink sit in different methods; on `_01` each one is a name
collision (#548). `--files` scores variants whose sink lives in a helper
(`_21`, `_41`, `_42` return-carried, `_45` field-carried): a file is a TP when
a flow lands in any `Bad*` method and an FP when one lands in any `Good*`.

Variants `_51`–`_54` spread a case over two to five files (`_<N>a.cs` …
`_<N>e.cs`) and are scored in grouped mode: each case is one
`analyzeProject()` call, so the cross-file phase and the project gates see
the caller in the `a` file (#636). A hit is an on-family sink in the per-file
flows after the project phase or in `taint_paths`. One TP per case when a hit
is inside any `Bad*` method; each `Good<x>` method (forwarders included) is an
FP when one is inside it. `files` counts cases there.

## Stable ids (`bench/stable-ids/`)

A sealed set of 30 consecutive commit pairs from public TypeScript
repositories, with an expected `stable` / `changed` label for every
declaration of each earlier commit, and a harness that scores a provider's
`ids@0.1` ids against them (precision and recall of "stable"). The labelling
rule, the pins and licences, and the commands are in
[`stable-ids/README.md`](./stable-ids/README.md).

    node bench/stable-ids/run.mjs verify
    CORPUS_ROOT=<dir> node bench/stable-ids/run.mjs fetch
    CORPUS_ROOT=<dir> node bench/stable-ids/run.mjs score

## C# `analyze()` throughput (`bench/csharp-throughput.mjs`)

CPU time of `analyze(src, file, 'csharp')` per file over every `.cs` file under
the given directories, one process, files in path order. Prints file count,
LOC, total CPU seconds, mean / median / p95 milliseconds per file, LOC per CPU
second and the five slowest files.

    git clone --depth 1 --filter=blob:none --sparse https://github.com/dotnet/runtime.git
    git -C runtime sparse-checkout set src/libraries/System.Text.Json/src src/libraries/System.Linq/src
    CIRCLE_IR=$PWD/packages/circle-ir/dist/index.js node bench/csharp-throughput.mjs \
      runtime/src/libraries/System.Text.Json/src runtime/src/libraries/System.Linq/src

`WARMUP=n` analyzes the first n files without counting them. The recorded
baseline and how it was taken are in `packages/circle-ir/docs/ARCHITECTURE.md`
("C# `analyze()` throughput"). CPU time is less sensitive to other load than
wall time, but not immune: on a busy host compare two builds file by file in
one run rather than against an old number.
