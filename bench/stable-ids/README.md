# Stable-ids conformance set (TypeScript)

Thirty consecutive commit pairs from public TypeScript repositories, and a
harness that measures how well a provider's `ids@0.1` ids hold across them.
For every declaration of the earlier commit in a touched file, the set records
an expected label, **stable** or **changed**, worked out by the rule below.
The harness reports the precision and recall of "stable" against those labels.
The same pairs are sealed twice: under `stable-labels@1` (named declarations,
this directory) and under `stable-labels@2`, which also labels nested and
anonymous functions (`v2/`; see "Nested and anonymous functions
(`stable-labels@2`)").

Not part of any published package. The labels were sealed before any engine
ids were run against the pairs: `manifest.json` carries a digest of every pin
and every label file, and `verify` checks them.

## Commands

From the repo root, after `npm ci` and, for the default provider,
`npm run build:all`. The labeller uses the root `typescript` dev dependency,
pinned to 6.0.3, the version that sealed the labels (the workspaces build
with their own TypeScript); `manifest.json` records it, and
`verify --relabel` says so if another version re-derives them.

    node bench/stable-ids/run.mjs list                  # the pinned pairs
    node bench/stable-ids/run.mjs verify                # digests and label files (no network)

    export CORPUS_ROOT=/abs/path/outside/the/repo
    node bench/stable-ids/run.mjs fetch                 # fetch missing pairs
    node bench/stable-ids/run.mjs check                 # verify fetched pairs (read-only)
    node bench/stable-ids/run.mjs verify --relabel      # re-derive every label and compare
    node bench/stable-ids/run.mjs score                 # circle-ir's ids against the labels
    node bench/stable-ids/run.mjs score --nodes         # also: node ids under stable bodies
    node bench/stable-ids/run.mjs score --provider bench/stable-ids/providers/reference.mjs
    node bench/stable-ids/run.mjs score --json out.json --strict [pair-id...]
    node bench/stable-ids/run.mjs score --dir bench/stable-ids/v2   # @2: nested functions too

`fetch`, `check` and `score` exit 1 when a pair is missing or differs from its
pin, and `score` exits 1 when the provider fails on any file (the report then
measures the failure, not the ids); `score --strict` also exits 1 unless
precision and recall are both 100%.

## Pins, licences and the corpus

Each pair is pinned in `manifest.json` by repository URL and the two commit
SHAs (the later commit and its only parent), with every touched file's git
blob id on both sides. Only repositories whose root licence file is MIT,
Apache-2.0 or BSD are admitted; each pair records its SPDX id and the licence
file's path and blob id at the later commit. No file from these
repositories is committed here, and no function body or statement. The label
files do carry, for each labelled declaration, its file path, name, line
numbers and signature, and a signature is text from the repository: the
declaration's type parameters, parameter types and return type, or a field's
type, as written (about 91 KB of type text across the set).

`fetch` follows the convention of bench's other corpora: everything lands
under `$CORPUS_ROOT` (here `$CORPUS_ROOT/stable-ids/<pair-id>/{before,after}/`),
never inside the repo. Per repository it makes a shallow (depth 2), blob-less
clone of the pinned commits, checks each pinned blob id against the trees,
writes out only the touched files, and deletes the clone. `check` recomputes
each file's blob id, so it needs neither git nor the network.

## The labelling rule (`stable-labels@1`)

`label.mjs` is the rule's only implementation. It parses with the TypeScript
compiler, not with the engine's parser, and never calls the engine.

**Files.** The `.ts`, `.tsx`, `.mts` and `.cts` files (declaration files
included) the commit adds, deletes, modifies or moves, as `git diff-tree -M50%`
reports them, except paths under `dist/`, `build/`, `vendor/`,
`node_modules/`, `__snapshots__/` or `fixture(s)/` and `*.gen.ts` /
`*.generated.ts`. Untouched files are not labelled: their text is identical on
both sides.

**Declarations.** In each file: the file itself (kind `module`); functions
(declarations, overload signatures, and `const f = () => …` /
`function` expressions); classes, interfaces, type aliases and enums (kind
`type`; a `const C = class {…}` too); methods, constructors and accessors;
class properties, interface properties and other module-level variables
(kind `field`); namespaces and ambient modules (kind `module`). Nothing
inside a function body is a declaration here: nested functions and callbacks
belong to the body that contains them. Destructuring variables, index and call
signatures, static blocks, imports and statements stay in the enclosing body.

**Identity.** A declaration is the same on both sides when all of these agree:
the module (the file path without its extension), the names of the enclosing
declarations, the kind, the name, and the signature. The signature is the
type parameters, each parameter's written type (or `_`), `?` for an optional
or defaulted parameter, `...` for a rest parameter, and the written return
type; accessors add `get ` / `set `, static members `static `, optional
members `?`. Parameter names never take part. Fields use their written type.
Types are compared as tokens, with formatting removed (below). A moved file
therefore changes the identity of everything in it.

**Tokens.** Each declaration is read as a token sequence: comments and
whitespace never appear, and the declaration's own name is left out (so a
rename keeps the text). Inside a container (the file, a class, an interface, a
namespace), each member declaration is replaced by one placeholder carrying its
kind, name and signature, so editing a method's body is a change to the
method, not to its class; adding, removing or renaming a member, or changing
its signature, is a change to the container. A member's modifiers, decorators
and `export` keyword belong to the member. Two views are compared:

- *as written*: tokens exactly as spelled (JSX text with its whitespace
  collapsed);
- *without formatting*: also string literals by value (quote style), no
  statement semicolons, no trailing commas, no type-member separators, no
  parentheses around a single bare arrow parameter or around JSX.

The *inner part* is the body proper: a function's block or arrow body, a
variable's or property's initializer, a type alias's right-hand side, the
braces of an enum, class, interface or namespace, the whole file for a file.

**Labels.** For a declaration of the earlier commit:

| Case | Label |
|---|---|
| same identity, tokens equal as written | **stable** |
| same identity, inner part differs without formatting | **changed** (body) |
| no declaration with the same identity on the later side | **changed** (identity) |

An identity change also records a reason, for reading only: `signature` (same
name, other signature), `moved` (same declaration in another module),
`parent-changed` (its enclosing declaration was renamed), `renamed` (same
module and enclosing names, other name, identical text), else `removed`.

**Set aside.** Where the rule above does not settle a label, the declaration
gets a `judgement` reason instead of a label and is left out of the score:

| Reason | When |
|---|---|
| `formatting` | the two sides differ only in the formatting choices listed above |
| `header` | same identity and inner part, but modifiers, decorators, parameter defaults or parameter names differ |
| `member-order` | a container whose only difference is the order of its members |
| `member-header` | a container one of whose members is set aside as `header` or `signature-order` |
| `signature-order` | the only same-named declaration on the later side has the same signature tokens in another order (`A \| B` against `B \| A`) |
| `duplicate` | two declarations share one identity on either side (merged interfaces or namespaces, same-signature overloads) |
| `parse-error` | either version of the file has syntax errors |

**Edit kinds.** Each pair lists the kinds it exercises, derived from its
named declarations' labels: `body`, `signature`, `rename`, `move`, `reorder` (matched members of
one container whose relative order changed), `format` (a stable declaration
whose comments or whitespace changed, or a `formatting` judgement), `add`,
`remove`.

## Scoring

A provider is an ES module exporting `derive(code, file)`, which returns
`{ decls: [{ id, body_id, name, kind, start_line, end_line, parent }] }` for
one file (`parent` is null for the file's own module declaration; a result
without a `decls` array, with a declaration lacking a string `id` and
`body_id` or integer lines, or without a root declaration is a provider
error), and
optionally `describe()` and `nodes(code, file, ids)` (node ids grouped by the
body id they are keyed under). `providers/circle-ir.mjs` wraps
`deriveStableIds` (and `analyze` + `assignNodeIds` for `--nodes`), loading
`$CIRCLE_IR` or this checkout's `packages/circle-ir/dist/index.js`. To measure
ids that are exposed some other way, copy it and change `derive`.

For each labelled declaration the harness finds the provider's declaration:
the file's root for the file; otherwise the innermost declaration with the
same name whose lines hold the label's name line; failing that, the innermost
one starting on the label's first line or name line (declarations the provider
flags `unstable:anonymous` only when it has no others). It then looks for the
same `id` among the later commit's declarations and predicts **stable** (same
`id` and `body_id`), **body** (same `id`, other `body_id`), **identity** (no
such `id`) or **none** (no provider declaration). A stable prediction is
correct only when the later declaration it found is the one the label pairs it
with.

The report prints, with numerators and denominators: the precision and recall
of stable; how often a changed body keeps its declaration id; how often a
changed identity gets a new id, and apart from that how often the provider has
no declaration for it at all; the declarations set aside, by reason; the
declarations the provider has none for (and how many of those, and of the
stable ones, sit in files the provider reported as only partly parsed); a
confusion table; with `--nodes`, among the correctly stable declarations whose
body the provider gave node ids for, how many kept every node id (bodies with
none on either side are counted apart and never as kept); and the
disagreements.

`providers/reference.mjs` implements the labelling rule itself as ids (both
versions, both languages). It scores 100% by construction and checks the
harness and the labels, not an engine.

## Sealing

`run.mjs seal <selection>` builds `manifest.json` and `labels/` from lines of
`id repository-url later-sha`. The 30 pairs were chosen from recent
single-parent commits of the listed repositories that touch 1 to 20 labelled
files, to cover every edit kind across several repositories and licences
(`list` shows each pair's kinds). Choosing used only the labels, never engine
output. Changing the labelling rule means a new rule version, a new seal and a
new digest; `verify --relabel` re-derives every label from the fetched corpus
under the manifest's rule and must reproduce the sealed files byte for byte
(the manifest records the TypeScript version that sealed them). An earlier
rule's seal stays as it is, so its results stay reproducible: `@1` lives in
this directory and `java/`, `@2` in `v2/` and `java/v2/`.

    node bench/stable-ids/run.mjs seal --from bench/stable-ids --dir bench/stable-ids/v2 --rule stable-labels@2

`seal --from` seals the pins of an existing set under another rule from the
fetched corpus, without cloning: same pairs and pin digests, new labels, new
set digest. `seal` defaults to the latest rule (`--rule` picks another).

## CI gate

`.github/workflows/stable-ids.yml` runs `verify`, `fetch`, `check` and
`score --nodes --json` for this set on one x86_64 and one arm64 GitHub-hosted
runner, weekly and on changes under `packages/circle-ir/src/stable-ids/` or
this directory, with the corpus under `$RUNNER_TEMP/corpora`. It then runs:

    node bench/stable-ids/gate.mjs floors report.json      # against floors.json
    node bench/stable-ids/gate.mjs compare a.json b.json   # x86_64 against arm64

`floors.json` records, for the sealed set digest, the lowest precision of
stable the gate accepts (99%) and the recall of stable last measured, as an
integer count (`num` of `den`), so any drop is a failure and raising the floor
is a visible change to that file. `compare` fails when the two reports differ
in anything but `provider.entry`, the absolute path of the provider's entry
point. When an engine change raises recall, record the new count; when it
lowers it on purpose, lower it in the same pull request and say why. A new
seal changes the digest and the denominator, and the gate asks for the floors
to be recorded again. If no arm64 runner is available to the repository, set
the repository variable `STABLE_IDS_ARM64` to `off`: the x86_64 leg still
gates, and the comparison is skipped.

## Java conformance set

A sibling 30-pair Java set lives in `bench/stable-ids/java/` (`stable-ids-java`).
Pass `--dir bench/stable-ids/java` to any command:

    node bench/stable-ids/run.mjs verify --dir bench/stable-ids/java
    node bench/stable-ids/run.mjs fetch  --dir bench/stable-ids/java
    node bench/stable-ids/run.mjs check  --dir bench/stable-ids/java
    node bench/stable-ids/run.mjs score  --dir bench/stable-ids/java

The Java labeller (`label-java.mjs` + `JavaAst.java`) parses Java sources with
JDK 17's standard `javac` Compiler Tree API (`com.sun.source.tree.*`), never
calls the engine, and feeds its declarations into the same rule in
`label.mjs` (`stable-labels@1`, and `@2` for `java/v2/`). `verify` and `check` need no JDK; `verify --relabel`
and `seal --language java` require `javac` and `java` (JDK 17+) on `PATH`.


## Move and rename set (`detectMoves`)

`moves/cases-ts.mjs` (32 cases) and `moves/cases-java.mjs` (24 cases) are a
seeded set of moves and renames, written for this repository as synthetic
code (no repository text). Each case is a few files in two versions and the
author's answer: `pairs` gives each declaration's true counterpart, and
`removed` / `added` name declarations with none (distractors: a function
deleted while a look-alike is added). Declarations are named
`<file>#<enclosing names>.<name>`; the answers were written before the engine
was run and never read from its output. The cases cover renames, moves across
files and classes, moves with renames, signature changes, class, interface,
enum, type-alias and constant renames, a file and a package move, a nested
class pulled out, a function turned into a static method, small and shared
bodies, edits from tiny to full rewrites, and look-alikes at similarity 0.59
to 0.98.

    node bench/stable-ids/moves.mjs                 # report (needs npm run build:all)
    node bench/stable-ids/moves.mjs --json out.json ts-01 java-04
    node bench/stable-ids/moves.mjs --strict        # exit 1 on a settled false match

It derives ids for both versions (`keepBodyTokens`), calls `detectMoves` with
`similarityBar: 0` and applies each bar itself. A predicted pair is correct
when the case pairs its two ends, a false match when either end is a
labelled declaration and the pair is not a true one, and unlabelled otherwise
(nested callbacks, constructors). For each language and overall it prints:
recall of the settled facts, settled false matches, whether every pair not
settled is still one removal plus one addition, the hash candidates (bodies
under the settling size, or shared), and per bar the recall of facts plus
candidates, the similar-body false matches and the true pairs left unpaired,
each with numerator and denominator.

**Measured** (engine at this commit, set `sha256:3cd12797…`):

| | |
|---|---|
| settled recall | 65.8% (50/76): 49 settled, 1 kept its id |
| settled false matches | **0** (0/49) |
| not settled, left as removed + added | 100.0% (26/26) |
| hash candidates | 10 correct, 6 false (two identical bodies renamed together, and abstract methods) |
| similar-body, bar 0.8 | recall with candidates 89.5% (68/76), false 6 of 14 candidates, 8 pairs unpaired |
| similar-body, bar 0.9 | recall 89.5% (68/76), false 4 of 12 |
| similar-body, bar 1.0 | recall 78.9% (60/76), false 0 |

**The bar.** No bar below 1.0 has zero similar-body false matches: a
look-alike can be closer than the true counterpart (`ts-28`: the true rename
scores 0.966, an added sibling 0.977; `java-21`/`java-24`: `maxOf` against
`minOf` scores 0.970). So similarity alone never settles a pair, and similar
bodies stay candidates. The bar stays **0.8** as the candidate bar: from 0.7
to 0.9 recall moves by one pair and the false share stays between 33% and
43%; below 0.7 it admits rewrites at 0.36 to 0.67 with no fewer false
matches. Facts come only from equal hashes, settled surroundings and
qualified names, and on this set they have no false match.

## Nested and anonymous functions

`nested/cases.mjs` holds 22 pairs (13 TypeScript, 9 Java) with 57 nested
functions: arrow callbacks, nested named functions, function expressions,
Java lambdas, anonymous classes and a local class. In every pair the nested
functions' own text is unchanged and only the enclosing body is edited:
a statement added before or after them, one changed in place, one removed
before them, or the statements moved into a new block. Each nested function
is named by an anchor, text that occurs once in each version. Measurement
only: this does not change `stable-labels@1`, which leaves nested functions
out of the conformance score; `stable-labels@2` (below) labels them on the
conformance pairs.

    node bench/stable-ids/nested.mjs [--json out.json] [pair-id...]

**Measured** (set `sha256:013a731c…`): nested functions keep their id in
43.9% (25/57), all of them with their body id; named declarations in the same
files keep theirs in 100.0% (110/110). By edit: 100% when a statement is
changed in place (12/12) or added after them (13/13), 0% when one is added
(0/21) or removed (0/5) before them or they are wrapped in a block (0/6),
because the id carries the structural path inside the enclosing body.

## Nested and anonymous functions (`stable-labels@2`)

`stable-labels@2` labels every named declaration exactly as `@1` does (the
same records, byte for byte, in the same order) and adds a record, marked
`"nested":true`, for each nested or anonymous function of the earlier
commit. It is sealed on the same 30 TypeScript and 30 Java pairs, with the
same pins, in `v2/` and `java/v2/`:

    node bench/stable-ids/run.mjs verify --dir bench/stable-ids/v2
    node bench/stable-ids/run.mjs score  --dir bench/stable-ids/v2
    node bench/stable-ids/run.mjs score  --dir bench/stable-ids/java/v2

**Nested functions.** TypeScript: arrow functions, function expressions,
function and class declarations inside a body, class expressions, and the
methods, accessors and constructors of object literals and of those classes,
wherever they are (in a function body, a field's initializer, top-level
statements). Java: lambdas, anonymous classes, local classes, and the methods
of those classes. A function that is the whole value of a declaration `@1`
labels (`const f = () => …`, a class property set to an arrow function, a Java
field set to a lambda) is that declaration, not a nested function. Method
references are not functions here.

**Identity.** A nested function is the same on both sides when its enclosing
declaration (the innermost `@1` declaration around it, or the file) has the
same `@1` identity and its structural path is the same. The path has one step
per nested function from the enclosing declaration down to it, and each step
is a slot and an ordinal, `slot#k`, where `k` counts the earlier functions
with the same slot under the same parent. The slot says what the function is
in the code around it, never where: its own name (a function or class
declaration, a named function expression, a method; `get x` / `set x`,
`constructor`), else the name it is bound to (`x=` for a variable or
assignment target, `key:` for an object property or class field), else the
argument it is (`.map(0)`, `describe(1)`, `new Thread(0)`: the callee's last
name and the argument's index), else `<return>`, `<default>`, `<call>` (an
immediately called function), a JSX attribute's name, or `<function>` /
`<class>` / `<lambda>` / `<anonymous>`. Parentheses and type assertions or
casts around a function do not change its slot. So a statement added,
removed or wrapped around a nested function leaves its identity alone; adding
another callback in the same slot before it, or renaming or re-signing the
enclosing declaration, changes it.

**Tokens.** A nested function is read as the tokens of its whole text, with
the two views of `@1` (as written, and without formatting). Functions nested
inside it belong to its text. A nested class is a container: each member that
is itself a nested function (a method, accessor or constructor, a Java member
class) is one placeholder carrying its kind and step, so editing a member is a
change to the member, not to the class.

**Labels.** For a nested function of the earlier commit:

| Case | Label |
|---|---|
| same identity, tokens equal as written | **stable** |
| same identity, tokens differ without formatting | **changed** (body) |
| no nested function with the same identity on the later side | **changed** (identity) |

An identity change records `parent-changed` when the enclosing declaration has
no partner, else `removed`. Set aside: `formatting` (the two differ only in
formatting), `duplicate` (the enclosing declaration or the nested identity is
not unique on either side), `parse-error`. The pair's `counts.nested` holds
the outcomes and `added`, the nested functions only the later side has.
Each record also carries the function's 0-based start column (`col`, UTF-16
units). A nested record holds no signature; its text from the repository is
the names in its path and its own name (`<anonymous>` when it has none, a Java
anonymous class's simple type name).

**Scoring.** `score` counts nested functions apart from the named
declarations, which it reports exactly as for `@1`. A labelled nested function
joins the provider's declaration (other than the file's) spanning the same
lines, preferring those flagged `unstable:anonymous`; then the one starting at
its column when the provider gives `start_column`; otherwise, when several
remain, the one in the same place in source order among those on its lines.
The predictions and their scoring are as for named declarations. The report
adds a section with the pairs and files covered, the number of nested
functions labelled, and their precision and recall of stable, how often a
changed body keeps its id and a changed identity gets a new one, and a
confusion table, each with numerator and denominator; `--json` writes it under
`nested`, and per pair under `pairs[].nested`.

**Measured** (circle-ir `ids@0.1` at this commit; named declarations are as
under `@1`):

| | TypeScript (`sha256:2fa40d95…`) | Java (`sha256:28a10e7e…`) |
|---|---|---|
| pairs covered | 30 (29 with nested functions, 126 files) | 30 (21 with nested functions, 36 files) |
| nested functions labelled | 5890 (4535 stable, 684 body, 667 identity, 4 set aside) | 673 (519 stable, 10 body, 144 identity) |
| precision of stable, nested | 98.7% (3376/3421) | 82.8% (516/623) |
| recall of stable, nested | 74.4% (3376/4535) | 99.4% (516/519) |
| changed body keeps its id, nested | 65.5% (448/684) | 90.0% (9/10) |
| changed identity, new id, nested | 92.2% (615/667) | 4.9% (7/144) |
| precision / recall of stable, named | 99.9% (3711/3715) / 100.0% (3711/3711) | 96.5% (3246/3363) / 100.0% (3246/3246) |

Of the stable TypeScript nested functions, 773 get a new id and 357 a new
body id: the engine keys a nested function by its position in the enclosing
body, so a statement added or removed before it re-keys it. 883 of those 1130
are in one file (`ky-03`, `test/hooks.ts`), where an import added at the top
moves every top-level `test(…)` callback down one statement.

Java's low precision of stable for nested functions comes from one file
(`picocli-01`, `ExecuteLegacyTest.java`): its named declarations change
identity under `@1` while the engine keeps their ids (110 named and 107 nested
false stables there). The same file holds the 29 identity changes with no
provider declaration, all methods of local classes.
