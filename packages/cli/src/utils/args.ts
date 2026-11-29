/**
 * Lightweight argument parser
 * Replaces commander dependency with zero-dependency alternative
 */

export interface ParsedArgs {
  command?: string;
  args: string[];
  options: Record<string, string | boolean>;
}

export function parseArgs(argv: string[]): ParsedArgs {
  const args: string[] = [];
  const options: Record<string, string | boolean> = {};
  let command: string | undefined;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];

    if (arg.startsWith('--')) {
      // Long option
      const key = arg.slice(2);
      if (key.includes('=')) {
        const [k, v] = key.split('=', 2);
        options[k] = v;
      } else {
        const nextArg = argv[i + 1];
        if (nextArg && !nextArg.startsWith('-')) {
          options[key] = nextArg;
          i++;
        } else {
          options[key] = true;
        }
      }
    } else if (arg.startsWith('-') && arg.length === 2) {
      // Short option
      const key = arg.slice(1);
      const nextArg = argv[i + 1];
      if (nextArg && !nextArg.startsWith('-')) {
        options[key] = nextArg;
        i++;
      } else {
        options[key] = true;
      }
    } else {
      // Positional argument
      if (!command) {
        command = arg;
      } else {
        args.push(arg);
      }
    }
  }

  return { command, args, options };
}

/** Options every command accepts. */
const GLOBAL_OPTIONS: readonly string[] = ['help', 'h', 'version', 'V', 'log-level'];

/**
 * The options each command reads, in every spelling it reads them
 * (including the short `-p` for `--profile` and `--prod` for `--prod-only`).
 */
export const COMMAND_OPTIONS: Readonly<Record<string, readonly string[]>> = {
  scan: [
    'language', 'l', 'format', 'f', 'output', 'o', 'quiet', 'q', 'verbose', 'v',
    'threads', 'file-timeout-ms', 'severity', 'category', 'exclude-cwe', 'disable-pass',
    'exclude-tests', 'profile', 'p', 'project-profile', 'no-project-profile',
    'project-profile-explain', 'cross-file-budget-ms', 'max-project-source-chars', 'include-speculative',
  ],
  metrics: ['language', 'l', 'format', 'f', 'output', 'o', 'quiet', 'q', 'category', 'exclude-tests', 'profile', 'p'],
  sbom: ['format', 'f', 'output', 'o', 'name', 'prod-only', 'prod', 'deterministic', 'license-map', 'profile', 'p'],
  deadcode: ['language', 'l', 'format', 'f', 'output', 'o', 'root-kinds', 'verdicts', 'bound-registrations', 'exported-packages'],
  reach: ['language', 'l', 'format', 'f', 'output', 'o', 'root-kinds', 'bound-registrations', 'base', 'exported-packages'],
  entries: ['language', 'l', 'format', 'f', 'output', 'o', 'facts-arrow', 'facts-scheme', 'exported-packages'],
  depcalls: ['language', 'l', 'format', 'f', 'output', 'o', 'artifact', 'jar', 'maven-repo'],
  recheck: ['changed', 'changed-from', 'baseline', 'scope', 'expect-gone', 'renames', 'output', 'o'],
  'list-passes': [],
  init: [],
  version: [],
};

/**
 * Options `command` does not take, spelled as typed (`--frobnicate`, `-x`).
 * They used to be ignored, so a typo such as `--severty high` ran a full
 * scan with the default. An unknown command is reported on its own, not here.
 */
export function unknownOptions(command: string | undefined, options: Record<string, unknown>): string[] {
  const allowed = command === undefined ? [] : COMMAND_OPTIONS[command];
  if (allowed === undefined) return [];
  const known = new Set([...GLOBAL_OPTIONS, ...allowed]);
  return Object.keys(options)
    .filter((k) => !known.has(k))
    .map((k) => (k.length === 1 ? `-${k}` : `--${k}`));
}

export function showHelp(): void {
  console.log(`
cognium-dev - Static Application Security Testing CLI

USAGE:
  cognium-dev <command> [options]

COMMANDS:
  scan <path>          Scan files or directories for security vulnerabilities
  metrics <path>       Report software quality metrics for files or directories
  sbom <path>          Generate a Software Bill of Materials from project manifests
  deadcode [path]      Dead-code facts from the call graph and entry index (dead-code@0.1)
  reach --base <ref|dir> [path]
                       Removal reach: what a change removes and what still reached it
                         (removal-reach@0.1); --base is a git ref or a directory
  entries [path]       The entry-point index (routes, listeners, mains, exports, …)
  depcalls --artifact <g:a[:v]> [path]
                       Java: calls into one Maven artifact, covered or not by tests
                         (dependency-calls@0.1); packages from --jar, the Maven
                         repository (with a version), else a built-in table
  recheck (--changed <files> | --changed-from <ref>) [path]
                       Re-check a code fix (cognium-recheck@0.4): findings keyed by
                         CWE × declaration × rule, with evidence; against a baseline,
                         gone / still-present / new-high / new-other / unknown
  list-passes [cat]    List all analysis passes (optionally filter by category)
  init                 Initialize a configuration file in your project
  version              Display version information

GRAPH FACT OPTIONS (deadcode, reach, entries, depcalls):
  -l, --language <lang>      ts|java|python|go (js shares the ts graph); required when
                               the tree mixes languages
  -f, --format <format>      text|json; deadcode and reach also take sarif [default: text]
  --root-kinds <kinds>       Entry kinds that count as roots (comma-separated): route,
                               listener, scheduled, main, export, bean, reflection,
                               lifecycle, test, osgi-ds, extension-point
                               [default: all but test]
  --verdicts <list>          deadcode: facts to list (live,may-be-live,dead)
                               [default: dead,may-be-live]; the summary counts all
  --bound-registrations      deadcode, reach: narrow a Class.forName site to the types its
                               result is cast or checked against [default: off; a name
                               outside the bound is still initialised, so this can drop
                               a live path]
  --exported-packages        deadcode, reach, entries, Java only: the public types of the
                               MANIFEST.MF Export-Package packages are export entries
                               (a library's surface) [default: off]
  -o, --output <file>        Write to a file instead of stdout
  --jar <file>               depcalls: the resolved jar to read packages from
  --maven-repo <dir>         depcalls: local Maven repository [default: $MAVEN_REPO_LOCAL,
                               else ~/.m2/repository]
  --facts-arrow <dir>        entries, Java only: also write the fact relations (facts@2 by
                               default) as Arrow IPC files plus manifest.json into <dir>;
                               the report itself is unchanged
  --facts-scheme <scheme>    entries, with --facts-arrow: the fact schema to write
                               (facts@1|facts@2) [default: facts@2]

RECHECK OPTIONS:
  --changed <files>          The changed files (comma-separated, or @list.txt)
  --changed-from <ref>       Derive the changed files from git (diff against <ref>,
                               deletions, both sides of a rename and untracked files)
                               and take the baseline from <ref>; implies --scope closure
  --baseline <before.json>   The report from the tree before the change
  --scope <files|closure>    files: analyse only the changed files; closure: analyse the
                               tree and report every finding whose sink, source or path
                               touches a changed file [default: files; closure with
                               --changed-from]
  --expect-gone <keys>       Keys the change is meant to fix (comma-separated, or
                               @list.txt); the fix check fails unless each is gone
  --renames <old=new,...>    File renames between the baseline and the change
                               (or @list.txt, git diff --name-status -M lines too):
                               a finding that moved with its file is still-present
                               (moved); the new paths join --changed. --changed-from
                               takes renames and copies from git
  -o, --output <file>        Write the report to a file instead of stdout
  Exit codes: 0 pass; 1 a new high finding or a targeted key not gone; 2 usage error;
  3 a verdict is unknown (a changed file did not parse fully, or was not analysed)

SCAN OPTIONS:
  -l, --language <lang>      Scan only files for language (bash|csharp|go|html|java|javascript|typescript|python|rust)
  -f, --format <format>      Output format (text|json|sarif) [default: text]
  --threads <n>              Parallel analysis threads [default: 4]
  --file-timeout-ms <n>      Skip a file whose analysis takes longer than n ms and report it
                               as an error [default: 0 = no limit]. A step that cannot be
                               interrupted is stopped after 2n ms (at least n + 1000): the
                               scan ends with the file named on stderr (exit status 143)
  --severity <level>         Filter by severity:
                               - Single level: minimum severity (e.g., "high" shows high+critical)
                               - Multiple levels: exact match (e.g., "critical,high" shows only those)
                               - Valid levels: low, medium, high, critical
  --category <cats>          Filter by finding category (comma-separated):
                               - Valid categories: security, reliability, performance,
                                 maintainability, architecture
  --exclude-cwe <cwes>       Exclude specific CWEs (comma-separated, e.g., "CWE-330,CWE-327")
  --disable-pass <passes>    Disable specific passes (comma-separated, e.g., "naming-convention,todo-in-prod")
  --exclude-tests            Exclude test files and directories
  -p, --profile <file>       Load config from file [default: cognium.config.json]
  --project-profile <p>      Force project profile (shape/env). Disables auto-detection.
                               - shape: library|application|cli|server|plugin
                               - env:   production|dev|sample|benchmark|test
                               - Example: --project-profile library/production
                               - Default: auto-detect from build files (pom.xml, build.gradle)
  --no-project-profile       Disable project-profile auto-detection (every file → unknown).
  --project-profile-explain  Print detected per-module profiles + reason chain, then exit.
  --include-speculative      Also report speculative rules (heuristic findings with known
                               false-positive modes, such as Flask IDOR, CWE-639)
  -o, --output <file>        Write results to file
  -q, --quiet                Suppress progress output
  -v, --verbose              Show detailed output
  --log-level <level>        circle-ir logger level (silent|trace|debug|info|warn|error|fatal)
                               [default: silent — also settable via COGNIUM_LOG_LEVEL env var]
  --cross-file-budget-ms <n> Wall-time budget (ms) for the cross-file phase
                               [default: 300000 (5 min) — 0 = unlimited]
                               On exceed: partial taint paths kept, remaining
                               cross-file phases skipped, cross_file_budget_exceeded
                               surfaced in output (text warning / JSON / SARIF field).
  --max-project-source-chars <n>
                             Cap the per-file phase by total source characters
                               [default: scaled to this process's V8 heap limit
                               (~7000 chars per MB, so ~29M at Node's default
                               4 GB heap) — 0 = unlimited. Raise it together
                               with --max-old-space-size, not on its own.]
                               A project large enough to exhaust the V8 heap would
                               otherwise abort the process with no results at all.
                               On exceed: remaining files skipped, results kept for
                               the analysed subset, project_size_budget_exceeded
                               surfaced in output (text warning / JSON field).

METRICS OPTIONS:
  -l, --language <lang>      Analyze only files for language (bash|csharp|go|html|java|javascript|typescript|python|rust)
  -f, --format <format>      Output format (text|json) [default: text]
  --category <cats>          Filter by metric category (comma-separated):
                               - Valid categories: complexity, size, coupling,
                                 inheritance, cohesion, documentation, duplication
  --exclude-tests            Exclude test files and directories
  -p, --profile <file>       Load config from file [default: cognium.config.json]
  -o, --output <file>        Write results to file
  -q, --quiet                Suppress progress output

SBOM OPTIONS:
  -f, --format <format>      SBOM format (cyclonedx|spdx) [default: cyclonedx]
                               - cyclonedx: CycloneDX 1.5 JSON (OWASP)
                               - spdx:      SPDX 2.3 JSON (Linux Foundation)
  --name <name>              Project name in the document [default: package.json name or dir]
  --prod-only                Exclude dev/test dependencies
  --license-map <file>       JSON {"name@version"|"name": "<SPDX>"} for licences not found in node_modules
  --deterministic            Omit timestamp / serialNumber / namespace for reproducible output
  -p, --profile <file>       Load config from file [default: cognium.config.json];
                               its "exclude" patterns skip manifests ("include" is not used)
  -o, --output <file>        Write the document to a file (default: stdout)
                               Discovers package.json / requirements.txt / pyproject.toml /
                               pom.xml / build.gradle(.kts) / Cargo.toml / go.mod.
                               A package-lock.json supersedes its package.json
                               (exact + transitive versions).
                               CVE matching is out of scope (deterministic SAST — no network).

EXIT CODES:
  0  Success (scan: no security finding after filters)
  1  scan: security findings present · recheck: the no-new-high rule failed
  2  Usage, configuration or runtime error: an unknown option or bad value,
       a malformed config file, a path that does not exist

EXAMPLES:
  cognium-dev scan src/
  cognium-dev scan app.java -f json -o results.json
  cognium-dev scan . --exclude-tests --severity high
  cognium-dev scan . --severity critical,high
  cognium-dev scan . --category security
  cognium-dev scan . --category reliability,performance
  cognium-dev scan . --exclude-cwe CWE-330,CWE-327
  cognium-dev scan . --disable-pass naming-convention,todo-in-prod
  cognium-dev scan . --profile custom-config.json
  cognium-dev scan . --log-level info        # phase markers to stderr
  COGNIUM_LOG_LEVEL=debug cognium-dev scan . # verbose via env var
  cognium-dev scan . --cross-file-budget-ms 60000   # 60s cross-file cap
  cognium-dev scan . --cross-file-budget-ms 0       # unlimited (pre-3.89.0 behaviour)
  cognium-dev metrics src/
  cognium-dev metrics src/ --category complexity
  cognium-dev metrics src/ --format json --profile custom-config.json
  cognium-dev sbom .                                 # CycloneDX 1.5 to stdout
  cognium-dev sbom . -f spdx -o sbom.spdx.json       # SPDX 2.3 to a file
  cognium-dev sbom . --prod-only --deterministic     # reproducible, no dev deps
  cognium-dev sbom . --license-map licences.json     # licences offline; node_modules read first
  cognium-dev deadcode . -f sarif -o dead-code.sarif
  cognium-dev deadcode src --language ts --verdicts dead
  cognium-dev reach --base origin/main . -f json     # removal reach of the working tree
  cognium-dev entries . -f json
  cognium-dev entries . --language java -f json -o entries.json --facts-arrow ./facts
  cognium-dev entries . --language java --facts-arrow ./facts --facts-scheme facts@1
  cognium-dev depcalls --artifact org.apache.logging.log4j:log4j-core:2.17.1 . -f json
  cognium-dev recheck . --changed-from origin/main --expect-gone 'CWE-89|src/App.java|<decl>|sql_injection'
  cognium-dev list-passes
  cognium-dev list-passes reliability
  cognium-dev init

For more information, visit: https://cognium.dev
`);
}

export function showVersion(
  version: string,
  buildInfo?: { gitSha: string; builtAt: string | null },
): void {
  console.log(`cognium-dev v${version}`);
  if (buildInfo?.builtAt) {
    console.log(`build ${buildInfo.gitSha} · ${buildInfo.builtAt}`);
  }
  console.log(`Powered by Cognium Labs`);
}
