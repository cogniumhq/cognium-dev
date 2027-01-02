/**
 * Project resources and project-level gates for callers that run their own
 * per-file analysis instead of
 * `analyzeProject()` (RealVuln study fixes 2 and 3).
 *
 * `analyzeProject()` gets the project's non-source files in
 * `AnalyzerOptions.resources`, scans them (`resource_findings`) and applies
 * the project noise gates to the per-file findings. A caller that analyses
 * files one by one can reach the same result with:
 *
 *  - `isProjectResourceFile(path)`: which files to collect as resources (the
 *    same list the cognium CLI passes);
 *  - `scanProjectResources(resources)`: the resource findings;
 *  - `applyProjectNoiseGates(findings, ...)`: the framing-header and
 *    Spring4Shell gates over findings of any shape;
 *  - scanProjectLoginRateLimit(sources, resources, root): the CWE-307 login
 *    brute-force findings (needs every source file's text, not only resources);
 *  - `INTERNAL_MARKER_TYPES`: sink types that are analysis markers, not
 *    findings (`external_taint_escape`), to leave out of a report.
 */

import type { CircleIR, SastFinding } from '../types/index.js';
import { isScannableConfigResource, scanConfigResource } from './config-secrets.js';
import { isDeploymentFile, scanDeploymentFile } from './deployment-files.js';
import { gateProjectFramingFindings, gateSpring4ShellByVersion } from './project-noise-gates.js';
import { MYBATIS_XML_RE } from './mybatis-binding.js';
import { scanPlistSecrets } from './passes/scan-secrets-pass.js';
import { scanProjectLoginRateLimit } from './project-login-rate-limit.js';

export { scanProjectLoginRateLimit, projectHasLoginDefence, LOGIN_RATE_LIMIT_RULE_ID } from './project-login-rate-limit.js';

const RESOURCE_FILE_RE = /(?:\.(?:properties|plist|ya?ml)|(?:^|[\\/])(?:\.env(?:\.[\w.-]+)?|[^\\/]+\.env|pom\.xml|build\.gradle(?:\.kts)?|package\.json|(?:openapi|swagger)[\w.-]*\.json|requirements[\w.-]*\.txt|pyproject\.toml|Pipfile)|\.(?:ejs|pug|jade|hbs|handlebars|mustache|njk|nunjucks|swig))$/i;
/** Lockfiles and other generated YAML: large, and never application config. */
const RESOURCE_SKIP_RE = /(?:^|[\\/])(?:pnpm-lock\.ya?ml|yarn\.lock|[^\\/]*-lock\.ya?ml)$/i;
const DOT_RESOURCE_RE = /^\.env(?:\.[\w.-]+)?$/i;

/** Largest resource file worth reading (bytes); the CLI uses the same cap. */
export const MAX_RESOURCE_BYTES = 1_000_000;

/** True when `path` is a project resource (config, plist, build manifest, MyBatis mapper XML, view of a JS template engine). */
export function isProjectResourceFile(path: string): boolean {
  return (RESOURCE_FILE_RE.test(path) && !RESOURCE_SKIP_RE.test(path)) || MYBATIS_XML_RE.test(path);
}

/**
 * True when `path` is a file `scanProjectResources` reads only with
 * `deploymentFiles`: a private key, a JSON key set, a web server
 * configuration or a Dockerfile. Kubernetes manifests and Helm values are
 * YAML, so `isProjectResourceFile` accepts them already.
 */
export function isDeploymentResourceFile(path: string): boolean {
  return isDeploymentFile(path);
}

/** True for a dot-file name that is still a resource (`.env`, `.env.local`, ...). */
export function isDotResourceName(name: string): boolean {
  return DOT_RESOURCE_RE.test(name);
}

/** Sink types that mark an analysis boundary rather than a defect. */
export const INTERNAL_MARKER_TYPES: ReadonlySet<string> = new Set(['external_taint_escape']);

/** The folder all absolute paths share: where the project lies says nothing about it. Empty for relative paths. */
function commonRoot(paths: readonly string[]): string {
  if (paths.length === 0 || !paths.every(p => /^(?:[\\/]|[A-Za-z]:)/.test(p))) return '';
  const first = paths[0].split(/[\\/]/).slice(0, -1);
  let n = first.length;
  for (const p of paths) {
    const parts = p.split(/[\\/]/).slice(0, -1);
    let i = 0;
    while (i < n && i < parts.length && parts[i] === first[i]) i++;
    n = i;
  }
  return first.slice(0, n).join('/');
}

export interface ProjectResourceOptions {
  /** Read deployment files too: Kubernetes manifests, Helm values, key files, web server configurations, Dockerfiles. Default: false. */
  deploymentFiles?: boolean;
  /** The folder of the project, when the paths are absolute. Default: the folder all of them share. */
  root?: string;
}

/** The findings `analyzeProject()` reports in `resource_findings` for these resources. */
export function scanProjectResources(resources: ReadonlyMap<string, string>, options: ProjectResourceOptions = {}): SastFinding[] {
  const deployment = options.deploymentFiles === true;
  const out: SastFinding[] = [];
  const root = options.root ?? commonRoot([...resources.keys()]);
  for (const [path, text] of resources) {
    if (/\.plist$/i.test(path)) out.push(...scanPlistSecrets(path, text));
    else if (isScannableConfigResource(path, deployment, root)) out.push(...scanConfigResource(path, text, root, deployment));
    if (deployment) {
      const lines = new Set(out.filter(f => f.file === path).map(f => f.line));
      out.push(...scanDeploymentFile(path, text, root).filter(f => !lines.has(f.line)));
    }
  }
  return out;
}

export interface ProjectNoiseGateOptions<T> {
  /** Rule id of a finding (`missing-x-frame-options`, `spring4shell`, ...). */
  ruleOf: (finding: T) => string;
  /** File a finding belongs to. */
  fileOf: (finding: T) => string;
  /** Source lines of every analysed file (keyed like `fileOf`). */
  sourceLinesByFile: ReadonlyMap<string, string[]>;
  /** The project's resources (build manifests are read for Spring and Spring Security). */
  resources?: ReadonlyMap<string, string>;
  /** Pass names the caller disabled (`security-headers`, `spring4shell`). */
  disabledPasses?: readonly string[];
  /** Called on the one framing finding kept for a project, with the number of files it stands for. */
  onCollapsed?: (finding: T, filesAffected: number) => void;
}

/**
 * The project noise gates of `analyzeProject()` step 2.6 over findings of any
 * shape: drops framing-header findings when the project has a framing
 * defence (else keeps one per rule), and Spring4Shell findings when the build
 * pins a fixed Spring. Returns the findings kept, in their original order.
 */
export function applyProjectNoiseGates<T>(findings: readonly T[], opts: ProjectNoiseGateOptions<T>): T[] {
  type Wrapped = SastFinding & { __orig: T };
  const byFile = new Map<string, Wrapped[]>();
  const wrapped: Wrapped[] = findings.map(f => {
    const w = { rule_id: opts.ruleOf(f), message: '', __orig: f } as unknown as Wrapped;
    const file = opts.fileOf(f);
    const list = byFile.get(file) ?? [];
    list.push(w);
    byFile.set(file, list);
    return w;
  });
  const fileAnalyses = [...byFile].map(([file, fs]) => ({ file, analysis: { findings: fs } as unknown as CircleIR }));
  const disabled = opts.disabledPasses ?? [];
  if (!disabled.includes('security-headers')) gateProjectFramingFindings(fileAnalyses, opts.sourceLinesByFile, opts.resources);
  if (!disabled.includes('spring4shell')) gateSpring4ShellByVersion(fileAnalyses, opts.resources, opts.sourceLinesByFile);
  const kept = new Set<SastFinding>();
  for (const fa of fileAnalyses) for (const f of fa.analysis.findings ?? []) kept.add(f);
  if (opts.onCollapsed) {
    for (const w of kept) {
      const m = /; (\d+) handler files affected\)$/.exec(w.message);
      if (m) opts.onCollapsed((w as Wrapped).__orig, Number(m[1]));
    }
  }
  return wrapped.filter(w => kept.has(w)).map(w => w.__orig);
}
