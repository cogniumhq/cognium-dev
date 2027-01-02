/**
 * Pass 148: flask-cors-allow-list (CWE-942, category: security). Opt-in.
 *
 * Off by default: it runs only with `AnalyzerOptions.flaskCorsAllowList`
 * (and is skipped by `disabledPasses: ['flask-cors-allow-list']`), so a
 * default scan does not change. Issue #2085.
 *
 * Pattern pass for Python (flask-cors), read from the file's call list: only
 * calls that resolve to `flask_cors.CORS` or `flask_cors.cross_origin` are
 * read, so a string or a comment that mentions them never counts.
 *
 *   CORS(app)                                           # reported: every origin
 *   CORS(app, resources={r"/api/*": {"origins": "*"}})  # reported
 *   @cross_origin()                                     # reported
 *   CORS(app, origins=["https://app.example.com"])      # quiet
 *
 * Reported: a call with no `origins` (or `origin`) and no `resources`
 * argument (flask-cors then allows `*`); `resources` written out with no
 * `origins` in it (each resource's options are merged over the defaults,
 * whose `origins` is `*`); or an `origins` of `"*"`, or a list holding `"*"`
 * (also inside a `resources` entry). An alias (`from flask_cors import CORS as C`)
 * is followed. `supports_credentials=True` beside it makes the
 * finding high: the browser then sends cookies from any site.
 *
 * Quiet (abstain rather than guess):
 *   - An origin or a list of origins that is not `*`, or a value it cannot
 *     read (a variable, `os.environ[...]`, a call, `**kwargs`).
 *   - `resources` that is not written out (a variable), or whose `origins`
 *     are explicit or cannot be read.
 *   - `CORS()` with no app (an extension object configured later by
 *     `init_app(app, ...)` or by the app's configuration, often in another file).
 *   - A file that names `CORS_ORIGINS` / `CORS_RESOURCES` or loads its
 *     configuration (`config.from_object`, `from_pyfile`, `from_envvar`,
 *     `from_mapping`, `from_file`, `from_prefixed_env`), which may set them.
 *   - Test files.
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import type { CallInfo } from '../../types/index.js';
import { isTestPath } from '../path-classification.js';

export interface FlaskCorsAllowListResult {
  findings: Array<{ line: number; call: string; reason: string }>;
}

const TARGETS: ReadonlySet<string> = new Set(['flask_cors.CORS', 'flask_cors.cross_origin']);
const CONFIG_RE = /\bCORS_(?:ORIGINS|RESOURCES)\b|\.config\.from_(?:object|pyfile|envvar|mapping|file|prefixed_env)\s*\(/;
const STAR_RE = /^[rbu]?(['"])\*\1$/i;
/** A list or tuple literal with `"*"` as one of its elements. */
const STAR_ELEMENT_RE = /[[(,]\s*[rbu]?(['"])\*\1\s*(?=[,\])])/i;
const SEQUENCE_RE = /^[[(][\s\S]*[\])]$/;
/** A literal `resources` value: a path pattern string, a list of them, or a dict. */
const LITERAL_RESOURCES_RE = /^(?:[rbu]{0,2}['"]|[[{(])/i;

function kwargs(call: CallInfo): { named: Map<string, string>; positional: number; splat: boolean } {
  const named = new Map<string, string>();
  let positional = 0;
  let splat = false;
  for (const a of call.arguments) {
    const e = a.expression.trim();
    if (e.startsWith('**') || e.startsWith('*')) { splat = true; continue; }
    const m = /^([A-Za-z_]\w*)\s*=(?!=)([\s\S]*)$/.exec(e);
    if (m) named.set(m[1], m[2].trim());
    else positional++;
  }
  return { named, positional, splat };
}

/** `'*'`, or a list or tuple holding `'*'` (flask-cors matches any origin on that entry): every origin. */
function isStar(value: string): boolean {
  return STAR_RE.test(value) || (SEQUENCE_RE.test(value) && STAR_ELEMENT_RE.test(value));
}

/** The `origins` values written in a `resources` dict literal, or null when there are none to read. */
function resourceOrigins(value: string): string[] | null {
  if (!value.startsWith('{')) return null; // a pattern string or a list of them holds no origins
  const out: string[] = [];
  const re = /['"]origins?['"]\s*:\s*(\[[^\]]*\]|[rbu]?'[^']*'|[rbu]?"[^"]*"|[A-Za-z_][\w.]*)/g;
  for (const m of value.matchAll(re)) out.push(m[1].trim());
  return out.length > 0 ? out : null;
}

export class FlaskCorsAllowListPass implements AnalysisPass<FlaskCorsAllowListResult> {
  readonly name = 'flask-cors-allow-list';
  readonly category = 'security' as const;

  run(ctx: PassContext): FlaskCorsAllowListResult {
    const { graph, language, code } = ctx;
    const findings: FlaskCorsAllowListResult['findings'] = [];
    if (language !== 'python') return { findings };
    const file = graph.ir.meta.file;
    if (isTestPath(file)) return { findings };
    if (CONFIG_RE.test(code)) return { findings };

    // `from flask_cors import CORS as C`: the alias names the same call.
    const aliases = new Map<string, string>();
    for (const imp of graph.ir.imports) {
      if (imp.from_package === 'flask_cors' && imp.alias && (imp.imported_name === 'CORS' || imp.imported_name === 'cross_origin')) {
        aliases.set(imp.alias, `flask_cors.${imp.imported_name}`);
      }
    }

    for (const call of graph.ir.calls) {
      let target = call.resolution?.target ?? '';
      if (!TARGETS.has(target) && call.receiver === null) target = aliases.get(call.method_name) ?? target;
      if (!TARGETS.has(target)) continue;
      const { named, positional, splat } = kwargs(call);
      if (splat) continue;
      const origins = named.get('origins') ?? named.get('origin');
      const resources = named.get('resources');
      let reason: string | null = null;
      if (origins !== undefined) {
        if (isStar(origins)) reason = 'origins="*"';
      } else if (resources !== undefined) {
        // Each resource's options are merged over the defaults, whose `origins` is `*`.
        const values = resourceOrigins(resources);
        if (values !== null && values.some(isStar)) reason = 'a resources entry with origins "*"';
        else if (values === null && LITERAL_RESOURCES_RE.test(resources)) {
          reason = 'resources with no origins (flask-cors then allows every origin on them)';
        }
      } else if (
        target === 'flask_cors.cross_origin'
          ? positional === 0
          : positional === 1 || (positional === 0 && named.has('app'))
      ) {
        // `CORS()` with no app is an extension object: `init_app(app, ...)` or the app's
        // configuration, often in another file, may still give it origins.
        // Only a call that binds an app here is read as allowing every origin.
        reason = 'no origins (flask-cors then allows every origin)';
      }
      if (reason === null) continue;
      const credentials = /^True$/.test(named.get('supports_credentials') ?? '');
      const name = target === 'flask_cors.CORS' ? 'CORS(...)' : 'cross_origin(...)';
      const line = call.location.line;
      findings.push({ line, call: name, reason });
      ctx.addFinding({
        id: `${this.name}-${file}-${line}`,
        pass: this.name,
        category: this.category,
        rule_id: this.name,
        cwe: 'CWE-942',
        severity: credentials ? 'high' : 'medium',
        level: credentials ? 'error' : 'warning',
        message:
          `\`${name}\` allows every origin (${reason})` +
          (credentials ? ', with `supports_credentials=True`: any site can make credentialed requests.' : ': any site can read the responses.'),
        file,
        line,
        fix: 'Pass the origins that may call this app: `origins=["https://app.example.com"]`.',
        evidence: { call: name, reason, supportsCredentials: credentials, language },
      });
    }
    return { findings };
  }
}
