/**
 * Pass 151: django-cors-allow-all (CWE-942, category: security). Opt-in.
 *
 * Off by default: it runs only with `AnalyzerOptions.djangoCorsAllowAll`
 * (and is skipped by `disabledPasses: ['django-cors-allow-all']`), so a
 * default scan does not change. Issue #2091.
 *
 * Pattern pass for Python (django-cors-headers), in a settings module only:
 *
 *   CORS_ALLOW_ALL_ORIGINS = True            # reported (CORS_ORIGIN_ALLOW_ALL before 3.5)
 *   CORS_ALLOWED_ORIGIN_REGEXES = [r".*"]    # reported (CORS_ORIGIN_REGEX_WHITELIST before 3.5)
 *   CORS_ALLOW_CREDENTIALS = True            # beside either: high
 *   CORS_ALLOWED_ORIGINS = ["https://app.example.com"]   # quiet
 *
 * A settings module: a path with a `settings` folder or a `settings.py`
 * file, or a file that names `corsheaders`. Only assignments at the start of
 * a line are read, which Python keeps for module level: a comment, a string
 * line or an assignment inside `if DEBUG:` never counts.
 *
 * Quiet (abstain rather than guess):
 *   - A value it cannot read (`= DEBUG`, `= env.bool(...)`, a variable).
 *   - Settings for development or tests by file name (`dev`, `local`,
 *     `development`, `test`, `testing`, `ci`), and test files.
 *   - A line inside a triple-quoted string (the file's strings are skipped).
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import { isTestPath } from '../path-classification.js';

export interface DjangoCorsAllowAllResult {
  findings: Array<{ line: number; setting: string }>;
}

const SETTINGS_PATH_RE = /(?:^|\/)settings(?:\/|\.py$)/;
const DEV_FILE_RE = /(?:^|\/)(?:dev|local|development|test|testing|ci|debug)(?:_settings)?\.py$/;
const ALLOW_ALL_RE = /^(CORS_ALLOW_ALL_ORIGINS|CORS_ORIGIN_ALLOW_ALL)[ \t]*=[ \t]*True[ \t]*(?:#.*)?$/;
const REGEXES_RE = /^(CORS_ALLOWED_ORIGIN_REGEXES|CORS_ORIGIN_REGEX_WHITELIST)[ \t]*=[ \t]*([[(].*[\])])[ \t]*(?:#.*)?$/;
const CREDENTIALS_RE = /^CORS_ALLOW_CREDENTIALS[ \t]*=[ \t]*True[ \t]*(?:#.*)?$/m;
const ALL_ORIGINS_REGEX: ReadonlySet<string> = new Set(['.*', '.+', 'https?://.*', 'https?://.+', '(https?://)?.*', '.*?']);

/** The lines inside triple-quoted strings (1-based), so a docstring that shows a setting never counts. */
function stringLines(lines: string[]): Set<number> {
  const out = new Set<number>();
  let open: string | null = null;
  lines.forEach((l, i) => {
    let rest = l;
    const inside = open !== null;
    for (;;) {
      if (open === null) {
        const m = /("""|''')/.exec(rest);
        if (!m) break;
        open = m[1];
        rest = rest.slice(m.index + 3);
      } else {
        const k = rest.indexOf(open);
        if (k < 0) break;
        open = null;
        rest = rest.slice(k + 3);
      }
    }
    if (inside) out.add(i + 1);
  });
  return out;
}

function regexAllowsEveryOrigin(list: string): boolean {
  const re = /[rbu]{0,2}(['"])([^'"]*)\1/gi;
  for (const m of list.matchAll(re)) {
    const body = m[2].replace(/^\^/, '').replace(/\$$/, '');
    if (ALL_ORIGINS_REGEX.has(body)) return true;
  }
  return false;
}

export class DjangoCorsAllowAllPass implements AnalysisPass<DjangoCorsAllowAllResult> {
  readonly name = 'django-cors-allow-all';
  readonly category = 'security' as const;

  run(ctx: PassContext): DjangoCorsAllowAllResult {
    const { graph, language, code } = ctx;
    const findings: DjangoCorsAllowAllResult['findings'] = [];
    if (language !== 'python') return { findings };
    const file = graph.ir.meta.file.replace(/\\/g, '/');
    if (isTestPath(file) || DEV_FILE_RE.test(file)) return { findings };
    if (!SETTINGS_PATH_RE.test(file) && !/\bcorsheaders\b/.test(code)) return { findings };

    const lines = code.split('\n');
    const inString = stringLines(lines);
    const credentials = CREDENTIALS_RE.test(code);
    lines.forEach((text, i) => {
      const line = i + 1;
      if (inString.has(line)) return;
      const a = ALLOW_ALL_RE.exec(text);
      const r = a ? null : REGEXES_RE.exec(text);
      if (!a && !(r && regexAllowsEveryOrigin(r[2]))) return;
      const setting = (a ?? r)![1];
      findings.push({ line, setting });
      ctx.addFinding({
        id: `${this.name}-${file}-${line}`,
        pass: this.name,
        category: this.category,
        rule_id: this.name,
        cwe: 'CWE-942',
        severity: credentials ? 'high' : 'medium',
        level: credentials ? 'error' : 'warning',
        message:
          `django-cors-headers allows every origin (\`${setting}\`)` +
          (credentials
            ? ', with `CORS_ALLOW_CREDENTIALS = True`: any site can make credentialed requests and read the answers.'
            : ': any site can read the responses.'),
        file: graph.ir.meta.file,
        line,
        fix: 'List the origins that may call this app: `CORS_ALLOWED_ORIGINS = ["https://app.example.com"]`.',
        evidence: { setting, allowCredentials: credentials, language },
      });
    });
    return { findings };
  }
}
