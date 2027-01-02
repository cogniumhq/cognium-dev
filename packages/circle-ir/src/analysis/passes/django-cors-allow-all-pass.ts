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
 *   CORS_ALLOWED_ORIGIN_REGEXES = [r"^https://"]   # reported: django-cors-headers uses
 *                                            # `re.match`, a match at the start, so a scheme alone admits every origin
 *   CORS_ALLOWED_ORIGIN_REGEXES = [r"^https://.*example\.com$"]   # reported as a look-alike
 *                                            # (`evilexample.com` passes), the rule of pass 149
 *   CORS_ALLOW_CREDENTIALS = True            # beside either: high
 *   CORS_ALLOWED_ORIGINS = ["https://app.example.com"]   # quiet
 *   CORS_ALLOWED_ORIGIN_REGEXES = [r"^https://\w+\.example\.com$"]   # quiet
 *
 * A list or tuple of regexes may run over several lines; its elements are read
 * up to the closing bracket. A pattern with no `$` can still match a longer
 * host (`^https://example\.com` admits `https://example.com.evil.net`); that
 * shape is not read here.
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
import { regexAnyHost, regexOpenSuffix } from './fastapi-cors-allow-list-pass.js';

export interface DjangoCorsAllowAllResult {
  findings: Array<{ line: number; setting: string; reason: 'every-origin' | 'look-alike' }>;
}

const SETTINGS_PATH_RE = /(?:^|\/)settings(?:\/|\.py$)/;
const DEV_FILE_RE = /(?:^|\/)(?:dev|local|development|test|testing|ci|debug)(?:_settings)?\.py$/;
const ALLOW_ALL_RE = /^(CORS_ALLOW_ALL_ORIGINS|CORS_ORIGIN_ALLOW_ALL)[ \t]*=[ \t]*True[ \t]*(?:#.*)?$/;
const REGEXES_START_RE = /^(CORS_ALLOWED_ORIGIN_REGEXES|CORS_ORIGIN_REGEX_WHITELIST)[ \t]*=[ \t]*([[(].*)$/;
/** A Python string literal, so brackets and `#` inside a regex do not count as list brackets or comments. */
const PY_STRING_RE = /[rbuRBU]{0,2}(['"])(?:\\.|(?!\1)[^\\\n])*\1/g;
/** The most lines a multi-line regex list is followed over. */
const MAX_LIST_LINES = 200;
/** A scheme and nothing else: `re.match` needs only a match at the start, so the rest of the origin is free. */
const SCHEME_ONLY_RE = /^(?:\(https\?:\/\/\)\?|https\?:\/\/|https?:\/\/)?$/;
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

/**
 * The regex list that starts on `lines[start]`, up to its closing bracket
 * (brackets counted outside string literals and comments); null when it does
 * not close within MAX_LIST_LINES.
 */
function regexList(lines: string[], start: number, first: string): string | null {
  let depth = 0;
  const parts: string[] = [];
  for (let i = start; i < lines.length && i < start + MAX_LIST_LINES; i++) {
    const text = i === start ? first : lines[i];
    parts.push(text);
    const unquoted = text.replace(PY_STRING_RE, '""');
    const hash = unquoted.indexOf('#');
    const bare = hash < 0 ? unquoted : unquoted.slice(0, hash);
    for (const c of bare) {
      if (c === '[' || c === '(') depth++;
      else if (c === ']' || c === ')') depth--;
    }
    if (depth <= 0) return parts.join('\n');
  }
  return null;
}

/** 'every-origin' when a pattern of the list admits every origin, 'look-alike' when its host wildcard is left open. */
function regexListReason(list: string): 'every-origin' | 'look-alike' | null {
  const re = /[rbu]{0,2}(['"])([^'"]*)\1/gi;
  let lookAlike = false;
  for (const m of list.matchAll(re)) {
    const body = m[2].replace(/^\^/, '').replace(/\$$/, '');
    if (ALL_ORIGINS_REGEX.has(body) || SCHEME_ONLY_RE.test(body) || regexAnyHost(body)) return 'every-origin';
    if (regexOpenSuffix(body)) lookAlike = true;
  }
  return lookAlike ? 'look-alike' : null;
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
      const r = a ? null : REGEXES_START_RE.exec(text);
      const list = r ? regexList(lines, i, r[2]) : null;
      const reason = a ? 'every-origin' : list !== null ? regexListReason(list) : null;
      if (reason === null) return;
      const setting = (a ?? r)![1];
      findings.push({ line, setting, reason });
      ctx.addFinding({
        id: `${this.name}-${file}-${line}`,
        pass: this.name,
        category: this.category,
        rule_id: this.name,
        cwe: 'CWE-942',
        severity: credentials ? 'high' : 'medium',
        level: credentials ? 'error' : 'warning',
        message:
          (reason === 'look-alike'
            ? `django-cors-headers lets any host that ends in the allowed name through (\`${setting}\`: \`evilexample.com\` passes for \`.*example\\.com\`)`
            : `django-cors-headers allows every origin (\`${setting}\`)`) +
          (credentials
            ? ', with `CORS_ALLOW_CREDENTIALS = True`: any site can make credentialed requests and read the answers.'
            : ': any site can read the responses.'),
        file: graph.ir.meta.file,
        line,
        fix: 'List the origins that may call this app: `CORS_ALLOWED_ORIGINS = ["https://app.example.com"]`.',
        evidence: { setting, reason, allowCredentials: credentials, language },
      });
    });
    return { findings };
  }
}
