/**
 * Flask settings written in the code: the debugger switched on and the session
 * signing key.
 *
 * - `app.run(debug=True)`, `app.debug = True`, `app.config["DEBUG"] = True`:
 *   an error page then holds a console that runs Python in the browser.
 * - `app.secret_key = "…"`, `app.config["SECRET_KEY"] = "…"`, also as the
 *   fallback of an environment read: whoever knows the key signs a session of
 *   any user. A text such as `your-secret-key-here` is the key all the same,
 *   because it is the value the program runs with.
 *
 * Only for a name the file binds to a Flask, Quart or Flask-SocketIO object, or
 * to what an application factory returns. A line under a condition is left out,
 * apart from `if __name__ == "__main__"`: it says when it applies.
 */

export interface FlaskConfigIssue {
  line: number;
  kind: 'debug' | 'secret-key';
  /** Debug mode on a server that listens on every address. */
  exposed: boolean;
}

const FLASK_IMPORT = /^[ \t]*(?:from[ \t]+(?:flask|quart|flask_socketio)[ \t]+import|import[ \t]+(?:flask|quart|flask_socketio)\b)/m;
/** `app = Flask(__name__)`, `app: Flask = create_app()`, `socketio = SocketIO(app)`. */
const APP_BINDING = /^[ \t]*(\w+)[ \t]*(?::[ \t]*[\w.]+[ \t]*)?=[ \t]*(?:\w+\.)?(?:Flask|Quart|SocketIO|(?:create|make|build)_app(?:lication)?)\(/gm;
const STRING = /^(["'])([^"'\n]+)\1/;
/** The longest `run(…)` call that is read. */
const MAX_CALL = 1000;

export function flaskConfigIssues(code: string): FlaskConfigIssue[] {
  if (!FLASK_IMPORT.test(code)) return [];
  const apps = new Set([...code.matchAll(APP_BINDING)].map(m => m[1]!));
  if (apps.size === 0) return [];

  const lines = code.split('\n');
  const issues: FlaskConfigIssue[] = [];
  let docstring: string | undefined;
  lines.forEach((text, i) => {
    const quotes = text.match(/"""|'''/g) ?? [];
    const inside = docstring !== undefined;
    for (const q of quotes) {
      if (docstring === undefined) docstring = q;
      else if (docstring === q) docstring = undefined;
    }
    if (inside) return;

    const statement = /^\s*(\w+)\.(run\(|debug\s*=|secret_key\s*=|config\[\s*["'](?:DEBUG|SECRET_KEY)["']\s*\]\s*=)(?!=)/.exec(text);
    if (!statement || !apps.has(statement[1]!)) return;
    const what = statement[2]!;
    const rest = text.slice(statement[0].length).trim();
    if (what === 'run(') {
      const call = argumentsFrom([text.slice(statement[0].length), ...lines.slice(i + 1, i + 30)].join('\n').slice(0, MAX_CALL));
      if (!/(?:^|[,\s])debug\s*=\s*True\s*(?:,|$)/.test(call) || isConditional(lines, i)) return;
      issues.push({ line: i + 1, kind: 'debug', exposed: /\bhost\s*=\s*["'](?:0\.0\.0\.0|::)["']/.test(call) });
    } else if (/debug/i.test(what)) {
      if (/^True\b/.test(rest) && !isConditional(lines, i)) issues.push({ line: i + 1, kind: 'debug', exposed: false });
    } else if (isLiteralKey(rest) && !isConditional(lines, i)) {
      issues.push({ line: i + 1, kind: 'secret-key', exposed: false });
    }
  });
  return issues;
}

/** The text of a call up to its `)`, without comments and strings of other kinds than plain ones. */
function argumentsFrom(text: string): string {
  let depth = 0;
  let out = '';
  for (const part of text.matchAll(/"[^"\n]*"|'[^'\n]*'|#[^\n]*|[^"'#]/g)) {
    const t = part[0];
    if (t[0] === '#') continue;
    if (t === '(' || t === '[' || t === '{') depth++;
    else if ((t === ')' || t === ']' || t === '}') && depth-- === 0) break;
    // What an inner call is given is not an argument of this one.
    if (depth === 0) out += t;
  }
  return out.trim();
}

/** `"key"`, `os.getenv("X", "key-of-8")` or `os.environ.get("X") or "key-of-8"`. */
function isLiteralKey(value: string): boolean {
  if (STRING.test(value)) return /^(["'])[^"'\n]+\1\s*(?:#.*)?$/.test(value);
  const fallback = /^(?:os\.)?(?:getenv|environ\.get)\(\s*["']\w+["']\s*(?:,(.*)|\)\s*or\s(.*))$/.exec(value);
  const text = STRING.exec((fallback?.[1] ?? fallback?.[2] ?? '').trim());
  return text !== null && text[2]!.length >= 8;
}

/** Whether the line at `index` stands under an `if`, `else` or `except` other than the `__main__` one. */
function isConditional(lines: readonly string[], index: number): boolean {
  let indent = /^\s*/.exec(lines[index]!)![0].length;
  for (let i = index - 1; i >= 0 && indent > 0; i--) {
    const text = lines[i]!;
    const own = /^\s*/.exec(text)![0].length;
    if (own >= indent || own === text.length || text[own] === '#') continue;
    indent = own;
    if (/^\s*(?:if|elif|else|except|match|case)\b/.test(text) && !/^\s*if\s+__name__\s*==/.test(text)) return true;
  }
  return false;
}
