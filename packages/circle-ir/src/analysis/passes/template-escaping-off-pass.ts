/**
 * Pass: template-escaping-off (CWE-79, category: security)
 *
 * A page is made with a template engine that escapes nothing, so every value
 * the page prints is printed as markup. One finding at the switch (or, for
 * Go, at the call that writes the page), not one per value.
 *
 *   Go          `text/template` writing into an `http.ResponseWriter` (also
 *               gin's, echo's and fiber's writer, and a buffer that is then
 *               written into one). `html/template` has the same API and escapes.
 *   Python      Jinja: `Environment(autoescape=False)` in a file that makes
 *               pages; `Environment(...)` without `autoescape` (off by default)
 *               when the file also serves requests; `autoescape=False` given to
 *               `aiohttp_jinja2.setup`, Starlette's `Jinja2Templates` or
 *               `SanicJinja2`; Flask's `app.jinja_env.autoescape = False`;
 *               `jinja2.Template("<p>{{ x }}")` in a file that serves requests.
 *               Django: `'autoescape': False` in `TEMPLATES`. Tornado:
 *               `autoescape=None`.
 *   JavaScript  Nunjucks and Swig `autoescape: false`, Eta and Squirrelly
 *               `autoEscape: false`, Handlebars `noEscape: true`, and an
 *               identity function as the escape of Mustache or EJS.
 *   Java        FreeMarker `DISABLE_AUTO_ESCAPING_POLICY`, Pebble
 *               `autoEscaping(false)`, JMustache `escapeHTML(false)`,
 *               Handlebars.java `EscapingStrategy.NOOP`.
 *   HTML        a `{% autoescape off %}` / `false` / `None` block that prints
 *               a plain value.
 *
 * The same switches are right for a text that is not a page (a file name, SQL,
 * a plain-text mail, source code). So each needs a sign of a page in the file:
 * a `.html` name, `text/html`, markup, or an API that only serves pages.
 *
 * Not covered: an engine that never escapes by default and has no switch in
 * the code (Velocity, a Mako lookup, FreeMarker with `.ftl` names).
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import type { CallInfo, SastFinding } from '../../types/index.js';
import { splitTopLevel } from './hardcoded-secret-argument-pass.js';
import { isTestFile } from './scan-secrets-pass.js';
import { balancedEnd, isMinified, maskComments } from './_source-text.js';

const RULE = 'template-escaping-off';

export interface EscapingOff {
  line: number;
  /** What is switched off, for the message. */
  what: string;
  fix: string;
}

/** The file makes a page: a page name, the content type of one, or markup. */
const PAGE_RE = /["'`][^"'`\s:]{0,200}\.x?html?(?:\.\w+)?["'`]|text\/html|\bHTMLResponse\b|<(?:!(?:doctype|DOCTYPE)\s+html|html|body|div|table|h[1-6]|script|p|a|ul|li|span|br)\b/;

function lineAt(code: string, index: number): number {
  let line = 1;
  for (let i = code.indexOf('\n'); i >= 0 && i < index; i = code.indexOf('\n', i + 1)) line++;
  return line;
}

/** So many calls may run to the end of the file; what comes after them is read this far. */
const MAX_UNCLOSED = 20;
const FAR = 4000;

/** The argument text of each call of `callee` (a regex source), with the place the call starts. */
function callsOf(code: string, callee: string): Array<{ index: number; open: number; args: string }> {
  const found: Array<{ index: number; open: number; args: string }> = [];
  let unclosed = 0;
  for (const m of code.matchAll(new RegExp(`(?<![\\w$.])(?:${callee})\\s*\\(`, 'g'))) {
    const open = m.index + m[0].length - 1;
    const text = unclosed < MAX_UNCLOSED ? code : code.slice(0, open + FAR);
    const end = balancedEnd(text, open);
    if (end === text.length && !/[)\]}]/.test(text[end - 1]!)) unclosed++;
    found.push({ index: m.index, open, args: text.slice(open + 1, end - 1) });
  }
  return found;
}

// ---------------------------------------------------------------- Python

const PY_SERVES_RE =
  /^[ \t]*(?:from|import)\s+(?:flask|quart|aiohttp|aiohttp_jinja2|fastapi|starlette|django|tornado|bottle|sanic|falcon|pyramid|cherrypy|litestar|webob|werkzeug|twisted\.web|http\.server)\b/m;
const PY_ENVIRONMENTS = ['Environment', 'SandboxedEnvironment', 'ImmutableSandboxedEnvironment'];
const PY_FIX = 'Leave autoescape on (`autoescape=True` or `select_autoescape()`), and mark the few values that are markup with `|safe`.';

/** The names a Python file has for `name` of `module`: `name`, its alias, or `module.name`. */
function pythonNames(code: string, module: string, names: readonly string[]): string[] {
  const out: string[] = [];
  const from = new RegExp(`^[ \\t]*from[ \\t]+${module}(?:\\.\\w+)*[ \\t]+import[ \\t]+(\\([^)]*\\)|[^\\n]+)`, 'gm');
  for (const [, list] of code.matchAll(from)) {
    for (const part of list!.replace(/[()\\]/g, ' ').split(',')) {
      const [name, as, alias] = part.trim().split(/\s+/);
      if (name && names.includes(name)) out.push(as === 'as' && alias ? alias : name);
    }
  }
  const plain = new RegExp(`^[ \\t]*import[ \\t]+${module}(?:\\.\\w+)?(?:[ \\t]+as[ \\t]+(\\w+))?`, 'gm');
  for (const [, alias] of code.matchAll(plain)) for (const n of names) out.push(`${alias ?? `${module}(?:\\.\\w+)?`}\\.${n}`);
  return out;
}

/** Python source without its comment lines and trailing comments after a blank; rows stay. */
function withoutPythonComments(code: string): string {
  return code.split('\n').map(row => (/^\s*#/.test(row) ? '' : row.replace(/\s#\s[^"']*$/, ''))).join('\n');
}

/** `env` in `env = `, `self.env: Environment = `, the text before a call. */
function assignedName(before: string): string | undefined {
  const text = before.trimEnd();
  if (!text.endsWith('=')) return undefined;
  const target = text.slice(text.lastIndexOf('\n') + 1, -1).split(':')[0]!.trimEnd();
  return target.split(/\W/).pop() || undefined;
}

/** A written text with a tag and, after it, a value. Two searches, so that a call that is never closed costs no more. */
function isMarkupText(args: string): boolean {
  const tag = /^\s*[rR]?["']/.test(args) ? args.search(/<[a-zA-Z]/) : -1;
  return tag >= 0 && args.lastIndexOf('{{') > tag;
}

export function pythonEscapingOff(source: string): EscapingOff[] {
  if (!/jinja|autoescape/i.test(source)) return [];
  const code = withoutPythonComments(source);
  const found: EscapingOff[] = [];
  const page = PAGE_RE.test(code);
  const serves = PY_SERVES_RE.test(code);
  const add = (index: number, what: string): void => { found.push({ line: lineAt(code, index), what, fix: PY_FIX }); };
  const off = /\bautoescape\s*=\s*(?:False|None)\b/;

  const environments = pythonNames(code, 'jinja2', PY_ENVIRONMENTS);
  if (environments.length > 0) {
    const calls = callsOf(code, environments.join('|'));
    const escapes = calls.some(c => /\bautoescape\s*=\s*(?!False\b|None\b)\S/.test(c.args));
    for (const call of calls) {
      const switched = off.exec(call.args);
      if (/\bautoescape\s*=/.test(call.args) ? !switched : !serves || /\*\*\w|\*\*\{/.test(call.args)) continue;
      // The templates it reads by name say what it makes. Without one, the file does; but next to an
      // environment that escapes, this one may be meant for plain text.
      const name = assignedName(code.slice(Math.max(0, call.index - 120), call.index));
      // `env.autoescape = True` on a later row; the last such row decides.
      const later = name ? [...code.slice(call.index).matchAll(new RegExp(`(?<!\\w)${name}\\.autoescape\\s*=\\s*(\\w+)`, 'g'))].pop()?.[1] : undefined;
      if (later && later !== 'False' && later !== 'None') continue;
      const read = name ? [...code.matchAll(new RegExp(`(?<!\\w)${name}\\s*\\.\\s*get_template\\(\\s*f?["']([^"'\\n]*)["']`, 'g'))].map(m => m[1]!) : [];
      if (read.length > 0 ? !read.some(t => /\.x?html?\b/i.test(t)) : escapes || !page) continue;
      if (switched) add(call.open + 1 + switched.index, 'The Jinja environment is told not to escape');
      else add(call.index, 'The Jinja environment does not escape unless `autoescape` is set');
    }
  }
  const setups = [
    ...pythonNames(code, 'aiohttp_jinja2', ['setup']),
    ...pythonNames(code, 'sanic_jinja2', ['SanicJinja2']),
    ...pythonNames(code, '(?:starlette|fastapi)', ['Jinja2Templates']),
  ];
  for (const call of setups.length > 0 ? callsOf(code, setups.join('|')) : []) {
    const switched = off.exec(call.args);
    if (switched) add(call.open + 1 + switched.index, 'The page templates are set up without escaping');
  }
  for (const m of code.matchAll(/\.jinja_env\.autoescape\s*=\s*False\b|\.jinja_options\s*\[\s*["']autoescape["']\s*\]\s*=\s*False\b/g)) {
    add(m.index, 'The page templates of the application are set not to escape');
  }
  for (const m of code.matchAll(/\bjinja_options\s*=\s*(?:dict\s*\(|\{)/g)) {
    const open = m.index + m[0].length - 1;
    const switched = /["']?\bautoescape["']?\s*[=:]\s*False\b/.exec(code.slice(open, balancedEnd(code, open)));
    if (switched) add(open + switched.index, 'The page templates of the application are set not to escape');
  }
  if (/["']django\.template\.backends\.|["']BACKEND["']/.test(code)) {
    for (const m of code.matchAll(/["']autoescape["']\s*:\s*False\b/g)) add(m.index, 'The page templates of the project are set not to escape');
  }
  if (/^[ \t]*(?:from|import)\s+tornado\b/m.test(code)) {
    for (const call of callsOf(code, '(?:tornado\\.)?(?:web\\.)?Application|(?:tornado\\.)?(?:template\\.)?(?:Loader|DictLoader)')) {
      const switched = /\bautoescape\s*=\s*None\b/.exec(call.args);
      if (switched) add(call.open + 1 + switched.index, 'The page templates of the application are set not to escape');
    }
  }
  if (serves) {
    const templates = pythonNames(code, 'jinja2', ['Template']);
    for (const call of templates.length > 0 ? callsOf(code, templates.join('|')) : []) {
      if (isMarkupText(call.args) && !/\bautoescape\s*=\s*(?!False\b)/.test(call.args) && printsRaw(call.args)) {
        add(call.index, 'A Jinja `Template` made from a text does not escape');
      }
    }
  }
  return found;
}

// ------------------------------------------------- template blocks (Jinja, Django)

const PRINTED_RE = /\{\{-?\s*([A-Za-z_][\w.]*)\s*((?:\|[^{}|]*)*)-?\}\}/g;
const ESCAPES_RE = /\|\s*(?:e|escape|force_escape|urlencode|tojson|int|float|length|date|time|floatformat|filesizeformat|striptags|slugify|escapejs)\b/;

/** Whether the template text prints a value that no filter escapes. */
function printsRaw(text: string): boolean {
  return [...text.matchAll(PRINTED_RE)].some(m => !ESCAPES_RE.test(m[2]!) && !/^(?:csrf_\w+|forloop\.\w+|loop\.\w+|block\.super)$/.test(m[1]!));
}

/** `{% autoescape off %}` around a printed value, in an HTML template. The page of a mail is not a page of the site. */
export function templateBlocksEscapingOff(code: string, file: string): EscapingOff[] {
  if (!/\{%-?\s*autoescape\s/.test(code) || /e?mail/i.test(file) || isTestFile(file)) return [];
  const text = code.replace(/\{#[^]*?#\}|<!--[^]*?-->/g, m => m.replace(/[^\n]/g, ' '));
  const found: EscapingOff[] = [];
  for (const m of text.matchAll(/\{%-?\s*autoescape\s+(?:off|false|None)\s*-?%\}/gi)) {
    const from = m.index + m[0].length;
    const end = text.slice(from).search(/\{%-?\s*(?:end)?autoescape\b/);
    if (!printsRaw(end < 0 ? text.slice(from) : text.slice(from, from + end))) continue;
    found.push({ line: lineAt(text, m.index), what: 'This part of the page is printed without escaping', fix: 'Remove the block, and mark the one value that is markup with `|safe` once it is cleaned.' });
  }
  return found;
}

// ------------------------------------------------------------ JavaScript

const JS_SERVES_RE = /["'](?:express|koa|fastify|@hapi\/hapi|@nestjs\/common|restify|polka|hono)["']/;
/** `x => x`, `function (x) { return x; }`, `String`, in the form `compact` gives. */
const JS_IDENTITY_RE = /^(?:\(?(\w+)(?::\w+)?\)?(?::\w+)?=>(?:\1(?![\w.[(])|\{return \1;?\})|function ?\w*\((\w+)\)\{return \2;?\}|String(?![\w.(]))/;
/** The text without the blanks that say nothing: one stays between two words. */
const compact = (code: string): string => code.replace(/\s+/g, ' ').replace(/ ?([^\w ]) ?/g, '$1').trim();

const JS_SWITCHES: ReadonlyArray<{ library: RegExp; option: RegExp; engine: string }> = [
  { library: /["']nunjucks["']/, option: /\bautoescape\s*:\s*false\b/, engine: 'Nunjucks' },
  { library: /["']swig(?:-templates)?["']/, option: /\bautoescape\s*:\s*false\b/, engine: 'Swig' },
  { library: /["'](?:eta|squirrelly)["']/, option: /\bautoEscape\s*:\s*false\b/, engine: 'Eta' },
  { library: /["'](?:handlebars(?:\/[\w./]+)?|hbs|express-handlebars|express-hbs)["']/, option: /\bnoEscape\s*:\s*true\b/, engine: 'Handlebars' },
];
/** A text that is not a page: the plain part of a mail, its subject. */
const PLAIN_TEXT_NAME_RE = /text(?!\w*html)|txt|subject|plain|sms|markdown|filename/i;

export function jsEscapingOff(source: string): EscapingOff[] {
  if (!/autoescape\s*:|noEscape\s*:|\bescape\s*[:=]/i.test(source)) return [];
  const code = maskComments(source);
  if (!PAGE_RE.test(code) && !JS_SERVES_RE.test(code)) return [];
  const found: EscapingOff[] = [];
  const add = (index: number, engine: string): void => {
    const row = code.slice(code.lastIndexOf('\n', index) + 1, index);
    // The statement: from the last `;` or blank row, for a call written over several rows.
    const before = code.slice(Math.max(0, index - 200), index);
    const statement = before.slice(Math.max(before.lastIndexOf(';'), before.lastIndexOf('\n\n'), 0));
    if (PLAIN_TEXT_NAME_RE.test(statement) || PLAIN_TEXT_NAME_RE.test(row)) return;
    found.push({ line: lineAt(code, index), what: `${engine} is told not to escape`, fix: 'Leave escaping on, and print the few values that are markup with the raw output tag of the engine once they are cleaned.' });
  };
  for (const { library, option, engine } of JS_SWITCHES) {
    if (!library.test(code)) continue;
    for (const m of code.matchAll(new RegExp(option.source, 'g'))) add(m.index, engine);
  }
  const replaced = [
    { library: /["']ejs["']/, option: /\bescape\s*:/g, engine: 'EJS' },
    { library: /["']mustache["']/, option: /\bmustache\.escape\s*=/gi, engine: 'Mustache' },
  ];
  for (const { library, option, engine } of replaced) {
    if (!library.test(code)) continue;
    for (const m of code.matchAll(option)) {
      const from = m.index + m[0].length;
      if (JS_IDENTITY_RE.test(compact(code.slice(from, from + 200)))) add(m.index, engine);
    }
  }
  return found;
}

// ------------------------------------------------------------------ Java

const JAVA_SERVES_RE = /\bimport\s+(?:static\s+)?(?:javax\.servlet|jakarta\.servlet|javax\.ws\.rs|jakarta\.ws\.rs|org\.springframework\.web|io\.javalin|spark|io\.vertx\.ext\.web|io\.micronaut\.http|play\.mvc)\b/;
const JAVA_SWITCHES: ReadonlyArray<{ library: RegExp; use: RegExp; engine: string }> = [
  { library: /\bfreemarker\./, use: /\.setAutoEscapingPolicy\s*\(\s*(?:\w+\.)*DISABLE_AUTO_ESCAPING_POLICY\b/g, engine: 'FreeMarker' },
  { library: /\bpebble/i, use: /\.autoEscaping\s*\(\s*false\s*\)/g, engine: 'Pebble' },
  { library: /\bcom\.samskivert\.mustache\b/, use: /\.escapeHTML\s*\(\s*false\s*\)/g, engine: 'Mustache' },
  { library: /\bcom\.github\.jknack\.handlebars\b/, use: /\.with\s*\(\s*(?:\w+\.)*EscapingStrategy\.NOOP\b/g, engine: 'Handlebars' },
];

export function javaEscapingOff(source: string): EscapingOff[] {
  if (!/DISABLE_AUTO_ESCAPING_POLICY|autoEscaping|escapeHTML|EscapingStrategy/.test(source)) return [];
  const code = maskComments(source);
  if (!PAGE_RE.test(code) && !JAVA_SERVES_RE.test(code)) return [];
  return JAVA_SWITCHES.filter(s => s.library.test(code)).flatMap(s => [...code.matchAll(s.use)].map(m => ({
    line: lineAt(code, m.index), what: `${s.engine} is told not to escape`, fix: 'Leave escaping on, and print the few values that are markup raw once they are cleaned.',
  })));
}

// -------------------------------------------------------------------- Go

/** The local name of an imported Go package, or undefined. */
function goImportName(code: string, path: string): string | undefined {
  const m = new RegExp(`(?:^|[\\n;(])\\s*(?:import\\s+)?(?:(\\w+)\\s+)?"${path}"`).exec(code);
  return m ? (m[1] ?? path.split('/').pop()) : undefined;
}

/** Rows of the top-level function around `line` (1-based), as gofmt writes them. */
function goFunctionAround(rows: readonly string[], line: number): { from: number; to: number } {
  let from = line - 1;
  while (from > 0 && !/^func\b/.test(rows[from]!)) from--;
  let to = line - 1;
  while (to < rows.length - 1 && !/^\}/.test(rows[to]!)) to++;
  return { from, to };
}

/** Rows that always run before the row at `at`, inside `from`..`at`: those of the blocks around it. */
function rowsAlwaysBefore(rows: readonly string[], from: number, at: number): string[] {
  const indent = (row: string): number => /^\s*/.exec(row)![0].length;
  let level = indent(rows[at]!);
  const out: string[] = [];
  for (let i = at - 1; i > from; i--) {
    const row = rows[i]!;
    if (row.trim() === '') continue;
    const n = indent(row);
    if (n < level) level = n;
    else if (n === level && !/^\s*(?:\}|if\b|for\b|switch\b|case\b|default\b|go\b|defer\b)/.test(row)) out.push(row);
  }
  return out;
}

const GO_LITERAL = '(?:"(?:[^"\\\\\\n]|\\\\.)*"|`[^`]*`|\\d[\\w.]*|true|false|nil)';
const GO_LITERAL_RE = new RegExp(`^${GO_LITERAL}$`);
const GO_COMPOSITE_TYPE_RE = /^&?[\w.[\]*]*(?:struct\s*\{[^{}]*\}|interface\{\})?(?=\{)/;

/** The page gets fixed data only: a literal, or a struct or map of literals. */
function goFixedData(arg: string): boolean {
  if (GO_LITERAL_RE.test(arg)) return true;
  const type = GO_COMPOSITE_TYPE_RE.exec(arg)?.[0];
  if (type === undefined || !arg.endsWith('}')) return false;
  return (splitTopLevel(arg.slice(type.length + 1, -1), ',') ?? [arg]).every(part => {
    const value = part.trim().replace(/^(?:\w+|"[^"\n]*")\s*:/, '').trim();
    return value === '' || GO_LITERAL_RE.test(value);
  });
}

const GO_OTHER_CONTENT_RE = /"Content-Type"\s*,\s*"(?:text\/(?:plain|css|csv|calendar|markdown|yaml|x-[\w-]+)|application\/(?!xhtml)[\w.+-]+)/i;
/** gin `c.Writer`, echo `c.Response()` and its `.Writer`, fiber / fasthttp body writers. */
const GO_FRAMEWORK_WRITER_RE = /^\w+(?:\.Writer|\.Response\(\)(?:\.Writer|\.BodyWriter\(\))?|\.Response\.BodyWriter\(\))$/;
const GO_NOT_A_PAGE_NAME_RE = /\.(?:txt|text|json|ya?ml|toml|csv|js|css|sh|sql|ics|conf|ini|md|xml|service|plist|ps1|bat|go|tf)(?:\.(?:tmpl|tpl|gotmpl|template|gtpl))?"$/i;

export function goEscapingOff(code: string, calls: readonly CallInfo[]): EscapingOff[] {
  const text = goImportName(code, 'text/template');
  if (!text) return [];
  const html = goImportName(code, 'html/template');
  const rows = code.split('\n');
  const found: EscapingOff[] = [];
  for (const call of calls) {
    const args = call.arguments.map(a => (a.expression ?? '').trim());
    const named = call.method_name === 'ExecuteTemplate';
    if (!(named && args.length === 3) && !(call.method_name === 'Execute' && args.length === 2)) continue;
    const receiver = (call.receiver ?? '').trim();
    const line = call.location.line;
    const { from, to } = goFunctionAround(rows, line);
    const body = rows.slice(from, to + 1).join('\n');

    // The engine: the nearest place that says what the template was made with.
    const last = /(?<!\w)\w+$/.exec(receiver)?.[0];
    const madeWith = (scope: string, alias: string): RegExpExecArray | null => {
      if (new RegExp(`(?<!\\w)${alias}\\.\\w+\\(`).test(receiver)) return /[^]*/.exec(receiver);
      if (!last) return null;
      return new RegExp(`(?<!\\w)${last}(?:\\s*,\\s*\\w+)?\\s*(?::=|=|:)\\s*${alias}\\.[^\\n]*|(?<!\\w)${last}\\s+\\*?${alias}\\.Template\\b`).exec(scope);
    };
    const near = madeWith(body, text);
    const made = near ?? (html && madeWith(body, html) ? null : madeWith(code, text));
    if (!made || (!near && html && madeWith(code, html))) continue;

    if (goFixedData(args[args.length - 1]!)) continue;
    if (!goWritesPage(args[0]!, body)) continue;
    const before = rowsAlwaysBefore(rows, from, line - 1).join('\n');
    if (GO_OTHER_CONTENT_RE.test(before) && !/text\/html/i.test(body)) continue;
    if (named && GO_NOT_A_PAGE_NAME_RE.test(args[1]!)) continue;
    if (goTemplateIsNoPage(code, made[0])) continue;
    found.push({
      line,
      what: 'The page is made with `text/template`, which does not escape',
      fix: 'Import `html/template` in its place: it has the same functions and escapes each value for its place in the page.',
    });
  }
  return found;
}

/** The target is the response, or a buffer the same function writes into the response. */
function goWritesPage(target: string, body: string): boolean {
  if (GO_FRAMEWORK_WRITER_RE.test(target)) return true;
  const writers = [...body.matchAll(/(?<!\w)(\w+)(?:\s*,\s*\w+)*\s+http\.ResponseWriter\b/g)].map(m => m[1]!);
  if (writers.includes(target)) return true;
  const buffer = /^&?(\w+)$/.exec(target)?.[1];
  if (!buffer) return false;
  const writer = `(?:${[...writers, '\\w+\\.Writer', '\\w+\\.Response\\(\\)'].join('|')})`;
  return new RegExp(`(?<!\\w)${writer}\\b[^\\n]*(?<!\\w)${buffer}\\.(?:Bytes|String)\\(|(?<!\\w)${buffer}\\.WriteTo\\(\\s*${writer}|\\bio\\.Copy\\(\\s*${writer}\\s*,\\s*&?${buffer}\\b`).test(body)
    || new RegExp(`\\.(?:HTML|HTMLBlob)\\([^\\n]*(?<!\\w)${buffer}\\.(?:Bytes|String)\\(`).test(body);
}

/** The template is written in the file, or named, and is no page or escapes each value itself. */
function goTemplateIsNoPage(code: string, made: string): boolean {
  const files = /\.Parse(?:Files|FS|Glob)\(([^()]*)\)/.exec(made)?.[1]?.split(',').map(a => a.trim()).filter(a => a.startsWith('"'));
  if (files && files.length > 0) return files.every(f => GO_NOT_A_PAGE_NAME_RE.test(f));
  const parsed = /\.Parse\(\s*(`[^`]*`|"(?:[^"\\\n]|\\.)*"|\w+)/.exec(code.slice(code.indexOf(made)))?.[1];
  if (!parsed) return false;
  const text = /^[`"]/.test(parsed) ? parsed : new RegExp(`(?<!\\w)${parsed}\\s*(?:string\\s*)?:?=\\s*(\`[^\`]*\`|"(?:[^"\\\\\\n]|\\\\.)*")`).exec(code)?.[1];
  if (!text) return false;
  const printed = [...text.matchAll(/\{\{([^{}]*)\}\}/g)]
    .map(m => m[1]!.replace(/^-|-$/g, '').trim())
    .filter(p => !/^(?:(?:end|else|if|range|with|template|block|define|break|continue)\b|\/\*)/.test(p));
  if (printed.every(p => /^(?:html|js|urlquery)\s|\|\s*(?:html|js|urlquery)$/.test(p) || /^\$\w+\s*:?=/.test(p))) return !/\{\{-?\s*(?:template|block)\b/.test(text);
  // Without markup, and not starting with a value (which could make the browser read it as a page).
  return !/<[a-zA-Z!]/.test(text) && !/^[`"]\s*\{\{/.test(text);
}

// ------------------------------------------------------------------ Pass

export function escapingOffFinding(file: string, at: EscapingOff): SastFinding {
  return {
    id: `${RULE}-${file}-${at.line}`,
    pass: RULE,
    category: 'security',
    rule_id: RULE,
    cwe: 'CWE-79',
    severity: 'high',
    level: 'warning',
    message: `${at.what}: every value is printed as markup, so a value that a user can set runs as a script in the page of another user.`,
    file,
    line: at.line,
    fix: at.fix,
  };
}

export class TemplateEscapingOffPass implements AnalysisPass<EscapingOff[]> {
  readonly name = RULE;
  readonly category = 'security' as const;

  run(ctx: PassContext): EscapingOff[] {
    const { graph, language, code } = ctx;
    const file = graph.ir.meta.file;
    if (isTestFile(file) || isMinified(file, code)) return [];
    const found = language === 'python' ? pythonEscapingOff(code)
      : language === 'javascript' || language === 'typescript' ? jsEscapingOff(code)
        : language === 'java' ? javaEscapingOff(code)
          : language === 'go' ? goEscapingOff(code, graph.ir.calls)
            : [];
    const lines = new Set<number>();
    for (const at of found) {
      if (lines.has(at.line)) continue;
      lines.add(at.line);
      ctx.addFinding(escapingOffFinding(file, at));
    }
    return found;
  }
}
