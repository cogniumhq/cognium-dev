/**
 * JS/TS: `res.render(view, { name: value })` is `xss` only when the view
 * prints `name` without escaping it (cognium-dev#2006).
 *
 * The call and the view are two files, so the view is looked up among the
 * project's files and `AnalyzerOptions.resources`, and read once:
 *
 * - **safe**: no value handed over is printed raw. The sink is dropped.
 * - **raw**: one is, by `<%- x %>`, `!{x}`, `{{{x}}}` or `| safe`, or escaped
 *   where escaping is not enough (a script, an event handler, the start of a
 *   link; see `js-html-encoder-context.ts`). The finding stays as it is.
 * - **unknown**: the view, or a part it includes, was not found. The finding
 *   stays with half its confidence and {@link VIEW_NOT_READ_TAG}.
 *
 * Read: EJS, Pug, Handlebars / Mustache, Nunjucks and Swig. Only locals written
 * out in the call are judged; `res.render('page', req.body)` stays as it is.
 * Reading takes reports away, so names are followed generously: an alias, a
 * loop variable or a mixin parameter counts as the value it is made of.
 */
import type { CallInfo, CircleIR, TaintPath } from '../types/index.js';
import { HtmlScanner } from './js-html-encoder-context.js';
import { maskJsLiterals } from './js-operand-text.js';

/** On a flow or path into a `res.render` whose view was not among the scanned files. */
export const VIEW_NOT_READ_TAG = 'res-render:view-not-read';
const VIEW_NOT_READ_FACTOR = 0.5;

type Engine = 'ejs' | 'pug' | 'handlebars' | 'nunjucks';
type Verdict = 'safe' | 'raw' | 'unknown';

const ENGINE_OF: Readonly<Record<string, Engine>> = {
  ejs: 'ejs', pug: 'pug', jade: 'pug', hbs: 'handlebars', handlebars: 'handlebars', mustache: 'handlebars',
  njk: 'nunjucks', nunjucks: 'nunjucks', swig: 'nunjucks',
};
const VIEW_FILE = /\.(ejs|pug|jade|hbs|handlebars|mustache|njk|nunjucks|swig|html?)$/i;

/** What one view prints raw, and the other views it takes in. */
interface ViewText {
  raw: Set<string>;
  /** `name` is undefined when it is worked out at run time. */
  includes: Array<{ name: string | undefined; names: string[] }>;
}

interface Views {
  /** Path without its extension, with `/` in front, to the files of that name. */
  files: ReadonlyArray<{ path: string; stem: string; engine: Engine; text: string }>;
  read: Map<string, ViewText | undefined>;
  /** By path: the names a view and the views it takes in print raw. */
  complete: Map<string, ReadonlySet<string> | undefined>;
  /** Engines whose escaping the project switches off. */
  escapingOff: ReadonlySet<Engine>;
  /** An engine is set up whose output tags mean something else. */
  otherEngine: boolean;
}

const NOT_A_VALUE = new Set([
  'if', 'else', 'for', 'of', 'in', 'let', 'var', 'const', 'function', 'return', 'new', 'typeof', 'while', 'switch', 'case', 'break',
  'true', 'false', 'null', 'undefined', 'this', 'not', 'and', 'or', 'is', 'each', 'with', 'set', 'as', 'instanceof', 'async', 'await',
  'JSON', 'Object', 'Array', 'Math', 'String', 'Number', 'Date', 'locals', 'include', 'loop',
]);

/** The names an expression reads, without what stands in its literals and behind its dots. `locals.q` reads `q`. */
function namesIn(expression: string): string[] {
  const masked = maskJsLiterals(expression) ?? expression;
  const names: string[] = [];
  for (const m of masked.matchAll(/(?<![\w$.@])[A-Za-z_$][\w$]*/g)) {
    if (!NOT_A_VALUE.has(m[0])) names.push(m[0]);
  }
  // `locals.q`, `this.q`, `@root.q`, `../q`: the value itself, one step in.
  for (const m of masked.matchAll(/(?:\blocals\.|\bthis\.|@root\.|\bit\.|\.\.\/)([A-Za-z_$][\w$]*)/g)) names.push(m[1]!);
  return names;
}

/** Names bound to each other by a statement of a view: when one is printed raw, all are. */
function spread(raw: Set<string>, statements: readonly string[]): void {
  const groups = statements.map(namesIn);
  const groupsOf = new Map<string, number[]>();
  groups.forEach((group, i) => {
    for (const n of new Set(group)) {
      const at = groupsOf.get(n);
      if (at) at.push(i);
      else groupsOf.set(n, [i]);
    }
  });
  const todo = [...raw];
  const done = new Set<number>();
  for (let name = todo.pop(); name !== undefined; name = todo.pop()) {
    for (const i of groupsOf.get(name) ?? []) {
      if (done.has(i)) continue;
      done.add(i);
      for (const n of groups[i]!) if (!raw.has(n)) { raw.add(n); todo.push(n); }
    }
  }
}

/**
 * The tags of a template in order, each with the markup before it. `closers`
 * has the end of each tag `open` finds. Reading stops at a tag that is never
 * closed, as the engine does.
 */
function* tagsOf(text: string, closers: Readonly<Record<string, string>>, open: RegExp): Generator<{ before: string; open: string; body: string }> {
  let at = 0;
  for (;;) {
    open.lastIndex = at;
    const m = open.exec(text);
    if (!m) return;
    const from = m.index + m[0].length;
    const close = closers[m[0]]!;
    const to = text.indexOf(close, from);
    if (to < 0) return;
    yield { before: text.slice(at, m.index), open: m[0], body: text.slice(from, to) };
    at = to + close.length;
  }
}

/** Does a statement hand a value on: an assignment, a loop, a function with parameters? */
const BINDS = /(?<![=!<>])=(?!=)|=>|\bfunction\b|\bfor\b/;

const quotedName = (text: string): string | undefined => /^(['"`])([^'"`$\n]+)\1/.exec(text.trimStart())?.[2];

/** `<%= x %>`, `<%- x %>` and `<% … %>`. */
function readEjs(text: string): ViewText | undefined {
  // Another delimiter (`<?= x ?>`): its tags are not read.
  if (/<[?$][-=]/.test(text)) return undefined;
  const view: ViewText = { raw: new Set(), includes: [] };
  const statements: string[] = [];
  const html = new HtmlScanner();
  for (const tag of tagsOf(text, { '<%': '%>' }, /<%/g)) {
    html.feed(tag.before);
    const kind = /^[-=_#%]/.exec(tag.body)?.[0] ?? '';
    const body = tag.body.slice(kind.length).replace(/[-_]$/, '').trim();
    if (kind === '#' || kind === '%') continue;
    if (kind !== '=' && /^include(?![\w$])/.test(body)) {
      const rest = body.slice('include'.length).trimStart();
      if (rest.startsWith('(')) {
        const end = rest.lastIndexOf(')');
        const args = rest.slice(1, end);
        view.includes.push({ name: quotedName(args), names: namesIn(args) });
        for (const n of namesIn(rest.slice(end + 1))) view.raw.add(n);
      } else view.includes.push({ name: rest, names: [] });
      continue;
    }
    if (kind === '-' || kind === '=') {
      if (kind === '-' || html.encodingIsNotEnough()) for (const n of namesIn(body)) view.raw.add(n);
      html.feed('x');
    } else if (BINDS.test(maskJsLiterals(body) ?? body)) statements.push(body);
  }
  spread(view.raw, statements);
  return view;
}

/** Filters that leave an escaped output escaped. Any other one may mark its result as safe. */
const KEEPS_ESCAPING = new Set([
  'escape', 'e', 'trim', 'upper', 'lower', 'title', 'capitalize', 'default', 'd', 'length', 'first', 'last', 'join', 'round', 'int', 'float',
  'string', 'truncate', 'replace', 'reverse', 'sort', 'date', 'dump', 'json', 'url_encode', 'urlencode', 'striptags', 'abs', 'wordcount',
]);

/** `{{ x }}`, `{{ x | safe }}` and `{% … %}` of Nunjucks and Swig. */
function readNunjucks(text: string): ViewText {
  const view: ViewText = { raw: new Set(), includes: [] };
  const statements: string[] = [];
  const html = new HtmlScanner();
  const escapes = !/\bautoescape (?:false|off)\b/.test(text);
  for (const tag of tagsOf(text, { '{{': '}}', '{%': '%}', '{#': '#}' }, /\{[{%#]/g)) {
    html.feed(tag.before);
    const body = tag.body.replace(/^-/, '').replace(/-$/, '').trim();
    if (tag.open === '{{') {
      const [value = '', ...filters] = (maskJsLiterals(body) ?? body).split('|').map(part => part.trim());
      // What a function returns may be marked as safe.
      const plain = escapes && !value.includes('(') && filters.every(f => KEEPS_ESCAPING.has(/^\w*/.exec(f)![0]));
      if (!plain || html.encodingIsNotEnough()) for (const n of namesIn(body)) view.raw.add(n);
      html.feed('x');
    } else if (tag.open === '{%') {
      const word = /^[a-z]*/i.exec(body)![0];
      const rest = body.slice(word.length);
      if (/^(?:include|extends|import|from)$/.test(word)) view.includes.push({ name: quotedName(rest), names: [] });
      else if (/^(?:for|set|with|macro|call|filter)$/.test(word)) statements.push(rest);
    }
  }
  spread(view.raw, statements);
  return view;
}

/** How a Handlebars tag ends; a comment that starts with `--` may hold `}}`. */
const HANDLEBARS_CLOSERS = {
  '{{!--': '--', '{{~!--': '--', '{{!': '}}', '{{~!': '}}', '{{{': '}}}', '{{~{': '}~}}', '{{': '}}', '{{~': '}}',
};

/** `{{x}}`, `{{{x}}}`, `{{&x}}` and the blocks of Handlebars and Mustache. */
function readHandlebars(text: string): ViewText {
  const view: ViewText = { raw: new Set(), includes: [] };
  const html = new HtmlScanner();
  /** The values the open blocks walk: `{{#each items}}{{{name}}}{{/each}}` prints `items`. */
  const open: Array<{ names: string[]; added: boolean }> = [];
  const addRaw = (names: readonly string[]): void => {
    for (const n of names) view.raw.add(n);
    // A block inside an added one was opened later, so the walk ends at the first added one.
    for (let i = open.length - 1; i >= 0 && !open[i]!.added; i--) {
      open[i]!.added = true;
      for (const n of open[i]!.names) view.raw.add(n);
    }
  };
  for (const tag of tagsOf(text, HANDLEBARS_CLOSERS, /\{\{~?(?:!--|!|\{)?/g)) {
    html.feed(tag.before);
    if (tag.open.includes('!')) continue;
    if (tag.open === '{{{' || tag.open === '{{~{') { addRaw(namesIn(tag.body)); html.feed('x'); continue; }
    const inner = tag.body.replace(/~$/, '').trim();
    const kind = /^[#/^>&*]/.exec(inner)?.[0] ?? '';
    const body = inner.slice(kind.length).trim();
    const [head = '', ...rest] = body.split(/\s+/);
    if (kind === '/') open.pop();
    else if (kind === '#' || (kind === '^' && body !== '')) {
      const builtin = /^(?:if|unless|each|with)$/.test(head);
      const names = namesIn(builtin ? rest.join(' ') : body);
      // A block helper of the project gets its arguments and may print them as they are.
      if (!builtin && rest.length > 0) addRaw(names);
      open.push({ names: /^(?:if|unless)$/.test(head) ? [] : names, added: false });
    } else if (kind === '>') {
      view.includes.push({ name: quotedName(body) ?? (head.startsWith('(') ? undefined : head), names: rest.flatMap(part => namesIn(part.slice(part.indexOf('=') + 1))) });
    } else if (kind === '&') { addRaw(namesIn(body)); html.feed('x'); }
    else if (body !== '' && head !== 'else') {
      // `{{helper x}}`: what a helper returns may be marked as safe.
      if (rest.length > 0 || html.encodingIsNotEnough()) addRaw(namesIn(body));
      html.feed('x');
    }
  }
  return view;
}

/** Attributes where an escaped value still runs, or is a whole link. */
const PUG_ATTRIBUTE = /(?<![\w-])(on[a-z]+|style|srcdoc|href|src|action|formaction|data|poster|srcset|xlink:href)['"]? ?!?=(?!=)/gi;
/** A value that starts with fixed text: `'/p/' + id`, `` `/p/${id}` ``. */
const PUG_LINK_START = /^(?:(['"])(?!\1)|`[^`$])/;
/** Longest row of a Pug view that is read. */
const MAX_ROW = 2000;

/** What stands in each `#{ … }`, `!{ … }` or `&attributes( … )` of a row; `opener` ends with the bracket. */
function bracketed(row: string, opener: string): string[] {
  const found: string[] = [];
  const up = opener[opener.length - 1]!;
  const down = up === '(' ? ')' : '}';
  for (let at = row.indexOf(opener); at >= 0;) {
    const from = at + opener.length;
    let to = from;
    for (let depth = 1; to < row.length; to++) {
      if (row[to] === up) depth++;
      else if (row[to] === down && --depth === 0) break;
    }
    found.push(row.slice(from, to));
    at = row.indexOf(opener, to);
  }
  return found;
}

/** Pug, a row at a time: only the rows that print or bind a value matter. */
function readPug(text: string): ViewText {
  const view: ViewText = { raw: new Set(), includes: [] };
  const statements: string[] = [];
  const addRaw = (...code: string[]): void => { for (const c of code) for (const n of namesIn(c)) view.raw.add(n); };
  /** The indentation of an open `script.` / `style.` or `-` block. */
  let block: { indent: number; code: boolean } | undefined;
  for (const row of text.split('\n')) {
    const line = row.trim();
    if (line === '') continue;
    const indent = row.length - row.trimStart().length;
    if (block && indent <= block.indent) block = undefined;
    // No one writes such a row: every name in it counts as printed raw.
    if (line.length > MAX_ROW) { addRaw(line); continue; }
    if (block) {
      if (block.code) statements.push(line);
      else addRaw(...bracketed(line, '#{'), ...bracketed(line, '!{'));
      continue;
    }
    if (line.startsWith('//')) continue;
    if (/^(?:include|extends)\b/.test(line)) {
      // `include:markdown-it a.md` and `include a.css` are taken in as they are.
      const name = line.slice(line.search(/\s|$/)).trim();
      if (!/\.\w+$/.test(name) || /\.(?:pug|jade)$/.test(name)) view.includes.push({ name, names: [] });
      continue;
    }
    addRaw(...bracketed(line, '!{'), ...bracketed(line, '&attributes('));
    // Markup written into the text of a row: its attributes are not read.
    if (/<[a-z]/i.test(line)) addRaw(...bracketed(line, '#{'));
    if (line === '-') { block = { indent, code: true }; continue; }
    if (/^(?:-|(?:each|for|while|case|when|mixin)\b|\+)/.test(line)) statements.push(line);
    if (/^(?:-|(?:each|for|while|case|when|mixin|if|else|unless)\b)/.test(line)) continue;
    const masked = maskJsLiterals(line) ?? line;
    const unescaped = /!=(?!=)/.exec(masked);
    if (unescaped) addRaw(line.slice(unescaped.index + 2));
    for (const m of line.matchAll(PUG_ATTRIBUTE)) {
      const value = line.slice(m.index + m[0].length).trimStart();
      if (/^(?:on|style|srcdoc)/i.test(m[1]!) || !PUG_LINK_START.test(value)) addRaw(value);
    }
    if (/^(?:script|style)\b/.test(line)) {
      if (line.endsWith('.')) block = { indent, code: false };
      else addRaw(...bracketed(line, '#{'), masked.includes('=') ? line.slice(masked.lastIndexOf('=') + 1) : '');
    }
  }
  spread(view.raw, statements);
  return view;
}

const READERS: Readonly<Record<Engine, (text: string) => ViewText | undefined>> = {
  ejs: readEjs, pug: readPug, handlebars: readHandlebars, nunjucks: readNunjucks,
};

const slashed = (path: string): string => `/${path.replace(/\\/g, '/').replace(/^(?:\.?\/)+/, '')}`;

function collectViews(files: Iterable<readonly [string, string]>, resources: ReadonlyMap<string, string> | undefined, code: readonly string[]): Views {
  const setup = code.filter(c => /\bengine\b|autoescape|noEscape|nunjucks|swig/.test(c)).join('\n');
  const registered = [...setup.matchAll(/\.engine ?\(/g)].map(m => setup.slice(m.index, m.index + 300).split(';')[0]!).join('\n');
  // `.html` belongs to the engine registered for it.
  const html: Engine | undefined = /nunjucks|swig/i.test(setup) ? 'nunjucks'
    : /html/.test(registered) ? (/\bejs\b/.test(registered) ? 'ejs' : /handlebars|hbs|mustache|hogan/i.test(registered) ? 'handlebars' : undefined) : undefined;
  const views: Array<Views['files'][number]> = [];
  const seen = new Set<string>();
  for (const [file, text] of [...files, ...(resources ?? [])]) {
    const ext = VIEW_FILE.exec(file)?.[1]!.toLowerCase();
    if (ext === undefined) continue;
    const engine = ENGINE_OF[ext] ?? html;
    const path = slashed(file);
    if (engine === undefined || seen.has(path)) continue;
    seen.add(path);
    views.push({ path, stem: path.slice(0, -ext.length - 1), engine, text });
  }
  const escapingOff = new Set<Engine>();
  if (/\bautoescape ?: ?(?:false|!1|0)/.test(setup)) escapingOff.add('nunjucks');
  if (/\bnoEscape ?: ?(?:true|!0|1)/.test(setup)) escapingOff.add('handlebars');
  return { files: views, read: new Map(), complete: new Map(), escapingOff, otherEngine: /underscore|lodash|twig|\bdot\b|\beta\b|marko|squirrelly/i.test(registered) };
}

/** The files `name` can mean. An Express view may also be the `index` of a folder. */
function viewsNamed(views: Views, name: string): Views['files'] {
  const wanted = slashed(name.replace(/^(?:\.{1,2}\/)+/, ''));
  const exact = views.files.filter(v => v.path.endsWith(wanted));
  if (exact.length > 0) return exact;
  const stems = views.files.filter(v => v.stem.endsWith(wanted));
  return stems.length > 0 ? stems : views.files.filter(v => v.stem.endsWith(`${wanted}/index`));
}

/** What `view` prints raw itself; read once. Undefined when its tags are not known. */
function readOnce(views: Views, view: Views['files'][number]): ViewText | undefined {
  if (!views.read.has(view.path)) views.read.set(view.path, READERS[view.engine](view.text));
  return views.read.get(view.path);
}

/** The names `view` prints raw, with those of the views it takes in. Undefined when one of them was not read. */
function rawNames(views: Views, view: Views['files'][number]): ReadonlySet<string> | undefined {
  if (!views.complete.has(view.path)) views.complete.set(view.path, rawNamesWithParts(views, view));
  return views.complete.get(view.path);
}

function rawNamesWithParts(views: Views, view: Views['files'][number]): ReadonlySet<string> | undefined {
  const all = new Set<string>();
  /** For each view taken in: who takes it in, and with which values. */
  const takers = new Map<string, Array<{ by: string; names: string[] }>>();
  const reached = new Map([[view.path, view]]);
  for (const file of reached.values()) {
    const own = readOnce(views, file);
    if (!own) return undefined;
    for (const n of own.raw) all.add(n);
    for (const include of own.includes) {
      const parts = include.name === undefined ? [] : viewsNamed(views, include.name);
      if (parts.length === 0) return undefined;
      for (const part of parts) {
        reached.set(part.path, part);
        const known = takers.get(part.path);
        if (known) known.push({ by: file.path, names: include.names });
        else takers.set(part.path, [{ by: file.path, names: include.names }]);
      }
    }
  }
  // A part that prints something raw may print the values it is given under another name.
  const printing = new Set([...reached.keys()].filter(path => views.read.get(path)!.raw.size > 0));
  for (const path of printing) {
    for (const { by, names } of takers.get(path) ?? []) {
      for (const n of names) all.add(n);
      printing.add(by);
    }
  }
  return all;
}

/** A page around every view (`layout.ejs`, `layouts/main.hbs`): it gets the same values. */
const LAYOUT = /\/(?:layouts?|_layout)$|\/layouts\/[^/]+$/;

/** `{ a: x, b }` as its names, without those given a constant. Undefined for anything that is not written out. */
function localsOf(expression: string): string[] | undefined {
  const text = expression.trim();
  const masked = maskJsLiterals(text);
  if (masked === undefined || !masked.startsWith('{') || !masked.endsWith('}') || /\/[/*]/.test(masked)) return undefined;
  const names: string[] = [];
  let depth = 0;
  let from = 1;
  for (let i = 1; i < masked.length; i++) {
    const c = masked[i]!;
    if (depth === 0 && (c === ',' || i === masked.length - 1)) {
      const colon = masked.slice(from, i).indexOf(':');
      const entry = text.slice(from, colon < 0 ? i : from + colon).trim();
      const value = colon < 0 ? '' : text.slice(from + colon + 1, i).trim();
      from = i + 1;
      if (entry === '' && value === '') continue;
      const key = /^(?:(['"])([\w$-]+)\1|([A-Za-z_$][\w$]*))$/.exec(entry);
      if (!key) return undefined;
      const constant = /^(?:'[^'\\\n]*'|"[^"\\\n]*"|[\d.]+|true|false|null|undefined)$/.test(value);
      if (!constant) names.push(key[2] ?? key[3]!);
    } else if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') depth--;
  }
  return names;
}

function judge(call: CallInfo, views: Views): Verdict {
  if (views.otherEngine) return 'raw';
  const view = call.arguments.find(a => a.position === 0);
  const values = call.arguments.find(a => a.position === 1);
  const names = localsOf(values?.expression ?? '');
  if (!names) return 'raw';
  const name = quotedName(view?.expression ?? '') !== undefined ? view?.literal ?? undefined : undefined;
  const found = name ? viewsNamed(views, name) : [];
  if (found.length === 0) return 'unknown';
  let verdict: Verdict = 'safe';
  for (const file of found) {
    if (views.escapingOff.has(file.engine)) return 'raw';
    const raw = rawNames(views, file);
    if (!raw) verdict = 'unknown';
    else if (names.some(n => raw.has(n))) return 'raw';
    const around = views.files.filter(v => v.engine === file.engine && v.path !== file.path && LAYOUT.test(v.stem));
    if (around.some(v => { const layout = rawNames(views, v); return layout !== undefined && names.some(n => layout.has(n)); })) return 'raw';
  }
  return verdict;
}

type Analysed = { file: string; analysis: CircleIR };

const isJs = (a: CircleIR): boolean => a.meta.language === 'javascript' || a.meta.language === 'typescript';
const isRender = (s: { type: string; method?: string }): boolean => s.type === 'xss' && s.method === 'render';

/**
 * Drops the `res.render` sinks whose view escapes what it gets, with the flows
 * into them. With `project`, a sink whose view was not read loses half its
 * confidence, and the rows of those sinks are returned by file.
 */
export function judgeRenderedViews(
  fileAnalyses: readonly Analysed[],
  files: ReadonlyArray<{ filePath: string; code: string }>,
  resources: ReadonlyMap<string, string> | undefined,
  project: boolean,
): Map<string, Set<number>> {
  const notRead = new Map<string, Set<number>>();
  const holding = fileAnalyses.filter(f => isJs(f.analysis) && f.analysis.taint.sinks.some(isRender));
  if (holding.length === 0) return notRead;
  const code = files.filter(f => /\.[cm]?[jt]sx?$/i.test(f.filePath)).map(f => f.code);
  const views = collectViews(files.filter(f => VIEW_FILE.test(f.filePath)).map(f => [f.filePath, f.code] as const), resources, code);
  if (!project && views.files.length === 0) return notRead;

  for (const { file, analysis } of holding) {
    const { sinks, flows } = analysis.taint;
    const dropped = new Set<number>();
    const unknown = new Set<number>();
    // In place: the project graph holds the same arrays.
    for (let at = sinks.length - 1; at >= 0; at--) {
      const sink = sinks[at]!;
      if (!isRender(sink)) continue;
      const calls = analysis.calls.filter(c => c.location.line === sink.line && c.method_name === 'render'
        && (sink.callColumn === undefined || c.location.column === undefined || c.location.column === sink.callColumn));
      const verdicts = calls.map(c => judge(c, views));
      if (verdicts.length === 0 || verdicts.includes('raw')) continue;
      if (verdicts.includes('unknown')) {
        if (project) { unknown.add(sink.line); sink.confidence *= VIEW_NOT_READ_FACTOR; }
        continue;
      }
      dropped.add(sink.line);
      sinks.splice(at, 1);
    }
    const others = new Set(sinks.filter(s => s.type === 'xss').map(s => `${s.line}:${s.method === 'render' && unknown.has(s.line) ? 'unknown' : 'kept'}`));
    for (let at = (flows?.length ?? 0) - 1; at >= 0; at--) {
      const flow = flows![at]!;
      if (flow.sink_type !== 'xss' || others.has(`${flow.sink_line}:kept`)) continue;
      if (others.has(`${flow.sink_line}:unknown`)) lower(flow);
      else if (dropped.has(flow.sink_line)) flows!.splice(at, 1);
    }
    for (const line of unknown) if (!others.has(`${line}:kept`)) notRead.set(file, (notRead.get(file) ?? new Set()).add(line));
  }
  return notRead;
}

function lower(item: { confidence: number; tags?: string[] }): void {
  if (item.tags?.includes(VIEW_NOT_READ_TAG)) return;
  item.confidence *= VIEW_NOT_READ_FACTOR;
  item.tags = [...(item.tags ?? []), VIEW_NOT_READ_TAG];
}

/** The same for the project's paths into the sinks `judgeRenderedViews` returned. */
export function lowerPathsToUnreadViews(paths: readonly TaintPath[], notRead: ReadonlyMap<string, ReadonlySet<number>>): void {
  for (const path of paths) if (path.sink.type === 'xss' && notRead.get(path.sink.file)?.has(path.sink.line)) lower(path);
}
