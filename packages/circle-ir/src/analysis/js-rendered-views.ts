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
 * loop variable or a mixin parameter counts as the value it is made of, also
 * from one view to the next, and a raw print that names no local counts as
 * printing all of them.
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

/** In a set of names: every local, as in `<%- JSON.stringify(locals) %>`. */
const EVERYTHING = '*';

/** What one view prints, and the other views it takes in. */
interface ViewText {
  raw: Set<string>;
  /** Printed escaped: not enough when the view is taken in inside a script. */
  escaped: Set<string>;
  /** For each statement, the names it binds to each other. */
  groups: string[][];
  includes: Include[];
}

interface Include {
  /** Undefined when it is worked out at run time. */
  name: string | undefined;
  /** The values handed over. */
  names: string[];
  /** It stands where escaping is not enough. */
  inCode?: boolean;
}

interface View { path: string; stem: string; engine: Engine; text: string }

/** What a view and all the views it takes in print raw. */
interface Printed {
  raw: ReadonlySet<string>;
  /** A view it takes in was not found, or has tags that are not known. */
  partly: boolean;
}

interface Views {
  files: readonly View[];
  /** The same by the last part of the path, with and without its extension; `a/index` also as `a`. */
  byName: ReadonlyMap<string, View[]>;
  /** By path, and by engine and path without the extension. */
  byPath: ReadonlyMap<string, View>;
  /** Pages that may stand around every view. */
  layouts: readonly View[];
  named: Map<string, readonly View[]>;
  read: Map<string, ViewText | undefined>;
  printed: Map<string, Printed>;
  /** What is left to spend on views that take in each other; then the calls stay as they are. */
  budget: number;
  /** Engines whose escaping the project switches off. */
  escapingOff: ReadonlySet<Engine>;
  /** An engine is set up whose output tags mean something else. */
  otherEngine: boolean;
  /** The words in `app.set('views', …)` and `nunjucks.configure(…, {`. */
  roots: ReadonlySet<string>;
}

const BUDGET = 300_000;

const newView = (): ViewText => ({ raw: new Set(), escaped: new Set(), groups: [], includes: [] });
const addTo = (set: Set<string>, names: Iterable<string>): void => { for (const n of names) set.add(n); };

const NOT_A_VALUE = new Set([
  'if', 'else', 'for', 'of', 'in', 'let', 'var', 'const', 'function', 'return', 'new', 'typeof', 'while', 'switch', 'case', 'break',
  'true', 'false', 'null', 'undefined', 'this', 'not', 'and', 'or', 'is', 'each', 'with', 'set', 'as', 'instanceof', 'async', 'await',
  'JSON', 'Object', 'Array', 'Math', 'String', 'Number', 'Date', 'locals', 'include', 'loop',
]);

/** The names an expression reads, without what stands in its literals and behind its dots. `locals.q` reads `q`. */
function namesIn(expression: string): string[] {
  const masked = (maskJsLiterals(expression) ?? expression).replaceAll('...', ' ');
  const names: string[] = [];
  for (const m of masked.matchAll(/(?<![\w$.@])[A-Za-z_$][\w$]*/g)) {
    if (!NOT_A_VALUE.has(m[0])) names.push(m[0]);
    // `locals` itself, or `locals[key]`.
    else if (m[0] === 'locals' && !/^\??\.\w/.test(masked.slice(m.index + 6, m.index + 9))) names.push(EVERYTHING);
  }
  // `locals.q`, `this.q`, `@root.q`, `../q`: the value itself, one step in.
  for (const m of masked.matchAll(/(?:\blocals\??\.|\bthis\.|@root\.|\bit\.|\.\.\/)([A-Za-z_$][\w$]*)/g)) names.push(m[1]!);
  return names;
}

/** The names a raw print reads. `this` is all there is. */
function rawNamesIn(expression: string): string[] {
  const names = namesIn(expression);
  if (/\b(?:this|arguments)\b(?!\.\w)/.test(maskJsLiterals(expression) ?? expression)) names.push(EVERYTHING);
  return names;
}

/** Names bound to each other by a statement: when one is printed raw, all are. */
function spread(raw: Set<string>, groups: readonly string[][]): void {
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

/** A call that is a statement (`h.show(x)`, `rows.forEach(show)`), or one of a plain name: the function may be one of the view that prints. */
const CALLS = /(?:^|[;{}])\s*[\w$.]+ ?\(|(?<![\w$.])[A-Za-z_$][\w$]* ?\(/g;
const NOT_A_CALL = /(?<![\w$.])(?:if|while|switch|catch|else|return|typeof|include) ?\($/;
const callsOn = (masked: string): boolean => [...masked.matchAll(CALLS)].some(m => !NOT_A_CALL.test(m[0]));

/** Does a statement hand a value on: an assignment, a loop, a function with parameters, a list that is added to? */
const BINDS = /(?<![=!<>])=(?!=)|=>|\bfunction\b|\bfor\b|\.(?:push|unshift|set|add|append|concat|assign)\b/;

const quotedName = (text: string): string | undefined => /^(['"`])([^'"`$\n]+)\1/.exec(text.trimStart())?.[2];

/** Where the bracket that opens before `from` closes, or the end. */
function closing(masked: string, from: number, up: string, down: string): number {
  let depth = 1;
  for (let i = from; i < masked.length; i++) {
    if (masked[i] === up) depth++;
    else if (masked[i] === down && --depth === 0) return i;
  }
  return masked.length;
}

/** Takes the calls that take in a view from the front of `<%- include('a') + include('b') %>`; returns what is left. */
function takeIncludes(body: string, view: ViewText, inCode: boolean): string {
  const masked = maskJsLiterals(body) ?? body;
  let at = 0;
  for (;;) {
    const m = /^(?:[\s+;]|await\s)*(include|partial|layout|extend)\s*\(/.exec(masked.slice(at, at + 200));
    if (!m) break;
    const from = at + m[0].length;
    const to = closing(masked, from, '(', ')');
    const args = body.slice(from, to);
    const name = quotedName(args.slice(0, 300));
    const rest = args.slice(name === undefined ? 0 : args.indexOf(name) + name.length + 1).replace(/^\s*,/, '').trim();
    const names = rest === 'locals' ? [] : namesIn(rest);
    // `partial('row', rows)` hands over each row as `row`.
    if (m[1] === 'partial' && name !== undefined) view.groups.push([...names, ...namesIn(name.slice(name.lastIndexOf('/') + 1))]);
    view.includes.push({ name, names, inCode });
    at = to + 1;
  }
  return body.slice(at);
}

/** `<%= x %>`, `<%- x %>` and `<% … %>`. */
function readEjs(text: string): ViewText | undefined {
  // Another delimiter (`<?= x ?>`): its tags are not read.
  if (/<[?$][-=]/.test(text)) return undefined;
  const view = newView();
  const html = new HtmlScanner();
  // `<%%` and `%%>` are the marks themselves as text.
  for (const tag of tagsOf(text.replaceAll('%%>', '%% >'), { '<%': '%>' }, /<%(?!%)/g)) {
    html.feed(tag.before);
    const kind = /^[-=_#]/.exec(tag.body)?.[0] ?? '';
    if (kind === '#') continue;
    const body = tag.body.slice(kind.length).replace(/[-_]$/, '').trim();
    const inCode = html.encodingIsNotEnough();
    if (kind === '=') {
      addTo(inCode ? view.raw : view.escaped, inCode ? rawNamesIn(body) : namesIn(body));
      html.feed('x');
      continue;
    }
    if (/^include\s+[^\s(]/.test(body)) { view.includes.push({ name: body.slice('include'.length).trim(), names: [], inCode }); continue; }
    const rest = takeIncludes(body, view, inCode);
    if (kind === '-') {
      addTo(view.raw, rawNamesIn(rest));
      html.feed('x');
    } else {
      // `__append` is what a tag that prints is turned into.
      if (/\b__append\b/.test(rest)) addTo(view.raw, rawNamesIn(rest));
      const masked = maskJsLiterals(rest) ?? rest;
      if (BINDS.test(masked) || callsOn(masked)) view.groups.push(namesIn(rest));
    }
    // An `include` further in, as in `<% rows.forEach(r => include('row', { r })) %>`.
    if (/\b(?:include|partial) ?\(/.test(rest)) view.includes.push({ name: undefined, names: namesIn(rest) });
  }
  return view;
}

/** Filters that leave an escaped output escaped. Any other one may mark its result as safe. */
const KEEPS_ESCAPING = new Set([
  'escape', 'e', 'trim', 'upper', 'lower', 'title', 'capitalize', 'default', 'd', 'length', 'first', 'last', 'join', 'round', 'int', 'float',
  'string', 'truncate', 'replace', 'reverse', 'sort', 'dump', 'url_encode', 'urlencode', 'striptags', 'abs', 'wordcount',
]);

/** `{{ x }}`, `{{ x | safe }}` and `{% … %}` of Nunjucks and Swig. */
function readNunjucks(text: string): ViewText {
  const view = newView();
  const html = new HtmlScanner();
  const escapes = [...text.matchAll(/\bautoescape\b/g)].every(m => /^\s+(?:true|on)\b/.test(text.slice(m.index + 10, m.index + 40)));
  for (const tag of tagsOf(text, { '{{': '}}', '{%': '%}', '{#': '#}' }, /\{[{%#]/g)) {
    html.feed(tag.before);
    const body = tag.body.replace(/^-/, '').replace(/-$/, '').trim();
    if (tag.open === '{{') {
      const masked = maskJsLiterals(body);
      const [value = '', ...filters] = (masked ?? body).split('|').map(part => part.trim());
      // What a function returns may be marked as safe.
      const plain = escapes && !value.includes('(') && filters.every(f => KEEPS_ESCAPING.has(/^\w*/.exec(f)![0]));
      // A string that does not end: the tag goes on behind a `}}` in it.
      if (masked === undefined) view.raw.add(EVERYTHING);
      else if (!plain || html.encodingIsNotEnough()) addTo(view.raw, rawNamesIn(body));
      else addTo(view.escaped, namesIn(body));
      html.feed('x');
    } else if (tag.open === '{%') {
      const word = /^[a-z]*/i.exec(body)![0];
      const rest = body.slice(word.length);
      if (/^(?:include|extends|import|from)$/.test(word)) {
        // Swig: `{% include "row" with item %}`, `… with { v: item } only`.
        view.includes.push({ name: quotedName(rest), names: word === 'include' ? namesIn(rest) : [], inCode: html.encodingIsNotEnough() });
      } else if (/^(?:for|set|with|macro|call|filter)$/.test(word)) view.groups.push(namesIn(rest));
    }
  }
  return view;
}

const HANDLEBARS_CLOSERS = { '{{!--': '--}}', '{{!': '}}', '{{{': '}}}', '{{': '}}' };

/** `{{x}}`, `{{{x}}}`, `{{&x}}` and the blocks of Handlebars and Mustache. */
function readHandlebars(text: string): ViewText | undefined {
  // `{{=<% %>=}}`: other tags from here on.
  if (/\{\{=/.test(text)) return undefined;
  const view = newView();
  const html = new HtmlScanner();
  /** The values the open blocks walk: `{{#each items}}{{{name}}}{{/each}}` prints `items`. */
  const open: Array<{ names: string[]; added: boolean }> = [];
  /** How many of them walk a value. */
  let walking = 0;
  const openBlock = (names: string[]): void => { open.push({ names, added: false }); if (names.length > 0) walking++; };
  const closeBlock = (): void => { if ((open.pop()?.names.length ?? 0) > 0) walking--; };
  const addBlocks = (): void => {
    // A block inside an added one was opened later, so the walk ends at the first added one.
    for (let i = open.length - 1; i >= 0 && !open[i]!.added; i--) {
      open[i]!.added = true;
      addTo(view.raw, open[i]!.names);
    }
  };
  const print = (expression: string, raw: boolean): void => {
    // `this` and `.` are what the open block walks, or else all there is.
    const names = namesIn(expression);
    const whole = /(?<![\w./])(?:this|\.|@root|\.\.)(?![\w./])/.test(maskJsLiterals(expression) ?? expression);
    if (whole && walking === 0) names.push(EVERYTHING);
    addTo(raw ? view.raw : view.escaped, names);
    if (raw) addBlocks();
    else if (names.length === 0) for (const b of open.slice(-20)) addTo(view.escaped, b.names);
  };
  const include = (body: string): void => {
    const [head = '', ...rest] = body.split(/\s+/);
    // What the caller of this view puts between its own tags.
    if (head === '@partial-block') return;
    const names = rest.flatMap(part => namesIn(part.slice(part.indexOf('=') + 1)));
    // The part sees the values of the open blocks: of too many, all.
    if (open.length > 20) names.push(EVERYTHING);
    else for (const b of open) names.push(...b.names);
    view.includes.push({ name: quotedName(body) ?? (head.startsWith('(') ? undefined : head), names, inCode: html.encodingIsNotEnough() });
  };
  // `{{~x~}}` only takes away white space.
  const source = text.replaceAll('{{~', '{{').replaceAll('~}}', '}}');
  for (const tag of tagsOf(source, HANDLEBARS_CLOSERS, /\{\{(?:!--|!|\{)?/g)) {
    html.feed(tag.before);
    if (tag.open.includes('!')) continue;
    if (tag.open === '{{{') { print(tag.body, true); html.feed('x'); continue; }
    const inner = tag.body.trim();
    const kind = /^[#/^>&*]/.exec(inner)?.[0] ?? '';
    const body = inner.slice(kind.length).trim();
    const [head = '', ...rest] = body.split(/\s+/);
    if (kind === '/') closeBlock();
    else if (kind === '#' && body.startsWith('>')) {
      include(body.slice(1).trim());
      openBlock([]);
    } else if (kind === '#' || (kind === '^' && body !== '')) {
      const builtin = /^(?:if|unless|each|with)$/.test(head);
      const names = namesIn(builtin ? rest.join(' ') : body);
      // A block helper of the project gets its arguments and may print them as they are.
      if (!builtin && rest.length > 0) print(body, true);
      openBlock(/^(?:if|unless)$/.test(head) ? [] : names);
    } else if (kind === '>') include(body);
    else if (kind === '&') { print(body, true); html.feed('x'); }
    else if (head === 'else') {
      // `{{else each rows}}` walks `rows` from here on.
      if (/^(?:each|with)$/.test(rest[0] ?? '')) { closeBlock(); openBlock(namesIn(rest.slice(1).join(' '))); }
    } else if (body !== '') {
      // `{{helper x}}`: what a helper returns may be marked as safe.
      print(body, rest.length > 0 || html.encodingIsNotEnough());
      html.feed('x');
    }
  }
  return view;
}

/** Attributes where an escaped value still runs, or is a whole link. */
const PUG_ATTRIBUTE = /(?<![\w-])(on[a-z]+|style|srcdoc|href|src|action|formaction|data|poster|srcset|xlink:href)['"]? ?!?=(?!=) ?/gi;
/** A value that starts with fixed text: `'/p/' + id`, `` `/p/${id}` ``. Jade reads `#{ … }` in a string too. */
const PUG_LINK_START = /^(?:(['"])(?!\1|[#!]\{)|`[^`$])(?! ?(?:javascript|data|vbscript):)/i;
const PUG_SCRIPT_LINK = /^['"`] ?(?:javascript|data|vbscript):/i;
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
  const view = newView();
  const addRaw = (...code: string[]): void => { for (const c of code) addTo(view.raw, rawNamesIn(c)); };
  /** The indentation of an open `script` / `style` or `-` block. */
  let block: { indent: number; code: boolean } | undefined;
  for (const row of text.split('\n')) {
    let line = row.trim();
    if (line === '') continue;
    const indent = row.length - row.trimStart().length;
    if (block && indent <= block.indent) block = undefined;
    // No one writes such a row: every name in it counts as printed raw.
    if (line.length > MAX_ROW) { addRaw(line); continue; }
    if (block) {
      if (block.code) view.groups.push(namesIn(line));
      else addRaw(...bracketed(line, '#{'), ...bracketed(line, '!{'), ...(/^!?=/.test(line) ? [line] : []));
      continue;
    }
    if (line.startsWith('//')) continue;
    if (/^(?:include|extends)\b/.test(line)) {
      // `include:markdown-it a.md` and `include a.css` are taken in as they are.
      const name = line.slice(line.search(/\s|$/)).trim();
      if (!/\.\w+$/.test(name) || /\.(?:pug|jade)$/i.test(name)) view.includes.push({ name, names: [] });
      continue;
    }
    addRaw(...bracketed(line, '!{'), ...bracketed(line, '&attributes('));
    // Markup written into the text of a row: its attributes are not read.
    // `#{tag}` at the start is the name of the tag.
    if (/<[a-z]/i.test(line) || line.startsWith('#{')) addRaw(...bracketed(line, '#{'));
    if (line === '-') { block = { indent, code: true }; continue; }
    if (/^(?:-|(?:each|for|while|case|when|mixin)\b|\+)/.test(line)) view.groups.push(namesIn(line));
    // `when 1: p!= out` has a tag behind the colon.
    const tagAt = line.startsWith('when ') ? (maskJsLiterals(line) ?? line).indexOf(': ') : -1;
    if (tagAt >= 0) line = line.slice(tagAt + 2).trim();
    else if (/^(?:-|(?:each|for|while|case|when|mixin|if|else|unless)\b)/.test(line)) continue;
    const masked = maskJsLiterals(line) ?? line;
    const unescaped = /!=(?!=)/.exec(masked);
    if (unescaped) addRaw(line.slice(unescaped.index + 2));
    const narrow = line.replace(/\s+/g, ' ');
    for (const m of narrow.matchAll(PUG_ATTRIBUTE)) {
      const value = narrow.slice(m.index + m[0].length);
      if (!/^(?:on|style|srcdoc)/i.test(m[1]!) && PUG_LINK_START.test(value) && !PUG_SCRIPT_LINK.test(value)) continue;
      // The value may also stand on the next row.
      addTo(view.raw, value === '' ? [EVERYTHING] : rawNamesIn(value));
      addRaw(...bracketed(value, '#{'));
      // The rest of the row is in it.
      break;
    }
    if (/^(?:script|style)\b/.test(line)) {
      // Text below it, after `script.` or behind a `|`, is in the script.
      block = { indent, code: false };
      addRaw(...bracketed(line, '#{'), masked.includes('=') ? line.slice(masked.lastIndexOf('=') + 1) : '');
    }
  }
  return view;
}

const READERS: Readonly<Record<Engine, (text: string) => ViewText | undefined>> = {
  ejs: readEjs, pug: readPug, handlebars: readHandlebars, nunjucks: readNunjucks,
};

/** With `/` in front and without `.` and `..`. */
function slashed(path: string): string {
  const parts: string[] = [];
  for (const part of path.replaceAll('\\', '/').split('/')) {
    if (part === '..') parts.pop();
    else if (part !== '' && part !== '.') parts.push(part);
  }
  return `/${parts.join('/')}`;
}

/** What stands after each `name` in `text`, white space taken together. */
const after = (text: string, name: RegExp, length: number): string[] => [...text.matchAll(name)].map(m => text.slice(m.index + m[0].length, m.index + m[0].length + length));

/** A page around every view (`layout.ejs`, `layouts/main.hbs`): it gets the same values. */
const LAYOUT = /\/(?:layouts?|_layout)$|\/layouts\/[^/]+$/;
/** One that the setup names: `app.set('layout', 'shared/shell')`, `{ defaultLayout: 'shell' }`, `app.locals.layout = 'shell'`. */
const NAMED_LAYOUT = /(?:\bdefaultLayout|\blayout)['"]?\s?[:=,]\s?(['"`])([\w./-]+)\1/g;
/** Options of EJS that change what its tags print. */
const EJS_OPTIONS = /\bescape(?:Function)?\b|delimiter\b/i;

function collectViews(files: Iterable<readonly [string, string]>, resources: ReadonlyMap<string, string> | undefined, code: readonly string[]): Views {
  const setup = code.filter(c => /\bengine\b|['"]views['"]|autoescape|noEscape|nunjucks|swig|['"]view options['"]|delimiter/i.test(c)).join('\n').replace(/\s+/g, ' ');
  const registered = after(setup, /\.engine ?\(/g, 300).map(t => t.split(';')[0]!).join('\n');
  // `.html` belongs to the engine registered for it.
  const html: Engine | undefined = /nunjucks|swig/i.test(setup) ? 'nunjucks'
    : /html/.test(registered) ? (/\bejs\b/.test(registered) ? 'ejs' : /handlebars|hbs|mustache|hogan/i.test(registered) ? 'handlebars' : undefined) : undefined;
  const views: View[] = [];
  const byPath = new Map<string, View>();
  const byName = new Map<string, View[]>();
  const index = (path: string, view: View): void => {
    const name = path.slice(path.lastIndexOf('/') + 1);
    const known = byName.get(name);
    if (known) known.push(view);
    else byName.set(name, [view]);
  };
  for (const [file, text] of [...files, ...(resources ?? [])]) {
    const ext = VIEW_FILE.exec(file)?.[1]!.toLowerCase();
    if (ext === undefined) continue;
    const engine = ENGINE_OF[ext] ?? html;
    const path = slashed(file);
    if (engine === undefined || byPath.has(path) || path.includes('/node_modules/')) continue;
    const view = { path, stem: path.slice(0, -ext.length - 1), engine, text };
    byPath.set(path, view);
    byPath.set(`${engine}:${view.stem}`, view);
    views.push(view);
    index(path, view);
    index(view.stem, view);
    if (view.stem.endsWith('/index')) index(view.stem.slice(0, -'/index'.length), view);
  }
  const escapingOff = new Set<Engine>();
  // Anything but a plain `autoescape: true` may switch it off.
  if (after(setup, /autoescape/gi, 20).some(t => !/^['"]? ?: ?(?:true|!0)\b/.test(t)) || /variableStart|varControls/.test(setup)) escapingOff.add('nunjucks');
  if (after(setup, /noEscape/g, 20).some(t => !/^['"]? ?: ?(?:false|!1)\b/.test(t))) escapingOff.add('handlebars');
  const ejsOptions = [registered, ...after(setup, /['"]view options['"]/g, 300).map(t => t.split(';')[0]!)];
  if (ejsOptions.some(t => EJS_OPTIONS.test(t)) || /\bejs\.\w*delimiter ?=/i.test(setup)) escapingOff.add('ejs');
  const layouts = new Set(views.filter(v => LAYOUT.test(v.stem)));
  for (const wanted of new Set(code.flatMap(c => [...c.matchAll(NAMED_LAYOUT)].map(m => slashed(m[2]!))))) {
    for (const v of byName.get(wanted.slice(wanted.lastIndexOf('/') + 1)) ?? []) if (v.path.endsWith(wanted) || v.stem.endsWith(wanted)) layouts.add(v);
  }
  const defaults = [...setup.matchAll(/['"]view engine['"] ?, ?['"]\.?(\w+)['"]/g)].map(m => m[1]!.toLowerCase());
  return {
    files: views, byName, byPath, layouts: [...layouts],
    named: new Map(), read: new Map(), printed: new Map(), budget: BUDGET, escapingOff,
    otherEngine: /underscore|lodash|twig|\bdot\b|\beta\b|marko|squirrelly/i.test(registered)
      || defaults.some(d => ENGINE_OF[d] === undefined && !(d === 'html' && html !== undefined)),
    roots: new Set([
      ...after(setup, /\bset ?\( ?['"]views['"]/g, 300).map(t => t.split(';')[0]!),
      ...after(setup, /\bconfigure ?\(/g, 300).map(t => t.split(/[;{]/)[0]!),
    ].flatMap(t => t.split(/[^\w.-]+/))),
  };
}

/** The files `name` can mean. An Express view may also be the `index` of a folder. */
function viewsNamed(views: Views, name: string): readonly View[] {
  const wanted = slashed(name);
  let found = views.named.get(wanted);
  if (!found) {
    const near = views.byName.get(wanted.slice(wanted.lastIndexOf('/') + 1)) ?? [];
    for (const end of [(v: View) => v.path, (v: View) => v.stem, (v: View) => v.stem.replace(/\/index$/, '')]) {
      found = near.filter(v => end(v).endsWith(wanted));
      if (found.length > 0) break;
    }
    views.named.set(wanted, found ?? []);
  }
  return found ?? [];
}

/**
 * Where a file found by `name` stands: in a folder of views, so that the name
 * means this file; further in, so that it goes by a longer name; or elsewhere.
 */
function placeOf(views: Views, view: View, name: string): 'root' | 'below' | 'elsewhere' {
  const wanted = slashed(name);
  const end = [view.path, view.stem, view.stem.replace(/\/index$/, '')].find(p => p.endsWith(wanted)) ?? view.path;
  const folders = end.slice(0, -wanted.length).split('/');
  const holdsViews = (folder: string): boolean => /^(?:views?|templates?)$/i.test(folder) || (folder !== '' && views.roots.has(folder));
  if (folders.length === 1 || holdsViews(folders[folders.length - 1]!)) return 'root';
  return folders.some(holdsViews) ? 'below' : 'elsewhere';
}

/** What `view` prints itself; read once. Undefined when its tags are not known. */
function readOnce(views: Views, view: View): ViewText | undefined {
  if (!views.read.has(view.path)) views.read.set(view.path, READERS[view.engine](view.text));
  return views.read.get(view.path);
}

/** What `view` prints raw, with the views it takes in. */
function printedBy(views: Views, view: View): Printed {
  let printed = views.printed.get(view.path);
  if (!printed) views.printed.set(view.path, printed = readWithParts(views, view));
  return printed;
}

function readWithParts(views: Views, view: View): Printed {
  const raw = new Set<string>();
  const groups: string[][] = [];
  let partly = false;
  /** One name that is taken in: the files it can mean, and who takes it in with which values. */
  const taken = new Map<string, { parts: readonly View[]; by: Array<{ path: string; include: Include }> }>();
  /** The same by the path of each file. */
  const takenAs = new Map<string, string[]>();
  /** What each file takes in. */
  const takes = new Map<string, Set<string>>();
  const reached = new Map([[view.path, view]]);
  for (const file of reached.values()) {
    const own = readOnce(views, file);
    if (!own) { partly = true; continue; }
    views.budget -= 1 + own.raw.size + own.groups.length + own.includes.length;
    if (views.budget < 0) return { raw: new Set([EVERYTHING]), partly };
    addTo(raw, own.raw);
    for (const group of own.groups) { groups.push(group); views.budget -= group.length; }
    for (const include of own.includes) {
      if (include.name === undefined) { partly = true; continue; }
      const beside = besides(views, file, include.name);
      const as = beside?.path ?? include.name;
      let entry = taken.get(as);
      if (!entry) {
        taken.set(as, entry = { parts: beside ? [beside] : viewsNamed(views, include.name).filter(v => v.engine === file.engine), by: [] });
        for (const part of entry.parts) {
          reached.set(part.path, part);
          const known = takenAs.get(part.path);
          if (known) known.push(as);
          else takenAs.set(part.path, [as]);
        }
        views.budget -= entry.parts.length;
      }
      entry.by.push({ path: file.path, include });
      const known = takes.get(file.path);
      if (known) known.add(as);
      else takes.set(file.path, new Set([as]));
      if (entry.parts.length === 0) partly = true;
    }
  }
  // What a part taken in inside a script prints escaped is in the script too.
  const inCode = new Set<string>();
  for (const { parts, by } of taken.values()) if (by.some(b => b.include.inCode)) for (const part of parts) inCode.add(part.path);
  for (const path of inCode) {
    addTo(raw, views.read.get(path)?.escaped ?? []);
    for (const as of takes.get(path) ?? []) for (const part of taken.get(as)!.parts) inCode.add(part.path);
  }
  // A part that prints something raw may print the values it is given under another name.
  const printing = new Set([...reached.keys()].filter(path => inCode.has(path) || (views.read.get(path)?.raw.size ?? 0) > 0));
  const done = new Set<string>();
  for (const path of printing) {
    for (const as of takenAs.get(path) ?? []) {
      if (done.has(as)) continue;
      done.add(as);
      for (const { path: taker, include } of taken.get(as)!.by) {
        addTo(raw, include.names);
        printing.add(taker);
      }
    }
  }
  spread(raw, groups);
  return { raw, partly };
}

/** The file `name` means next to the view that takes it in: EJS and Pug look there first. */
function besides(views: Views, by: View, name: string): View | undefined {
  if ((by.engine !== 'ejs' && by.engine !== 'pug') || name.startsWith('/')) return undefined;
  const at = slashed(`${by.path.slice(0, by.path.lastIndexOf('/'))}/${name}`);
  const found = views.byPath.get(at);
  return found?.engine === by.engine ? found : views.byPath.get(`${by.engine}:${at}`);
}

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

/** Does `view` print one of `names` raw? */
function printsRaw(views: Views, view: View, names: readonly string[]): Verdict {
  const { raw, partly } = printedBy(views, view);
  if (raw.has(EVERYTHING) || names.some(n => raw.has(n))) return 'raw';
  return partly ? 'unknown' : 'safe';
}

function judge(call: CallInfo, views: Views): Verdict {
  if (views.otherEngine) return 'raw';
  const view = call.arguments.find(a => a.position === 0);
  const locals = call.arguments.find(a => a.position === 1)?.expression ?? '';
  const names = localsOf(locals);
  // A view that is worked out at run time may be the client's choice.
  // A value named like a word of the template (`set`, `loop`) is not followed.
  if (!names || names.some(n => NOT_A_VALUE.has(n)) || quotedName(view?.expression ?? '') === undefined || !view?.literal) return 'raw';
  const name = view.literal;
  const named = viewsNamed(views, name).map(file => ({ file, place: placeOf(views, file, name) }));
  const found = named.filter(n => n.place === 'root').map(n => n.file);
  // Only a file in a folder of views can show that the call is safe. Another
  // one may still be the view when the folder is set up in a way not read here.
  for (const { file, place } of named) {
    if (place === 'root' || (place === 'below' && found.length > 0)) continue;
    if (views.escapingOff.has(file.engine) || printsRaw(views, file, names) === 'raw') return 'raw';
  }
  const verdicts: Verdict[] = found.length === 0 ? ['unknown'] : [];
  for (const file of found) {
    if (views.escapingOff.has(file.engine)) return 'raw';
    verdicts.push(printsRaw(views, file, names));
    for (const around of views.layouts) {
      // It is a layout by its name only, so a part of it that was not found says nothing about this view.
      if (around.engine === file.engine && around.path !== file.path && printsRaw(views, around, names) === 'raw') return 'raw';
    }
  }
  // `{ layout: 'shell' }`
  const layout = /\blayout['"]?\s?:\s?(['"`])([\w./-]+)\1/.exec(locals)?.[2];
  if (layout !== undefined && found.length > 0) {
    const shells = viewsNamed(views, layout);
    verdicts.push(...(shells.length === 0 ? ['unknown' as const] : shells.map(v => printsRaw(views, v, names))));
  }
  return verdicts.includes('raw') ? 'raw' : verdicts.includes('unknown') ? 'unknown' : 'safe';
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
