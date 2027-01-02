/**
 * Go calls that a sink rule matches by name, although the standard library or
 * what is written at the call makes the danger impossible:
 *
 *   http.Redirect(w, r, "/items/"+id, 302)      // the host is this site, whatever the id
 *   templates[name].Execute(w, data)            // `html/template` escapes what it fills in
 *   w.Write([]byte("bad date"))                 // a text of the program
 *   w.Write([]byte(err.Error()))                // starts with the words of who made the error
 *   func Debugf(format string, args ...any)     // every caller writes its format out
 *
 * `goHarmlessCalls` reads one file. The declaration of a template, the function
 * an error comes from and the callers of a logging helper are often in another
 * file, so `dropGoHarmlessSinks` asks again with all files of the project.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';
import type { CallInfo, CircleIR } from '../types/index.js';

interface GoFile { file: string; lines: readonly string[]; calls: readonly CallInfo[] }

/** The start of an address that settles the host: `/items`, not `//host` or `/\host`; a query; a scheme and a host that is closed. */
const ON_SITE_RE = /^(?:\/(?=[\w.~?#@:-])|[?#]|https?:\/\/[\w.-]+(?::\d+)?[/?#])/;
const MAX_DEPTH = 8;

const kids = (node: SyntaxNode | null | undefined): SyntaxNode[] => (node?.namedChildren ?? []).filter((c): c is SyntaxNode => !!c && c.type !== 'comment');
const textOf = (node: SyntaxNode | null | undefined): string | undefined =>
  /^(?:interpreted|raw)_string_literal$/.test(node?.type ?? '') ? node!.text.slice(1, -1) : undefined;
const calleeText = (call: SyntaxNode): string => call.childForFieldName('function')?.text ?? '';

// --- what one call shows ------------------------------------------------------

class RedirectTargets {
  /** Does the address lead to this site, or to a host that is written here, whatever is filled in? */
  onSite(value: SyntaxNode | null | undefined, depth = 0): boolean {
    if (!value || depth > MAX_DEPTH) return false;
    const text = textOf(value);
    if (text !== undefined) return ON_SITE_RE.test(text) || (depth === 0 && text === '/');
    switch (value.type) {
      case 'parenthesized_expression':
        return this.onSite(kids(value)[0], depth + 1);
      case 'binary_expression': {
        if (value.childForFieldName('operator')?.text !== '+') return false;
        const left = value.childForFieldName('left');
        return this.onSite(left, depth + 1) || (this.isProgramAddress(left) && ON_SITE_RE.test(textOf(value.childForFieldName('right')) ?? ''));
      }
      case 'call_expression': {
        const args = kids(value.childForFieldName('arguments'));
        const callee = calleeText(value);
        if (callee === 'path.Join') return ON_SITE_RE.test(textOf(args[0]) ?? '');
        if (callee !== 'fmt.Sprintf') return false;
        const format = textOf(args[0]);
        if (format === undefined) return false;
        const hole = /^%[sv]/.exec(format);
        return hole ? this.isProgramAddress(args[1]) && ON_SITE_RE.test(format.slice(2)) : ON_SITE_RE.test(format.split('%')[0]!);
      }
      case 'identifier': {
        const values = this.valuesOf(value);
        return !!values && values.every(v => this.onSite(v, depth + 1));
      }
      default:
        return false;
    }
  }

  /** `h.config.Server.BasePath`, `cfg.PublicURL`, `os.Getenv("BASE_URL")`: set by who runs the program. */
  private isProgramAddress(node: SyntaxNode | null | undefined): boolean {
    if (node?.type === 'call_expression') return calleeText(node) === 'os.Getenv';
    return node?.type === 'selector_expression' && /^\w+(?:\.\w+)+$/.test(node.text)
      && node.text.split('.').slice(0, -1).some(part => /^(?:config|cfg|conf|settings)$/i.test(part));
  }

  /** The values a local is given; undefined when one of them is not a plain assignment. */
  private valuesOf(id: SyntaxNode): SyntaxNode[] | undefined {
    let scope: SyntaxNode | null = id.parent;
    while (scope && !/^(?:function_declaration|method_declaration)$/.test(scope.type)) scope = scope.parent;
    const values: SyntaxNode[] = [];
    for (const other of scope?.descendantsOfType('identifier') ?? []) {
      if (!other || other.text !== id.text) continue;
      const up = other.parent;
      if (!up) continue;
      if (/^(?:parameter_declaration|variadic_parameter_declaration|range_clause|var_spec|const_spec)$/.test(up.type)) return undefined;
      if (up.type === 'unary_expression' && up.childForFieldName('operator')?.text === '&') return undefined;
      const statement = up.type === 'expression_list' ? up.parent : up;
      if (!statement || statement.childForFieldName('left')?.id !== up.id) continue;
      if (statement.type === 'range_clause') return undefined;
      if (!/^(?:short_var_declaration|assignment_statement)$/.test(statement.type)) continue;
      const operator = statement.childForFieldName('operator')?.text ?? ':=';
      // `to += "?a=" + b` adds to the end.
      if (operator === '+=') continue;
      const [left, right] = [kids(up), kids(statement.childForFieldName('right'))];
      if (left.length !== right.length) return undefined;
      values.push(right[left.findIndex(l => l.id === other.id)]!);
    }
    return values.length > 0 ? values : undefined;
  }
}

/** The argument of a redirect that is its target: after the writer, the request and the status. */
function redirectTarget(call: SyntaxNode): SyntaxNode | undefined {
  const args = kids(call.childForFieldName('arguments'));
  if (/^http\.Redirect$/.test(calleeText(call))) return args[2];
  return args.find(a => a.type !== 'int_literal' && !/^(?:\w+\.)?Status\w+$/.test(a.text));
}

/** `[]byte("bad date")`, `"bad date"` */
function isWrittenText(node: SyntaxNode | undefined): boolean {
  if (textOf(node) !== undefined) return true;
  return node?.type === 'type_conversion_expression' && textOf(node.childForFieldName('operand')) !== undefined;
}

// --- what the declarations show -------------------------------------------------

/** `html/template` and `text/template` by the name a file gives them. */
function templatePackages(lines: readonly string[]): Map<string, 'html' | 'text'> {
  const found = new Map<string, 'html' | 'text'>();
  for (const line of lines) {
    const m = /^\s*(?:import\s+)?(?:(\w+)\s+)?"(html|text)\/template"/.exec(line);
    if (m) found.set(m[1] ?? 'template', m[2] as 'html' | 'text');
    else if (/^(?:func|type)\b/.test(line)) break;
  }
  return found;
}

const folderOf = (file: string): string => file.slice(0, Math.max(file.lastIndexOf('/'), file.lastIndexOf('\\')) + 1);

/** The package that the templates called `name` are declared with, in one file; undefined when it declares none, null when unclear. */
function declaredWith(file: GoFile, name: string): 'html' | 'text' | null | undefined {
  const packages = templatePackages(file.lines);
  const kinds = new Set<string>();
  const declared = new RegExp(`(?<![\\w.])${name}(?:\\s*,\\s*\\w+)*\\s*(?::?=\\s*)?(?:=\\s*)?(?:make\\()?(?:map\\[[\\w.]+\\]|\\[\\]|\\*|&|\\s)*(\\w+)\\.(?:Template\\b|(?:Must|New|ParseFiles|ParseFS|ParseGlob)\\()`);
  const gives = new RegExp(`^func\\s+(?:\\([^()]*\\)\\s*)?${name}\\([^()]*\\)\\s*\\(?\\*?(\\w+)\\.Template\\b`);
  for (const line of file.lines) {
    if (!line.includes(name)) continue;
    const alias = (declared.exec(line) ?? gives.exec(line))?.[1];
    if (alias !== undefined) kinds.add(packages.get(alias) ?? 'other');
  }
  if (kinds.size === 0) return undefined;
  return kinds.size > 1 || kinds.has('other') ? null : [...kinds][0] as 'html' | 'text';
}

/** Does the template that is run at `line` come from `html/template`? */
function runsHtmlTemplate(file: GoFile, line: number, method: string, project: readonly GoFile[] | undefined): boolean {
  const row = file.lines[line - 1] ?? '';
  // `templates[page].Execute(`, `h.views.ExecuteTemplate(`, `s.page("a").Execute(`
  const receiver = new RegExp(`((?:\\w+(?:\\[[^\\[\\]]*\\]|\\([^()]*\\))?\\.)*\\w+(?:\\[[^\\[\\]]*\\]|\\([^()]*\\))?)\\.${method}\\(`).exec(row)?.[1];
  if (!receiver) return false;
  const direct = templatePackages(file.lines).get(/^(\w+)\.(?:Must|New|ParseFiles|ParseFS|ParseGlob)\(/.exec(receiver)?.[1] ?? '');
  if (direct) return direct === 'html';
  const name = /(?<!\w)(\w{1,80})(?:\[[^[\]]{0,200}\]|\([^()]{0,200}\))?$/.exec(receiver)?.[1];
  if (!name) return false;
  const own = declaredWith(file, name);
  if (own !== undefined) return own === 'html';
  if (!project) return false;
  const near = project.filter(f => f !== file && folderOf(f.file) === folderOf(file.file)).map(f => declaredWith(f, name)).filter(k => k !== undefined);
  if (near.length > 0) return near.every(k => k === 'html');
  // Declared where it is not seen (a field of another package, a cache). In a
  // project that uses only `html/template` it can be no other, unless the file
  // has the templates of a library.
  if (file.lines.some(l => /^\s*(?:import\s+)?(?:\w+\s+)?"[^"]*(?:template|tmpl|mustache|handlebars|raymond|pongo)[^"]*"/.test(l) && !/"html\/template"/.test(l))) return false;
  const kinds = new Set(project.filter(f => !/_test\.go$/.test(f.file)).flatMap(f => [...templatePackages(f.lines).values()]));
  return kinds.has('html') && !kinds.has('text');
}

// --- errors -----------------------------------------------------------------------

const HTML_TYPE_RE = /content-type[^\n]*(?:html|xml|svg)|contenttypehtml|mimetexthtml/i;
/** An error whose text starts with a value: `errors.New(q)`, `fmt.Errorf("%s …", q)`, `fmt.Errorf("<b>…")`. */
const STARTS_WITH_VALUE_RE = /\berrors\.New\(\s*(?!["`]\s*[^<\s"`])|\bErrorf\(\s*(?!["`]\s*(?:%w|[^%<\s"`]))/;

/** The rows of the function around `line` (1-based): from its head to the brace that closes it. */
function functionAround(lines: readonly string[], line: number): [number, number] | undefined {
  let from = line - 1;
  while (from >= 0 && !/^func\b/.test(lines[from]!)) from--;
  if (from < 0) return undefined;
  let to = line - 1;
  while (to < lines.length && !/^\}/.test(lines[to]!)) to++;
  return [from, to];
}

/**
 * `w.Write([]byte(err.Error()))`: net/http tells the type of an answer without
 * one by how it starts, and the text of an error starts with the words of the
 * code that made it (`strconv.Atoi: parsing "…"`). Not for an error that a
 * function of the program makes of a value alone, nor for an answer that is
 * declared to be a page.
 */
function writesError(file: GoFile, call: CallInfo, project: readonly GoFile[] | undefined): boolean {
  const expression = (call.arguments.find(a => a.position === (call.method_name === 'Write' ? 0 : 1))?.expression ?? '').trim();
  if (call.method_name !== 'Write' && call.arguments.length > 2) return false;
  const name = /^(?:\[\]byte\(\s*)?(\w+)\.Error\(\)\s*\)?$/.exec(expression)?.[1];
  const around = name ? functionAround(file.lines, call.location.line) : undefined;
  if (!name || !around) return false;
  const body = file.lines.slice(around[0], call.location.line);
  if (body.some(l => HTML_TYPE_RE.test(l) || /(?:Write|Fprint)\w*\([^\n]*["`]\s*</.test(l))) return false;
  // Every value the name is given has to be the result of a call.
  const given: string[] = [];
  const set = new RegExp(`(?<![\\w.])${name}(?:\\s*,\\s*\\w+)*\\s*:?=(?!=)\\s*(.*)$`);
  for (const line of body) {
    const value = set.exec(line)?.[1];
    if (value === undefined) continue;
    const callee = /^((?:\w+(?:\([^()]*\))?\.)*\w+)\(/.exec(value)?.[1];
    if (!callee || STARTS_WITH_VALUE_RE.test(value) || /^(?:func|error)$/.test(callee)) return false;
    given.push(callee);
  }
  // `func (e BadName) Error() string { return e.Name }`: a type of the program whose text is a value.
  const ownErrors = (project ?? [file]).flatMap(f => makersOf(f, 'Error')).some(text => /\breturn\s+(?!["`]\s*[^%<\s"`]|fmt\.Sprint(?:f|ln)?\(\s*["`]\s*[^%<\s"`])/.test(text));
  return given.length > 0 && given.every(callee => {
    if (/^(?:errors\.New|fmt\.Errorf)$/.test(callee)) return true;
    const last = callee.slice(callee.lastIndexOf('.') + 1);
    const isStandard = new RegExp(`^\\s*(?:import\\s+)?"(?:[a-z0-9]+/)*${callee.split('.')[0]}"`);
    if (callee.split('.').length === 2 && file.lines.some(l => isStandard.test(l))) return true;
    const files = project ?? [file];
    const makers = files.flatMap(f => makersOf(f, last));
    // A function that is not seen: in the project it is one of a library, whose errors have words of their own.
    return makers.length === 0 ? project !== undefined : !ownErrors && !makers.some(text => handsOnValue(files, text, new Set([last])));
  });
}

/** Does a function make an error of a value alone, itself or in a function whose error it hands on? */
function handsOnValue(files: readonly GoFile[], text: string, seen: Set<string>): boolean {
  if (STARTS_WITH_VALUE_RE.test(text)) return true;
  // `return wrap(q)`, `err := s.check(q)`, `if err = check(q); err != nil`
  const rows = text.split('\n').slice(text.includes('\n') ? 1 : 0).filter(row => /\breturn\b|\berr\w*\s*:?=/i.test(row));
  for (const [, name] of rows.join('\n').matchAll(/(?<!\w)(\w{1,80})\(/g)) {
    if (seen.has(name!)) continue;
    seen.add(name!);
    const makers = files.flatMap(f => makersOf(f, name!)).filter(maker => /\berror\b/.test(maker.split('\n', 1)[0]!));
    if (makers.some(maker => handsOnValue(files, maker, seen))) return true;
  }
  return false;
}

/** The bodies of the functions called `name` in a file. */
function makersOf(file: GoFile, name: string): string[] {
  const head = new RegExp(`^func\\s+(?:\\([^()]*\\)\\s*)?${name}(?:\\[[^\\]]*\\])?\\(`);
  return file.lines.flatMap((l, i) => {
    if (!head.test(l)) return [];
    let to = i;
    // `func f(q string) error { return errors.New(q) }` stands on one row.
    if (!/\}\s*$/.test(l)) while (to < file.lines.length && !/^\}/.test(file.lines[to]!)) to++;
    return [file.lines.slice(i, to + 1).join('\n')];
  });
}

// --- formats ------------------------------------------------------------------------

/** `fmt.Sprintf(format, args...)` with a parameter that every caller in the project fills with a text it writes out. */
function formatIsWritten(file: GoFile, call: CallInfo, project: readonly GoFile[], seen: Set<string>): boolean {
  const position = call.method_name === 'Fprintf' ? 1 : 0;
  return isWrittenFormat(file, call.arguments.find(a => a.position === position)?.expression ?? '', call.location.line, project, seen);
}

function isWrittenFormat(file: GoFile, expression: string, line: number, project: readonly GoFile[], seen: Set<string>): boolean {
  const text = expression.trim();
  if (/^(?:"(?:[^"\\]|\\.)*"|`[^`]*`)(?:\s*\+\s*(?:"(?:[^"\\]|\\.)*"|`[^`]*`))*$/.test(text)) return true;
  if (!/^\w+$/.test(text)) return false;
  const around = functionAround(file.lines, line);
  if (!around) return false;
  const [from] = around;
  const head = /^func\s+(?:\([^()]*\)\s*)?(\w+)\(([^()]*(?:\([^()]*\)[^()]*)*)\)/.exec(file.lines[from]!);
  if (!head || seen.size > 40) return false;
  const position = head[2]!.split(',').findIndex(p => p.trim().split(/\s+/)[0] === text);
  if (position < 0 || file.lines.slice(from + 1, line).some(l => new RegExp(`(?<![\\w.])${text}\\s*[+:]?=(?!=)|&${text}\\b`).test(l))) return false;
  const key = `${head[1]}:${position}`;
  if (seen.has(key)) return true;
  seen.add(key);
  const name = head[1]!;
  let count = 0;
  for (const f of project) {
    // Handed on as a value, it can be called from anywhere.
    const mention = new RegExp(`(?<![\\w"])${name}(?![\\w"(\\[])`);
    if (f.lines.some(l => l.includes(name) && mention.test(l.replace(/"(?:[^"\\]|\\.)*"/g, '""').split('//')[0]!))) return false;
    for (const c of f.calls) {
      if (c.method_name !== name) continue;
      count++;
      const given = c.arguments.find(a => a.position === position)?.expression;
      if (given === undefined || !isWrittenFormat(f, given, c.location.line, project, seen)) return false;
    }
  }
  return count > 0;
}

// --- the two readers ------------------------------------------------------------------

const RUNS_TEMPLATE_RE = /^Execute(?:Template)?$/;
const TEMPLATE_TYPES: ReadonlySet<string> = new Set(['xss', 'external_taint_escape', 'open_redirect']);
const callsAt = (file: GoFile, method: string, line: number): CallInfo[] => file.calls.filter(c => c.method_name === method && c.location.line === line);

function isHarmless(file: GoFile, type: string, method: string, line: number, project: readonly GoFile[] | undefined): boolean {
  if (RUNS_TEMPLATE_RE.test(method) && TEMPLATE_TYPES.has(type)) return runsHtmlTemplate(file, line, method, project);
  if (type === 'xss' && /^(?:Write|WriteString|Fprint|Fprintln)$/.test(method)) {
    const calls = callsAt(file, method, line);
    return calls.length > 0 && calls.every(c => writesError(file, c, project));
  }
  if (type === 'format_string' && project) {
    const calls = callsAt(file, method, line);
    return calls.length > 0 && calls.every(c => formatIsWritten(file, c, project, new Set()));
  }
  return false;
}

/** For one file: is every call of `method` on a line harmless as far as a sink of `type` goes? */
export function goHarmlessCalls(root: SyntaxNode, code: string, calls: readonly CallInfo[]): (type: string, method: string, line: number) => boolean {
  const file: GoFile = { file: '', lines: code.split('\n'), calls };
  let byRow: Map<number, SyntaxNode[]> | undefined;
  const nodesAt = (method: string, line: number): SyntaxNode[] => {
    if (!byRow) {
      byRow = new Map();
      for (const call of root.descendantsOfType('call_expression')) {
        if (call) byRow.set(call.startPosition.row + 1, [...(byRow.get(call.startPosition.row + 1) ?? []), call]);
      }
    }
    return (byRow.get(line) ?? []).filter(c => calleeText(c).split('.').pop() === method);
  };
  return (type, method, line) => {
    if (type === 'open_redirect' && method === 'Redirect') {
      const nodes = nodesAt(method, line);
      return nodes.length > 0 && nodes.every(n => new RedirectTargets().onSite(redirectTarget(n)));
    }
    if (type === 'xss' && /^Write(?:String)?$/.test(method)) {
      const nodes = nodesAt(method, line);
      if (nodes.length > 0 && nodes.every(n => isWrittenText(kids(n.childForFieldName('arguments')).pop()))) return true;
    }
    return isHarmless(file, type, method, line, undefined);
  };
}

/** Takes out the sinks, and the flows to them, that the other files of the project show to be harmless. */
export function dropGoHarmlessSinks(
  fileAnalyses: ReadonlyArray<{ file: string; analysis: CircleIR }>,
  sourceLinesByFile: ReadonlyMap<string, string[]>,
): void {
  const analyses = fileAnalyses.filter(f => f.analysis.meta.language === 'go' && sourceLinesByFile.has(f.file));
  if (!analyses.some(f => f.analysis.taint.sinks.length > 0)) return;
  const project: GoFile[] = analyses.map(({ file, analysis }) => ({ file, lines: sourceLinesByFile.get(file)!, calls: analysis.calls }));
  for (const [i, { analysis }] of analyses.entries()) {
    const dropped = new Set<string>();
    const { sinks, flows } = analysis.taint;
    // In place: the project graph holds the same arrays.
    for (let at = sinks.length - 1; at >= 0; at--) {
      const sink = sinks[at]!;
      if (!sink.method || !isHarmless(project[i]!, sink.type, sink.method, sink.line, project)) continue;
      dropped.add(`${sink.type}:${sink.line}`);
      sinks.splice(at, 1);
    }
    if (dropped.size === 0 || !flows) continue;
    const kept = new Set(sinks.map(s => `${s.type}:${s.line}`));
    for (let at = flows.length - 1; at >= 0; at--) {
      const end = `${flows[at]!.sink_type}:${flows[at]!.sink_line}`;
      if (dropped.has(end) && !kept.has(end)) flows.splice(at, 1);
    }
  }
}
