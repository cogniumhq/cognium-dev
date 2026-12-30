/**
 * Flows from input the person who runs the program controls: its own arguments
 * and its environment (operator input).
 *
 * Such a flow is still reported, tagged so that a report rates it `medium` at
 * most and says why (cognium-dev#1995): `tool-arguments:local-input` for the
 * command line, `environment:operator-input` for an environment variable or a
 * system property, each with `operator-input:only`, which carries the rule
 * ({@link operatorInputSeverity}).
 *
 * A flow names one source only, so the tags are set when the whole value at
 * the sink is known to be the operator's (`operator-value.ts`). A request, a
 * socket or an unknown call anywhere in it, or a variable a remote party fills
 * (`QUERY_STRING`, `GITHUB_HEAD_REF`), keeps the severity.
 *
 * A command-line tool or a Maven plugin opens the files its own user names:
 * the `String[]` of `main`, an option read from a commons-cli `CommandLine`,
 * a Mojo `@Parameter`; in a Node CLI, `process.argv` (also read through
 * commander, yargs or `node:util` `parseArgs`). Whoever passes that path
 * already runs the tool with their own rights, so for a local tool the flow is
 * lower risk. The same code can end up behind a server, so it stays reported.
 * For path traversal in Java and JS/TS the confidence is halved as well.
 */
import { OperatorValues } from './operator-value.js';
import type { CircleIR, DFGChain, MethodInfo, Severity, TaintFlowInfo, TaintPath, TaintSource, TypeInfo } from '../types/index.js';

export const TOOL_ARGUMENTS_TAG = 'tool-arguments:local-input';

/** The words a reader sees next to a tagged finding. */
export const TOOL_ARGUMENTS_NOTE = "input from the tool's own arguments (lower risk for a local tool)";

export const ENVIRONMENT_INPUT_TAG = 'environment:operator-input';

/** The words a reader sees next to a finding tagged {@link ENVIRONMENT_INPUT_TAG}. */
export const ENVIRONMENT_INPUT_NOTE = 'input from an environment variable (set by whoever runs the program)';

/**
 * The value at the sink is made of the program's own arguments, its
 * environment and constants, and of nothing else. This tag lowers the
 * severity; the other two only say where the input comes from.
 */
export const OPERATOR_INPUT_TAG = 'operator-input:only';

const isSourceTag = (tag: string): boolean => tag === TOOL_ARGUMENTS_TAG || tag === ENVIRONMENT_INPUT_TAG;

/** The severity of a finding whose flow or path carries `tags`: at most `medium` with {@link OPERATOR_INPUT_TAG}. */
export function operatorInputSeverity<S extends string>(severity: S, tags: readonly string[] | undefined): S | Extract<Severity, 'medium'> {
  return (severity === 'critical' || severity === 'high') && tags?.includes(OPERATOR_INPUT_TAG) ? 'medium' : severity;
}

const CONFIDENCE_FACTOR = 0.5;

/** `CommandLine` reads that return what the user typed. */
const COMMONS_CLI_READS: ReadonlySet<string> = new Set([
  'getOptionValue', 'getOptionValues', 'getOptionProperties', 'getParsedOptionValue', 'getArgs', 'getArgList',
]);
const COMMONS_CLI_PARSERS: ReadonlySet<string> = new Set([
  'CommandLineParser', 'DefaultParser', 'BasicParser', 'GnuParser', 'PosixParser',
]);

type ToolArgumentsIR = Pick<CircleIR, 'meta' | 'types' | 'calls' | 'imports' | 'taint'> & Partial<Pick<CircleIR, 'dfg'>>;

const annotationName = (a: string): string => (a.match(/^[\w.]+/)?.[0] ?? '').split('.').pop()!;
const isStringArray = (type: string | null): boolean => type !== null && type.replace(/\s+/g, '') === 'String[]';

const isMain = (m: MethodInfo): boolean =>
  m.name === 'main' && m.modifiers.includes('static')
  && m.parameters.length === 1 && isStringArray(m.parameters[0].type);

function isMojo(t: TypeInfo): boolean {
  return t.extends === 'AbstractMojo' || t.annotations.some(a => annotationName(a) === 'Mojo');
}

/** The innermost method around `line` that declares a parameter named `variable`. */
function methodOfParam(ir: ToolArgumentsIR, line: number, variable: string): { type: TypeInfo; method: MethodInfo } | undefined {
  let best: { type: TypeInfo; method: MethodInfo } | undefined;
  for (const type of ir.types) {
    for (const method of type.methods) {
      if (line < method.start_line || line > method.end_line) continue;
      if (!method.parameters.some(p => p.name === variable)) continue;
      if (!best || method.end_line - method.start_line < best.method.end_line - best.method.start_line) best = { type, method };
    }
  }
  return best;
}

/**
 * A non-public `String[]` method whose every call in the file is `main`
 * handing over its own array, as in `loadConfig(args)`.
 */
function receivesOnlyMainArgs(ir: ToolArgumentsIR, type: TypeInfo, method: MethodInfo): boolean {
  if (method.modifiers.includes('public') || method.parameters.length !== 1 || !isStringArray(method.parameters[0].type)) return false;
  const main = type.methods.find(isMain);
  if (!main) return false;
  const mainArgs = main.parameters[0].name;
  const calls = ir.calls.filter(c => c.method_name === method.name && (c.receiver === null || c.receiver === 'this' || c.receiver === type.name));
  return calls.length > 0 && calls.every(c =>
    c.in_method === 'main'
    && c.location.line >= main.start_line && c.location.line <= main.end_line
    && c.arguments.length === 1 && c.arguments[0].expression.trim() === mainArgs);
}

/** The setter Maven calls for a Mojo `@Parameter` field: `setReportFile` for `reportFile`. */
function isMojoParameterSetter(type: TypeInfo, method: MethodInfo): boolean {
  if (!isMojo(type) || method.parameters.length !== 1 || !/^set[A-Z]/.test(method.name)) return false;
  const field = method.name.charAt(3).toLowerCase() + method.name.slice(4);
  return type.fields.some(f => f.name === field && f.annotations.some(a => annotationName(a) === 'Parameter'));
}

function importsCommonsCli(ir: ToolArgumentsIR): boolean {
  return ir.imports.some(i => i.from_package === 'org.apache.commons.cli' || (i.from_package ?? '').startsWith('org.apache.commons.cli.'));
}

function readsCommandLine(ir: ToolArgumentsIR, line: number): boolean {
  return ir.calls.some(c => c.location.line === line && (
    (COMMONS_CLI_READS.has(c.method_name) && c.receiver_type === 'CommandLine')
    || (c.method_name === 'parse' && COMMONS_CLI_PARSERS.has(c.receiver_type ?? ''))));
}

// ---------------------------------------------------------------------------
// JS/TS: a Node CLI's command line
// ---------------------------------------------------------------------------

/** The text a source reads: its location without the trailing ` in <function>`. */
function sourceRead(s: TaintSource): string {
  const loc = s.location ?? '';
  const at = loc.lastIndexOf(' in ');
  return at >= 0 ? loc.slice(0, at) : loc;
}

/** `string targetPath in runScan` → `{ param: 'targetPath', fn: 'runScan' }`. */
function interproceduralParam(s: TaintSource): { param: string; fn: string } | undefined {
  const loc = s.location ?? '';
  const at = loc.lastIndexOf(' in ');
  if (at < 0) return undefined;
  const head = loc.slice(0, at).trim();
  const param = head.slice(head.lastIndexOf(' ') + 1);
  const fn = loc.slice(at + 4).trim();
  return /^[A-Za-z_$][\w$]*$/.test(param) && /^[A-Za-z_$][\w$]*$/.test(fn) ? { param, fn } : undefined;
}

/**
 * A read of the process's command line: `process.argv` (directly or handed to a
 * parser). The text of a request handler, an `http_param` source, may contain
 * one too, so the type counts.
 */
const isArgvRead = (s: TaintSource): boolean =>
  (s.type === 'io_input' || s.type === 'cli_arg') && /(?<![\w$.])process\s*\.\s*argv\b/.test(sourceRead(s));

const wordRe = (name: string): RegExp => new RegExp(`(?<![\\w$.])${name.replace(/\$/g, '\\$')}(?![\\w$])`);

/**
 * Is the module function `name` only ever called in the file — not exported,
 * not handed out as a value (`.action(name)`, `app.get('/x', name)`)? Then
 * every value its parameters receive comes from the calls the file makes.
 */
function onlyCalledHere(lines: readonly string[], name: string, fn: MethodInfo): boolean {
  const re = new RegExp(`(?<![\\w$.])${name.replace(/\$/g, '\\$')}(?![\\w$])`, 'g');
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? '';
    if (!line.includes(name)) continue;
    if (/(?:^|[;{}]\s*)export\b/.test(line) && re.test(line)) return false;
    re.lastIndex = 0;
    if (/\b(?:module\.)?exports\b/.test(line) && re.test(line)) return false;
    re.lastIndex = 0;
    for (let m = re.exec(line); m; m = re.exec(line)) {
      // The declaration `function name(` / `name(` of a method shorthand, or a call.
      if (i + 1 === fn.start_line) continue;
      if (/^\s*\(/.test(line.slice(m.index + name.length))) continue;
      return false;
    }
  }
  return true;
}

const chainsFromCache = new WeakMap<CircleIR['dfg'], Map<number, DFGChain[]>>();

/** The chains out of each definition, indexed once per file. */
function chainsByFromDef(ir: ToolArgumentsIR): ReadonlyMap<number, DFGChain[]> {
  if (!ir.dfg) return new Map();
  let byDef = chainsFromCache.get(ir.dfg);
  if (!byDef) {
    chainsFromCache.set(ir.dfg, byDef = new Map());
    for (const chain of ir.dfg.chains ?? []) {
      const from = byDef.get(chain.from_def);
      if (from) from.push(chain);
      else byDef.set(chain.from_def, [chain]);
    }
  }
  return byDef;
}

/** The names DFG-derived, in `ir`, from the defs on `lines` (and from `seedDefIds`). */
function derivedNames(ir: ToolArgumentsIR, lines: ReadonlySet<number>, seedDefIds: readonly number[]): Set<string> {
  const defs = ir.dfg?.defs ?? [];
  const chainsFrom = chainsByFromDef(ir);
  const seen = new Set<number>(seedDefIds);
  for (const d of defs) if (lines.has(d.line)) seen.add(d.id);
  const frontier = [...seen];
  while (frontier.length > 0) {
    const cur = frontier.pop()!;
    for (const c of chainsFrom.get(cur) ?? []) {
      if (seen.has(c.to_def)) continue;
      seen.add(c.to_def);
      frontier.push(c.to_def);
    }
  }
  const names = new Set<string>();
  for (const d of defs) if (seen.has(d.id) && d.variable) names.add(d.variable);
  return names;
}

/**
 * JS/TS: the parameters (`function#index`) of module functions that receive
 * only the tool's own arguments: every call of the function in the file
 * passes, at that position, a value derived from `process.argv` or from such
 * a parameter of the calling function. The function is not exported and not
 * used as a value, so the file's calls are all its calls.
 */
function jsToolArgumentParams(ir: ToolArgumentsIR, lines: readonly string[]): Set<string> {
  const fns = ir.types.find(t => t.name === '<module>')?.methods ?? [];
  const argvLines = new Set(ir.taint.sources.filter(isArgvRead).map(s => s.line));
  const params = new Set<string>();
  const enclosing = (line: number): MethodInfo | undefined => {
    let best: MethodInfo | undefined;
    for (const m of fns) {
      if (line < m.start_line || line > m.end_line) continue;
      if (!best || m.end_line - m.start_line < best.end_line - best.start_line) best = m;
    }
    return best;
  };
  const candidates = fns.filter(f => f.parameters.length > 0 && onlyCalledHere(lines, f.name, f));
  for (let round = 0; round < 5; round++) {
    let grew = false;
    // What each function holds that came from the command line.
    const derived = new Map<MethodInfo, Set<string>>();
    const holdings = (m: MethodInfo | undefined): Set<string> => {
      if (!m) return new Set();
      let names = derived.get(m);
      if (!names) {
        const inside = new Set([...argvLines].filter(l => l >= m.start_line && l <= m.end_line));
        const seeds = (ir.dfg?.defs ?? [])
          .filter(d => d.kind === 'param' && d.line >= m.start_line && d.line <= m.end_line
            && m.parameters.some((p, i) => p.name === d.variable && params.has(`${m.name}#${i}`)))
          .map(d => d.id);
        names = derivedNames(ir, inside, seeds);
        m.parameters.forEach((p, i) => { if (params.has(`${m.name}#${i}`)) names!.add(p.name); });
        derived.set(m, names);
      }
      return names;
    };
    for (const f of candidates) {
      const calls = ir.calls.filter(c => c.receiver === null && c.method_name === f.name);
      if (calls.length === 0) continue;
      f.parameters.forEach((_, i) => {
        const key = `${f.name}#${i}`;
        if (params.has(key)) return;
        const all = calls.every(c => {
          const expr = (c.arguments[i]?.expression ?? '').trim();
          if (expr === '') return false;
          if (/(?<![\w$.])process\s*\.\s*argv\b/.test(expr)) return true;
          const held = holdings(enclosing(c.location.line));
          return [...held].some(n => wordRe(n).test(expr));
        });
        if (all) { params.add(key); grew = true; }
      });
    }
    if (!grew) break;
  }
  return params;
}

/** JS/TS: `line:type` keys of the sources that are the tool's own command line. */
function jsToolArgumentSourceKeys(ir: ToolArgumentsIR, lines: readonly string[]): Set<string> {
  const keys = new Set<string>();
  const argv = ir.taint.sources.filter(isArgvRead);
  // Another read of the same type on that line (`readline`) is told apart by nothing in a flow.
  const mixed = new Set(ir.taint.sources.filter(s => !isArgvRead(s)).map(s => `${s.line}:${s.type}`));
  for (const s of argv) if (!mixed.has(`${s.line}:${s.type}`)) keys.add(`${s.line}:${s.type}`);
  const params = argv.length > 0 ? jsToolArgumentParams(ir, lines) : new Set<string>();
  if (params.size === 0) return keys;
  const fns = ir.types.find(t => t.name === '<module>')?.methods ?? [];
  for (const s of ir.taint.sources) {
    if (s.type !== 'interprocedural_param') continue;
    const at = interproceduralParam(s);
    const fn = at && fns.find(m => m.name === at.fn && s.line >= m.start_line && s.line <= m.end_line);
    const index = fn ? fn.parameters.findIndex(p => p.name === at!.param) : -1;
    if (fn && index >= 0 && params.has(`${fn.name}#${index}`)) keys.add(`${s.line}:${s.type}`);
  }
  return keys;
}

/** C#: `static void Main(string[] args)`. */
const isCSharpMain = (m: MethodInfo): boolean =>
  m.name === 'Main' && m.modifiers.includes('static')
  && m.parameters.length === 1 && (m.parameters[0].type ?? '').replace(/\s+/g, '') === 'string[]';

/** `line:type` keys of the file's taint sources that are the tool's own arguments. */
export function toolArgumentSourceKeys(ir: ToolArgumentsIR, lines?: readonly string[]): Set<string> {
  const keys = new Set<string>();
  for (const s of ir.taint.sources) {
    if (s.type === 'cli_arg') keys.add(`${s.line}:${s.type}`);
    if (ir.meta.language === 'go' && s.type === 'io_input' && /(?<![\w.])os\s*\.\s*Args\b/.test(sourceRead(s))) keys.add(`${s.line}:${s.type}`);
    if (ir.meta.language === 'csharp' && s.type === 'interprocedural_param' && s.variable) {
      const at = methodOfParam(ir, s.line, s.variable);
      if (at && isCSharpMain(at.method)) keys.add(`${s.line}:${s.type}`);
    }
  }
  if ((ir.meta.language === 'javascript' || ir.meta.language === 'typescript') && lines) {
    for (const key of jsToolArgumentSourceKeys(ir, lines)) keys.add(key);
    return keys;
  }
  if (ir.meta.language !== 'java') return keys;
  const cli = importsCommonsCli(ir);
  for (const s of ir.taint.sources) {
    if (s.type === 'interprocedural_param' && s.variable) {
      const at = methodOfParam(ir, s.line, s.variable);
      if (at && (isMain(at.method) || receivesOnlyMainArgs(ir, at.type, at.method) || isMojoParameterSetter(at.type, at.method))) {
        keys.add(`${s.line}:${s.type}`);
      }
    } else if (s.type === 'io_input' && cli && readsCommandLine(ir, s.line)) {
      keys.add(`${s.line}:${s.type}`);
    }
  }
  return keys;
}

/** What marks a file's flows: which tag each operator source gets, and what else can reach a place. */
interface OperatorSources {
  /** `line:type` of a source → its tag. */
  tags: Map<string, string>;
  /** Does the function around `line` read a request above it? */
  requestAt(line: number): boolean;
  /** Made on first use: following values reads the whole file. */
  values(): OperatorValues;
}

const ENVIRONMENT_TYPES: ReadonlySet<string> = new Set(['env_input', 'env_var']);

function operatorSources(ir: ToolArgumentsIR, lines: readonly string[] | undefined): OperatorSources {
  const tags = new Map<string, string>();
  for (const s of ir.taint.sources) if (ENVIRONMENT_TYPES.has(s.type)) tags.set(`${s.line}:${s.type}`, ENVIRONMENT_INPUT_TAG);
  for (const key of toolArgumentSourceKeys(ir, lines)) tags.set(key, TOOL_ARGUMENTS_TAG);
  const requests = ir.taint.sources.filter(s => s.type.startsWith('http_') || s.type === 'network_input');
  const methods = ir.types.flatMap(t => t.methods);
  const enclosing = memo((line: number): MethodInfo | undefined => {
    let best: MethodInfo | undefined;
    for (const m of methods) {
      if (line < m.start_line || line > m.end_line) continue;
      if (!best || m.end_line - m.start_line < best.end_line - best.start_line) best = m;
    }
    return best;
  });
  let values: OperatorValues | undefined;
  return {
    tags,
    requestAt: memo((line: number): boolean => requests.some(s => s.line <= line && enclosing(s.line) === enclosing(line))),
    values: () => values ??= new OperatorValues(ir, lines ?? [], m => isMain(m) || isCSharpMain(m)
      || ir.types.some(t => t.methods.includes(m) && isMojoParameterSetter(t, m))),
  };
}

/** `fn`, computed once per line. */
function memo<T>(fn: (line: number) => T): (line: number) => T {
  const known = new Map<number, T>();
  return line => {
    if (!known.has(line)) known.set(line, fn(line));
    return known.get(line)!;
  };
}

/** The names of the sinks of a type on a line, as the calls there spell them. */
function sinkMethods(ir: ToolArgumentsIR, line: number, type: string): string[] {
  return ir.taint.sinks.filter(s => s.line === line && s.type === type)
    .map(s => (s.method ?? '').replace(/\(\)$/, '').split(/\.|::/).pop()!);
}

function mark(item: { tags?: string[]; confidence: number }, tag: string, only: boolean, halve: boolean): void {
  item.tags = [...(item.tags ?? []), tag, ...(only ? [OPERATOR_INPUT_TAG] : [])];
  if (halve) item.confidence *= CONFIDENCE_FACTOR;
}

/** Path traversal from the command line of a Java or JS/TS tool keeps half its confidence. */
const halves = (ir: ToolArgumentsIR, sinkType: string, tag: string): boolean =>
  sinkType === 'path_traversal' && tag === TOOL_ARGUMENTS_TAG && /^(?:java|javascript|typescript)$/.test(ir.meta.language);

/**
 * Tag the file's own flows whose source is operator input (`lines`: the
 * file's source), when nothing else can be in the value at the sink. A
 * path-traversal flow from the command line of a Java or JS/TS tool is tagged
 * in any case, as before #1995; its severity is lowered on the same condition.
 */
export function markToolArgumentFlows(ir: ToolArgumentsIR, lines?: readonly string[]): void {
  const flows = ir.taint.flows ?? [];
  if (flows.length === 0) return;
  const operator = operatorSources(ir, lines);
  if (operator.tags.size === 0) return;
  for (const f of flows) {
    const tag = operator.tags.get(`${f.source_line}:${f.source_type}`);
    if (!tag || f.tags?.some(isSourceTag)) continue;
    const only = !operator.requestAt(f.sink_line)
      && operator.values().sinkIsOperators(f.sink_line, sinkMethods(ir, f.sink_line, f.sink_type), undefined);
    const halve = halves(ir, f.sink_type, tag);
    if (only || halve) mark(f, tag, only, halve);
  }
}

/**
 * Tag cross-file paths whose source, in its own file, is operator input, and
 * the copy of each in the sink file's flows (`promoteCrossFilePathsToSinkFlows`).
 */
export function markCrossFileToolArgumentPaths(
  fileAnalyses: Array<{ file: string; analysis: ToolArgumentsIR }>,
  taintPaths: TaintPath[],
  sourceLines?: ReadonlyMap<string, readonly string[]>,
): void {
  const irs = new Map(fileAnalyses.map(f => [f.file, f.analysis]));
  const byFile = new Map<string, OperatorSources>();
  const operatorIn = (file: string): OperatorSources | undefined => {
    let found = byFile.get(file);
    const ir = irs.get(file);
    if (!found && ir) byFile.set(file, found = operatorSources(ir, sourceLines?.get(file)));
    return found;
  };
  for (const tp of taintPaths) {
    if (tp.tags?.some(isSourceTag)) continue;
    const source = operatorIn(tp.source.file);
    const tag = source?.tags.get(`${tp.source.line}:${tp.source.type}`);
    if (!source || !tag) continue;
    const halve = halves(irs.get(tp.source.file)!, tp.sink.type, tag);
    const only = pathIsOperators(tp, irs, operatorIn);
    if (!only && !halve) continue;
    mark(tp, tag, only, halve);
    if (tp.source.file === tp.sink.file) continue;
    const sinkFlows: TaintFlowInfo[] = irs.get(tp.sink.file)?.taint.flows ?? [];
    for (const f of sinkFlows) {
      if (f.sink_line === tp.sink.line && f.sink_type === tp.sink.type && f.source_line === tp.source.line
        && f.source_type === tp.source.type && !f.tags?.some(isSourceTag)) mark(f, tag, only, halve);
    }
  }
}

/** Does nothing but operator input join the path at its source, at any hop or at its sink? */
function pathIsOperators(
  tp: TaintPath,
  irs: ReadonlyMap<string, ToolArgumentsIR>,
  operatorIn: (file: string) => OperatorSources | undefined,
): boolean {
  const places = [{ file: tp.source.file, line: tp.source.line }, ...tp.hops.filter(h => h.file !== tp.sink.file || h.line !== tp.sink.line)];
  // The functions the path goes into: their parameters hold what the calls on it hand over.
  const entered = new Set(places.flatMap(p => (irs.get(p.file)?.calls ?? []).filter(c => c.location.line === p.line).map(c => c.method_name)));
  const operatorAt = (p: { file: string; line: number }, check: (v: OperatorValues) => boolean): boolean => {
    const at = operatorIn(p.file);
    return !!at && !at.requestAt(p.line) && check(at.values());
  };
  return places.every(p => operatorAt(p, v => v.hopIsOperators(p.line, entered)))
    && operatorAt(tp.sink, v => v.sinkIsOperators(tp.sink.line, sinkMethods(irs.get(tp.sink.file)!, tp.sink.line, tp.sink.type), entered));
}
