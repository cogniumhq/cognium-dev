/**
 * CliMainReflectionSuppressPass — cognium-dev #162 Option B, narrowed by #1654
 *
 * Drops Java reflection `code_injection` sinks whose class-name (or
 * receiver) taint comes from `main(String[])`'s `args`, in files that
 * look like a fat-jar CLI tool's own artifact — files that ship a
 * `main(String[])` entry point AND carry no web-framework entry-point
 * signal anywhere in the file. The `main(String[])` on the same
 * compilation unit is the trust boundary for argv; a demo `main` on a
 * library class does not make every other method's parameters argv.
 *
 * Motivation (from the ticket):
 *
 *     // antlr/tool/.../TestRig.java — 5 reflection sinks reported HIGH
 *     public static void main(String[] args) throws Exception {
 *         TestRig testRig = new TestRig(args);
 *         ...
 *     }
 *     public void process() throws Exception {
 *         String lexerName = grammarName + "Lexer";
 *         ClassLoader cl = Thread.currentThread().getContextClassLoader();
 *         Class<? extends Lexer> lexerClass =
 *             cl.loadClass(lexerName).asSubclass(Lexer.class);   // sink
 *         Constructor<? extends Lexer> lexerCtor =
 *             lexerClass.getConstructor(CharStream.class);
 *         Lexer lexer = lexerCtor.newInstance((CharStream)null);  // sink
 *         ...
 *     }
 *
 * This is documented behaviour of ANTLR's `TestRig` developer CLI —
 * same shape as `javac`, `java -jar`, `python -m`. The tool's whole
 * purpose is "give me a grammar name from the command line and I'll
 * run it." Blocked 5/49 HIGH FPs in the top-100 Java harness.
 *
 * ## Signal
 *
 * Language MUST be Java. Per-file signal (all must hold):
 *
 *   1. Some type in the file declares a `main(String[])` method
 *      (matches `looksLikeMainMethod` in `entry-point-detection.ts`).
 *   2. NO type in the file carries a Tier-1 class-level web-framework
 *      annotation (`@RestController`, `@Controller`, `@Service`,
 *      `@Component`, `@Path`, `@WebServlet`, `@ServerEndpoint`,
 *      `@FeignClient`, `@Repository`).
 *   3. NO method in the file carries a Tier-1 method-level
 *      web-framework annotation (Spring `@*Mapping`, `@KafkaListener`,
 *      `@JmsListener`, JAX-RS `@GET/@POST/…`, `@Scheduled`, `@Path`,
 *      `@DataBoundConstructor`/`@DataBoundSetter`).
 *   4. NO type in the file extends a Tier-1 supertype (HttpServlet,
 *      GenericServlet, Filter, HandlerInterceptor, CommandLineRunner,
 *      SimpleChannelInboundHandler, etc.).
 *
 * ## Action
 *
 * When the signal fires, drop from the `SinkFilterResult.sinks` list
 * (the authoritative sink array consumed by `TaintPropagationPass` and
 * folded into `taint.sinks` by `analyzer.ts`) every sink whose
 * `type === 'code_injection'` AND `method` is a Java reflection
 * / ClassLoader surface method AND whose dangerous argument or
 * reflection receiver is derived from `main`'s `args` (including
 * aliases, same-file helpers, constructor parameters, and fields
 * assigned from argv). A `Class.forName` fed by a non-argv parameter
 * stays, even when the same file declares a demo `main` (#1654).
 * The gate does NOT touch other `code_injection` shapes:
 * ScriptEngine.eval / GroovyShell.evaluate / SpEL `parseExpression`
 * remain flagged in CLI tools because they evaluate scripts (a
 * genuinely dangerous CLI misuse), not just class names.
 * Unproven argv origin keeps the sink (recall-safe).
 *
 * ## Pipeline slot
 *
 * Runs after `SinkSemanticsPass` (so its curated-registry drops have
 * already fired) and before `TaintPropagationPass` (so the flow
 * generators never see the dropped sinks). Emits no findings.
 *
 * ## Pillar I / safety
 *
 * - Pure per-file heuristic; no LLM, no filesystem, no config knobs.
 * - False-negative-safe: any web-framework signal in the file
 *   (annotation OR supertype OR Tier-1 method annotation) disables
 *   the gate. Recall preserved for `@RestController` classes,
 *   `HttpServlet` subclasses, Netty handlers, Jenkins plugins, and
 *   Kafka/JMS listeners that happen to also expose a `main`.
 *   Argv-origin that cannot be proven also keeps the sink, so a
 *   library `Class.forName(tag)` next to a demo `main` is reported.
 * - Reflection-only: `Runtime.exec`, `ProcessBuilder.start`,
 *   `Statement.execute`, `ObjectInputStream.readObject`, SpEL,
 *   Groovy, ScriptEngine — all unaffected.
 * - Java-only: non-Java sources fall through untouched.
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import type { CallInfo, MethodInfo, TaintSink, TypeInfo } from '../../types/index.js';
import type { SinkFilterResult } from './sink-filter-pass.js';

export interface CliMainReflectionSuppressResult {
  /** Whether the fat-jar CLI signal fired for this file. */
  cliMainSignal: boolean;
  /** Number of reflection `code_injection` / `deserialization` sinks dropped. */
  droppedCount: number;
}

/**
 * Java reflection + ClassLoader methods that produce `code_injection`
 * sinks via `configs/sinks/code_injection.yaml`. Simple-name match on
 * `sink.method`. Kept intentionally narrow — script-engine /
 * expression-language sinks (`eval`, `evaluate`, `parseExpression`,
 * `getBeanInfo`, `getEngineByName`) are NOT in this set, so those
 * still fire in CLI artifacts.
 */
const REFLECTION_SINK_METHODS: ReadonlySet<string> = new Set([
  'forName',
  'newInstance',
  'invoke',
  'getMethod',
  'getDeclaredMethod',
  'getConstructor',
  'getDeclaredConstructor',
  'loadClass',
  'defineClass',
]);

/**
 * Tier-1 class-level web-framework annotations. Simple-name match
 * (annotation strings in `TypeInfo.annotations` may include the `@`
 * prefix and generic args — we strip both). Any single match kills
 * the gate for this file.
 */
const TIER_1_CLASS_ANNOTATIONS: ReadonlySet<string> = new Set([
  // Spring MVC
  'RestController',
  'Controller',
  // Spring stereotype beans
  'Service',
  'Repository',
  'Component',
  // JAX-RS resource class
  'Path',
  // Servlet 3.0 annotation-based servlet
  'WebServlet',
  // JSR-356 WebSocket endpoint
  'ServerEndpoint',
  // Declarative HTTP client
  'FeignClient',
]);

/**
 * Tier-1 method-level web-framework annotations. Any single match
 * kills the gate.
 */
const TIER_1_METHOD_ANNOTATIONS: ReadonlySet<string> = new Set([
  // Spring MVC
  'RequestMapping',
  'GetMapping',
  'PostMapping',
  'PutMapping',
  'DeleteMapping',
  'PatchMapping',
  // Spring messaging / WebSocket
  'MessageMapping',
  'SubscribeMapping',
  // Spring messaging listeners
  'KafkaListener',
  'KafkaHandler',
  'RabbitListener',
  'RabbitHandler',
  'JmsListener',
  'StreamListener',
  // Spring Cloud AWS
  'SqsListener',
  'SqsHandler',
  // Spring application events
  'EventListener',
  // CRON / scheduled
  'Scheduled',
  // JAX-RS
  'Path',
  'GET',
  'POST',
  'PUT',
  'DELETE',
  'PATCH',
  'HEAD',
  'OPTIONS',
  // Jenkins Stapler form-binding
  'DataBoundConstructor',
  'DataBoundSetter',
]);

/**
 * Tier-1 supertypes whose subclasses declare framework entry points
 * via lifecycle methods (HttpServlet.doGet, ChannelHandler.channelRead,
 * CommandLineRunner.run, etc.). Simple-name match on
 * `TypeInfo.extends` and each `TypeInfo.implements[]` entry (generics
 * stripped).
 */
const TIER_1_SUPERTYPES: ReadonlySet<string> = new Set([
  'HttpServlet',
  'GenericServlet',
  'Filter',
  'HandlerInterceptor',
  'AsyncHandlerInterceptor',
  'CommandLineRunner',
  'ApplicationRunner',
  'SimpleChannelInboundHandler',
  'ChannelInboundHandler',
  'ChannelInboundHandlerAdapter',
  'ChannelDuplexHandler',
  'NettyRequestProcessor',
  'Converter',
  'SingleValueConverter',
  'ConverterMatcher',
  'AbstractReflectionConverter',
  'AbstractSingleValueConverter',
  'AbstractCollectionConverter',
]);

/**
 * Normalize an annotation string to its simple name. Handles `@Foo`,
 * `Foo`, `@Foo(...)`, `pkg.Foo`, and `Foo<T>` shapes. Returns the
 * bare identifier (`Foo`) for the lookup.
 */
function normalizeAnnotation(raw: string): string {
  let s = raw.trim();
  if (s.startsWith('@')) s = s.slice(1);
  const parenIdx = s.indexOf('(');
  if (parenIdx >= 0) s = s.slice(0, parenIdx);
  const genericIdx = s.indexOf('<');
  if (genericIdx >= 0) s = s.slice(0, genericIdx);
  const dotIdx = s.lastIndexOf('.');
  if (dotIdx >= 0) s = s.slice(dotIdx + 1);
  return s.trim();
}

/** Strip generics + package qualifier from a supertype reference. */
function normalizeSupertype(raw: string): string {
  let s = raw.trim();
  const genericIdx = s.indexOf('<');
  if (genericIdx >= 0) s = s.slice(0, genericIdx);
  const dotIdx = s.lastIndexOf('.');
  if (dotIdx >= 0) s = s.slice(dotIdx + 1);
  return s.trim();
}

/**
 * Detect the `main(String[] args)` entry-point shape. Static isn't
 * required by the JVM launcher spec strictly (some launchers accept
 * instance mains), but every real Java CLI uses `public static void
 * main(String[])`. We match on the parameter shape only — one string
 * array — matching `looksLikeMainMethod` in
 * `src/analysis/entry-point-detection.ts`.
 */
function isMainMethod(name: string, paramTypes: readonly (string | null)[]): boolean {
  if (name !== 'main') return false;
  if (paramTypes.length !== 1) return false;
  const t = paramTypes[0];
  if (!t) return false;
  const bare = t.replace(/\s+/g, '');
  return bare === 'String[]' || bare === 'java.lang.String[]';
}

interface MethodRef {
  type: TypeInfo;
  method: MethodInfo;
}

interface ArgvTaint {
  /** method.start_line → names in that method derived from main's args. */
  namesByMethod: Map<number, Set<string>>;
  /** Field names assigned from argv-derived values. */
  fields: Set<string>;
  /** method.start_line → locals holding a Class/Constructor/Method loaded via argv reflection. */
  reflectionByMethod: Map<number, Set<string>>;
  methods: MethodRef[];
  /** Fields hidden by a same-named parameter or local in a method. */
  shadowOf: (method: MethodInfo) => Set<string>;
}

const MAX_ARGV_ROUNDS = 12;

function wordRe(name: string): RegExp {
  return new RegExp(`(?<![\\w$])${name.replace(/\$/g, '\\$')}(?![\\w$])`);
}

function isIdentStart(ch: string): boolean {
  return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || ch === '_' || ch === '$';
}

function isIdentPart(ch: string): boolean {
  return isIdentStart(ch) || (ch >= '0' && ch <= '9');
}

function trailingIdent(s: string): string | undefined {
  let end = s.length;
  while (end > 0 && (s[end - 1] === ' ' || s[end - 1] === '\t')) end--;
  let start = end;
  while (start > 0 && isIdentPart(s[start - 1]!)) start--;
  if (start === end || !isIdentStart(s[start]!)) return undefined;
  return s.slice(start, end);
}

function stripJavaNoise(line: string): string {
  const comment = line.indexOf('//');
  let s = comment >= 0 ? line.slice(0, comment) : line;
  s = s.replace(/"(?:\\.|[^"\\])*"/g, '""');
  s = s.replace(/'(?:\\.|[^'\\])*'/g, "''");
  return s;
}

function enclosingMethod(methods: readonly MethodRef[], line: number): MethodRef | undefined {
  let best: MethodRef | undefined;
  for (const ref of methods) {
    if (line < ref.method.start_line || line > ref.method.end_line) continue;
    if (!best || ref.method.end_line - ref.method.start_line < best.method.end_line - best.method.start_line) {
      best = ref;
    }
  }
  return best;
}

function namesOf(map: Map<number, Set<string>>, method: MethodInfo): Set<string> {
  let set = map.get(method.start_line);
  if (!set) {
    set = new Set();
    map.set(method.start_line, set);
  }
  return set;
}

function addName(map: Map<number, Set<string>>, method: MethodInfo, name: string): boolean {
  const set = namesOf(map, method);
  if (set.has(name)) return false;
  set.add(name);
  return true;
}

function expressionMentions(
  expr: string,
  names: ReadonlySet<string>,
  fields: ReadonlySet<string>,
  shadowed: ReadonlySet<string> = new Set(),
): boolean {
  const cleaned = stripJavaNoise(expr);
  for (const name of names) {
    if (wordRe(name).test(cleaned)) return true;
  }
  for (const field of fields) {
    // A parameter or local of the same name hides the field: only
    // `this.field` still reads it.
    const re = shadowed.has(field)
      ? new RegExp(`\\bthis\\s*\\.\\s*${field.replace(/\$/g, '\\$')}(?![\\w$])`)
      : wordRe(field);
    if (re.test(cleaned)) return true;
  }
  return false;
}

const NOT_A_TYPE = new Set(['return', 'throw', 'new', 'else', 'case', 'yield', 'assert']);

/**
 * Field names hidden in `method` by a parameter or a local declaration of the
 * same name (`load(String name)` next to a `name` field). Over-reporting a
 * shadow only keeps a sink, so the local scan is a loose text match.
 */
function shadowedFields(
  method: MethodInfo,
  fieldNames: ReadonlySet<string>,
  lines: readonly string[],
): Set<string> {
  const out = new Set<string>();
  for (const p of method.parameters) {
    if (fieldNames.has(p.name)) out.add(p.name);
  }
  const start = Math.max(1, method.start_line);
  const end = Math.min(lines.length, method.end_line);
  for (const field of fieldNames) {
    if (out.has(field)) continue;
    const decl = new RegExp(
      `([A-Za-z_$][\\w$.]*)(?:<[^;=()]*>)?(?:\\[\\])*\\s+${field.replace(/\$/g, '\\$')}\\s*(?:=(?!=)|;|:|,|\\))`,
    );
    for (let lineNo = start; lineNo <= end; lineNo++) {
      const m = decl.exec(stripJavaNoise(lines[lineNo - 1] ?? ''));
      if (m && !NOT_A_TYPE.has(m[1]!)) {
        out.add(field);
        break;
      }
    }
  }
  return out;
}

function resolveCallee(call: CallInfo, types: readonly TypeInfo[]): MethodRef | undefined {
  const arity = call.arguments.length;
  const matches: MethodRef[] = [];
  for (const type of types) {
    for (const method of type.methods) {
      if (method.name !== call.method_name) continue;
      if (method.parameters.length !== arity) continue;
      matches.push({ type, method });
    }
  }
  if (matches.length === 1) return matches[0];
  if (call.receiver_type) {
    const typed = matches.filter((m) => m.type.name === call.receiver_type);
    if (typed.length === 1) return typed[0];
  }
  if (call.is_constructor) {
    const ctors = matches.filter((m) => m.type.name === call.method_name);
    if (ctors.length === 1) return ctors[0];
  }
  return undefined;
}

function assignmentParts(line: string): { lhs: string; rhs: string; thisQualified: boolean } | undefined {
  const cleaned = stripJavaNoise(line);
  const eq = cleaned.search(/(?<![!<>=])=(?!=)/);
  if (eq < 0) return undefined;
  const lhs = cleaned.slice(0, eq);
  const rhs = cleaned.slice(eq + 1).replace(/;\s*$/, '').trim();
  const lhsName = trailingIdent(lhs);
  if (!lhsName || !rhs) return undefined;
  const thisQualified = /\bthis\s*\.\s*[A-Za-z_$][\w$]*\s*$/.test(lhs);
  return { lhs: lhsName, rhs, thisQualified };
}

function receiverRoot(receiver: string | null): string | null {
  if (!receiver) return null;
  const m = receiver.trim().match(/^([A-Za-z_$][\w$]*)/);
  return m ? m[1] : null;
}

function rhsIsReflectionCall(rhs: string): boolean {
  for (const method of REFLECTION_SINK_METHODS) {
    if (new RegExp(`\\b${method}\\s*\\(`).test(rhs)) return true;
  }
  return false;
}

/**
 * Intra-file argv taint from every `main(String[])` parameter.
 * Tracks aliases, same-file helper/constructor parameters, fields
 * written from argv, and locals that hold a class loaded through
 * argv-driven reflection (the ANTLR TestRig chain).
 */
function collectArgvTaint(
  types: readonly TypeInfo[],
  calls: readonly CallInfo[],
  code: string,
): ArgvTaint {
  const methods: MethodRef[] = [];
  const fieldNames = new Set<string>();
  for (const type of types) {
    for (const field of type.fields) fieldNames.add(field.name);
    for (const method of type.methods) methods.push({ type, method });
  }

  const namesByMethod = new Map<number, Set<string>>();
  const reflectionByMethod = new Map<number, Set<string>>();
  const fields = new Set<string>();
  const lines = code.split('\n');
  const shadowByMethod = new Map<number, Set<string>>();
  const shadowOf = (method: MethodInfo): Set<string> => {
    let set = shadowByMethod.get(method.start_line);
    if (!set) {
      set = shadowedFields(method, fieldNames, lines);
      shadowByMethod.set(method.start_line, set);
    }
    return set;
  };

  for (const ref of methods) {
    const paramTypes = ref.method.parameters.map((p) => p.type);
    if (!isMainMethod(ref.method.name, paramTypes)) continue;
    const argName = ref.method.parameters[0]?.name;
    if (argName) addName(namesByMethod, ref.method, argName);
  }

  for (let round = 0; round < MAX_ARGV_ROUNDS; round++) {
    let grew = false;

    for (const call of calls) {
      const caller = enclosingMethod(methods, call.location.line);
      if (!caller) continue;
      const callerNames = namesOf(namesByMethod, caller.method);
      const callee = resolveCallee(call, types);
      if (!callee) continue;
      call.arguments.forEach((arg, i) => {
        const param = callee.method.parameters[i];
        if (!param) return;
        if (expressionMentions(arg.expression, callerNames, fields, shadowOf(caller.method))) {
          if (addName(namesByMethod, callee.method, param.name)) grew = true;
        }
      });
    }

    for (const ref of methods) {
      const methodNames = namesOf(namesByMethod, ref.method);
      const methodReflection = namesOf(reflectionByMethod, ref.method);
      const shadowed = shadowOf(ref.method);
      const start = Math.max(1, ref.method.start_line);
      const end = Math.min(lines.length, ref.method.end_line);
      for (let lineNo = start; lineNo <= end; lineNo++) {
        const raw = lines[lineNo - 1] ?? '';
        const parts = assignmentParts(raw);
        if (!parts) continue;
        const rhsTainted = expressionMentions(parts.rhs, methodNames, fields, shadowed);
        const rhsReflection =
          rhsIsReflectionCall(parts.rhs) &&
          (rhsTainted || expressionMentions(parts.rhs, methodReflection, new Set()));
        const rhsFromReflectionLocal = [...methodReflection].some((n) => wordRe(n).test(stripJavaNoise(parts.rhs)));

        if (rhsTainted && !methodNames.has(parts.lhs)) {
          methodNames.add(parts.lhs);
          grew = true;
        }
        if ((rhsReflection || rhsFromReflectionLocal) && !methodReflection.has(parts.lhs)) {
          methodReflection.add(parts.lhs);
          grew = true;
        }
        const writesField =
          fieldNames.has(parts.lhs) && (parts.thisQualified || !shadowed.has(parts.lhs));
        if (rhsTainted && writesField && !fields.has(parts.lhs)) {
          fields.add(parts.lhs);
          grew = true;
        }
      }
    }

    if (!grew) break;
  }

  return { namesByMethod, fields, reflectionByMethod, methods, shadowOf };
}

function sinkTaintComesFromMainArgs(
  sink: TaintSink,
  calls: readonly CallInfo[],
  argv: ArgvTaint,
  code: string,
): boolean {
  if (!code) return false;
  const method = enclosingMethod(argv.methods, sink.line);
  const methodNames = method ? namesOf(argv.namesByMethod, method.method) : new Set<string>();
  const methodReflection = method ? namesOf(argv.reflectionByMethod, method.method) : new Set<string>();
  const shadowed = method ? argv.shadowOf(method.method) : new Set<string>();

  const call = calls.find(
    (c) => c.location.line === sink.line && c.method_name === sink.method,
  );

  if (call) {
    const positions = sink.argPositions && sink.argPositions.length > 0
      ? sink.argPositions
      : call.arguments.map((a) => a.position);
    for (const pos of positions) {
      const arg = call.arguments.find((a) => a.position === pos);
      if (arg && expressionMentions(arg.expression, methodNames, argv.fields, shadowed)) return true;
    }
    const recv = receiverRoot(call.receiver);
    const thisField = /^this\s*\.\s*([A-Za-z_$][\w$]*)/.exec(call.receiver?.trim() ?? '')?.[1];
    if (
      (recv &&
        (methodNames.has(recv) ||
          methodReflection.has(recv) ||
          (argv.fields.has(recv) && !shadowed.has(recv)))) ||
      (thisField !== undefined && argv.fields.has(thisField))
    ) {
      return true;
    }
    return false;
  }

  const line = code.split('\n')[sink.line - 1] ?? '';
  return expressionMentions(line, methodNames, argv.fields, shadowed) ||
    expressionMentions(line, methodReflection, new Set());
}

export class CliMainReflectionSuppressPass
  implements AnalysisPass<CliMainReflectionSuppressResult>
{
  readonly name = 'cli-main-reflection-suppress';
  readonly category = 'security' as const;

  run(ctx: PassContext): CliMainReflectionSuppressResult {
    const { graph, language } = ctx;

    // Java-only gate. Non-Java IR falls through untouched.
    if (language !== 'java') {
      return { cliMainSignal: false, droppedCount: 0 };
    }

    const types = graph.ir.types;
    if (!types || types.length === 0) {
      return { cliMainSignal: false, droppedCount: 0 };
    }

    // Signal condition (1): main(String[]) present anywhere in file.
    let hasMain = false;
    // Disqualifiers (2), (3), (4): any Tier-1 web-framework signal.
    let hasFrameworkSignal = false;

    for (const type of types) {
      // (2) class-level annotations
      for (const ann of type.annotations) {
        if (TIER_1_CLASS_ANNOTATIONS.has(normalizeAnnotation(ann))) {
          hasFrameworkSignal = true;
          break;
        }
      }
      if (hasFrameworkSignal) break;

      // (4) supertype match — `extends` slot + every `implements` slot.
      if (type.extends && TIER_1_SUPERTYPES.has(normalizeSupertype(type.extends))) {
        hasFrameworkSignal = true;
        break;
      }
      for (const impl of type.implements) {
        if (TIER_1_SUPERTYPES.has(normalizeSupertype(impl))) {
          hasFrameworkSignal = true;
          break;
        }
      }
      if (hasFrameworkSignal) break;

      for (const method of type.methods) {
        // (3) method-level annotations
        for (const ann of method.annotations) {
          if (TIER_1_METHOD_ANNOTATIONS.has(normalizeAnnotation(ann))) {
            hasFrameworkSignal = true;
            break;
          }
        }
        if (hasFrameworkSignal) break;

        // (1) main(String[]) shape
        if (!hasMain) {
          const paramTypes = method.parameters.map((p) => p.type);
          if (isMainMethod(method.name, paramTypes)) {
            hasMain = true;
          }
        }
      }
      if (hasFrameworkSignal) break;
    }

    const cliMainSignal = hasMain && !hasFrameworkSignal;
    if (!cliMainSignal) {
      return { cliMainSignal: false, droppedCount: 0 };
    }

    // Drop reflection code_injection sinks in place. The authoritative
    // sink list in the real pipeline is `SinkFilterResult.sinks` — that
    // is what `analyzer.ts` assembles the final `taint.sinks` from and
    // what `TaintPropagationPass` / `InterproceduralPass` consume.
    // `graph.ir.taint.sinks` starts empty and is never populated by the
    // pipeline, so mutating it alone would be a no-op. Prefer the
    // sink-filter result; fall back to `graph.ir.taint.sinks` for
    // stand-alone unit-test harnesses that don't run `SinkFilterPass`.
    const sinks: import('../../types/index.js').TaintSink[] = ctx.hasResult('sink-filter')
      ? ctx.getResult<SinkFilterResult>('sink-filter').sinks
      : graph.ir.taint.sinks;

    const argvTaint = collectArgvTaint(types, graph.ir.calls, ctx.code);
    let droppedCount = 0;
    const kept = sinks.filter((sink) => {
      const reflectionSink =
        sink.type === 'code_injection' ||
        (sink.type === 'deserialization' && sink.method === 'forName');
      if (!reflectionSink) return true;
      if (!sink.method) return true;
      if (!REFLECTION_SINK_METHODS.has(sink.method)) return true;
      if (!sinkTaintComesFromMainArgs(sink, graph.ir.calls, argvTaint, ctx.code)) {
        return true;
      }
      droppedCount++;
      return false;
    });

    if (droppedCount > 0) {
      sinks.length = 0;
      sinks.push(...kept);
    }

    return { cliMainSignal: true, droppedCount };
  }
}
