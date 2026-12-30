/**
 * Java calls that share a method name with a sink but are proven to be
 * something else.
 *
 * Many Java sink patterns match by method name and by what the receiver is
 * called (`client.get`, `parser.parse`, `next.print`). This module drops such a
 * match only on positive evidence in the file: the declared type of the
 * receiver, the shape of the arguments, or the text of the format. An
 * unresolved receiver, or a type of the project itself, keeps the sink.
 */
import type { ArgumentInfo, CallInfo, MethodInfo, SinkType, TypeInfo } from '../types/index.js';
import type { SinkPattern } from '../types/config.js';

/**
 * Packages whose types never do what a sink of this kind describes, whatever
 * the variable is called.
 */
const UNRELATED_PACKAGES: Partial<Record<SinkType, readonly string[]>> = {
  // Clients of a store, a queue or a cluster: `get(key)` names a record, the
  // address is set where the client is built.
  ssrf: [
    'java.util.', 'redis.clients.jedis.', 'io.lettuce.core.', 'org.redisson.', 'net.spy.memcached.',
    'org.elasticsearch.client.', 'co.elastic.clients.', 'org.opensearch.client.', 'com.mongodb.',
    'org.apache.zookeeper.', 'org.apache.curator.', 'io.etcd.jetcd.', 'io.minio.',
    'software.amazon.awssdk.services.', 'com.amazonaws.services.', 'com.google.cloud.storage.',
    'com.github.benmanes.caffeine.', 'com.google.common.cache.', 'com.hazelcast.',
    'io.fabric8.kubernetes.client.', 'io.kubernetes.client.',
  ],
  // Bean validation answers with a list of errors and writes nothing.
  xss: [
    'org.springframework.validation.', 'jakarta.validation.', 'javax.validation.',
    'jakarta.mail.', 'javax.mail.',
  ],
};
/**
 * Parsers of a route pattern, a date, a number, a command line, JSON, Markdown
 * or CSV: they read neither XML nor code.
 */
const PLAIN_PARSER_PACKAGES: readonly string[] = [
  'org.springframework.web.util.', 'org.springframework.http.', 'org.springframework.format.',
  'org.springframework.scheduling.support.', 'java.time.', 'java.text.', 'java.util.',
  'org.joda.time.', 'com.google.gson.', 'org.json.', 'com.jayway.jsonpath.',
  'org.apache.commons.cli.', 'org.apache.commons.csv.', 'com.opencsv.', 'picocli.',
  'org.commonmark.', 'com.vladsch.flexmark.', 'com.google.i18n.phonenumbers.',
  'com.auth0.jwt.', 'io.jsonwebtoken.',
];
/** Simple names distinctive enough for a getter: `var p = getPathPatternParser()`. */
const PLAIN_PARSER_GETTER_RE = /^(?:this\.)?get(?:PathPatternParser|DateTimeFormatter|CommandLineParser|JsonParser)\(\s*\)$/;

const HTTP_VERBS: ReadonlySet<string> = new Set(['get', 'post', 'put', 'delete', 'head', 'patch', 'options']);
const CLASS_LITERAL_RE = /^[A-Za-z_][\w.]*(?:\[\])*\.class$/;
const JSON_WRITERS: ReadonlySet<string> = new Set(['writeValueAsString', 'toJson']);
/** An argument that may be what a project's own `print(...)` writes to. */
const OUTPUT_ARGUMENT_RE = /resp|writer|stream|\bout\b|output|printer/i;
const HANDLER_ANNOTATION_RE = /^(?:(?:Request|Get|Post|Put|Delete|Patch|Exception|Message)(?:Mapping|Handler)|SendTo|ResponseBody|GET|POST|PUT|DELETE|PATCH|Path|Produces|Get|Post|Put|Delete|Patch)\b/;

export interface JavaFileFacts {
  sourceLines?: readonly string[];
  types?: readonly TypeInfo[];
}

function argAt(call: CallInfo, position: number): ArgumentInfo | undefined {
  return call.arguments.find(a => a.position === position);
}

/** The innermost method around `line`. */
export function javaMethodAt(types: readonly TypeInfo[] | undefined, line: number): MethodInfo | undefined {
  let best: MethodInfo | undefined;
  for (const t of types ?? []) {
    if (line < t.start_line || line > t.end_line) continue;
    for (const m of t.methods) {
      if (line < m.start_line || line > m.end_line) continue;
      if (!best || m.end_line - m.start_line < best.end_line - best.start_line) best = m;
    }
  }
  return best;
}

/**
 * The initialiser of local `name`, or its declared type when it is a
 * parameter, read upwards from `line` to the start of the method. Null when
 * neither is found.
 */
export function javaLocalDeclaration(
  facts: JavaFileFacts, name: string, line: number,
): { type: string; init: string } | null {
  const lines = facts.sourceLines;
  if (!lines || !/^[A-Za-z_]\w*$/.test(name)) return null;
  const method = javaMethodAt(facts.types, line);
  if (!method) return null;
  const decl = new RegExp(`(?:^|[^\\w.])((?:[\\w.]+)(?:<[^=;()]*>)?(?:\\[\\])*)\\s+${name}\\s*(?:=(?!=)\\s*(.*))?(?:;|$)`);
  for (let l = line; l >= method.start_line; l--) {
    const text = lines[l - 1] ?? '';
    if (!text.includes(name)) continue;
    const m = decl.exec(text);
    if (m && m[1] !== 'return' && m[1] !== 'throw') return { type: m[1], init: (m[2] ?? '').replace(/;\s*(?:\/\/.*)?$/, '').trim() };
  }
  const param = method.parameters.find(p => p.name === name);
  return param?.type ? { type: param.type, init: '' } : null;
}

const IO_TYPE_RE = /^(?:java\.io\.)?\w*(?:Writer|OutputStream|PrintStream|InputStream|Reader)$/;

/**
 * Is this argument proven to be an open writer or stream, not a file name?
 * `new PrintWriter(x)` takes either.
 */
export function javaIsOpenStream(facts: JavaFileFacts, expression: string, line: number): boolean {
  const expr = expression.trim();
  const created = /^new\s+([\w.]+)\s*\(/.exec(expr);
  if (created) return IO_TYPE_RE.test(created[1]);
  if (!/^[A-Za-z_]\w*$/.test(expr)) return false;
  const decl = javaLocalDeclaration(facts, expr, line);
  if (!decl) return false;
  if (decl.type !== 'var') return IO_TYPE_RE.test(decl.type);
  const init = /^new\s+([\w.]+)\s*\(/.exec(decl.init);
  return init !== null && IO_TYPE_RE.test(init[1]);
}

/**
 * Is the format written out in the code? True when its text names no variable:
 * only string literals, constants and static calls with fixed arguments
 * (`Messages.get("job.missing") + " ({0})"`).
 */
function isFixedFormat(arg: ArgumentInfo | undefined): boolean {
  const expr = arg?.expression ?? '';
  if (!expr || expr.length > 2000) return false;
  const bare = expr.replace(/"(?:[^"\\]|\\.)*"/g, '""');
  // `format(Locale, format, args)`: the format is the next argument.
  if (/Locale|[Rr]equest|getParameter|getHeader|getenv|getProperty/.test(bare)) return false;
  // A static call starts with a type name; every other name is a variable.
  for (const m of bare.matchAll(/(\.\s*)?\b([A-Za-z_]\w*)\b(\s*\()?/g)) {
    if (/^[A-Z]/.test(m[2])) continue;
    if (m[1] !== undefined && m[3] !== undefined) continue;
    if (m[2] === 'null' || m[2] === 'true' || m[2] === 'false') continue;
    return false;
  }
  return true;
}

/** A handler whose returned value is the response body, unless it is declared as JSON. */
function returnsPage(method: MethodInfo): boolean {
  if ((method.return_type ?? 'void') === 'void') return false;
  const handler = method.annotations.filter(a => HANDLER_ANNOTATION_RE.test(a));
  return handler.length > 0 && !handler.some(a => /json/i.test(a));
}

/** Names of the methods called in the page-returning handlers of a file, computed once for its types. */
const pageCallees = new WeakMap<readonly TypeInfo[], Set<string>>();

function calledByPages(facts: JavaFileFacts): Set<string> {
  if (!facts.types) return new Set();
  const cached = pageCallees.get(facts.types);
  if (cached) return cached;
  const names = new Set<string>();
  for (const t of facts.types) {
    for (const m of t.methods) {
      if (!returnsPage(m)) continue;
      const text = (facts.sourceLines ?? []).slice(m.start_line - 1, m.end_line).join('\n');
      for (const c of text.slice(text.indexOf('{') + 1).matchAll(/\b([A-Za-z_]\w*)\s*\(/g)) names.add(c[1]);
    }
  }
  pageCallees.set(facts.types, names);
  return names;
}

/** Can the value made on `line` be the page: in such a handler, or in a helper one of this file calls? */
function mayBeReturnedAsPage(facts: JavaFileFacts, line: number): boolean {
  const method = javaMethodAt(facts.types, line);
  return !method || returnsPage(method) || calledByPages(facts).has(method.name);
}

/** True when the matched Java sink is proven by the code to be another kind of call. */
export function isDisprovedJavaSink(call: CallInfo, pattern: SinkPattern, facts: JavaFileFacts): boolean {
  const type = pattern.type;
  const fqn = call.receiver_type_fqn ?? '';
  const inPackages = (list: readonly string[] | undefined): boolean => !!fqn && !!list?.some(p => fqn.startsWith(p));

  if (type === 'ssrf') {
    if (inPackages(UNRELATED_PACKAGES.ssrf)) return true;
    // `client.get(Post.class, name)` looks a record up by its type. An HTTP
    // client takes the address first; a class alone (`builder.get(Post.class)`)
    // or after a chain (`target(url).request().get(…)`) can be a JAX-RS request.
    return HTTP_VERBS.has(call.method_name) && call.arguments.length >= 2
      && /^(?:this\.)?\w+$/.test(call.receiver ?? '')
      && CLASS_LITERAL_RE.test((argAt(call, 0)?.expression ?? '').trim());
  }

  if (type === 'xss') {
    if (inPackages(UNRELATED_PACKAGES.xss)) return true;
    // Serialising is no output: the write of the JSON text is the sink. Kept
    // in a handler whose return value is the page.
    if (JSON_WRITERS.has(call.method_name) && pattern.class) return !mayBeReturnedAsPage(facts, call.location.line);
    if (pattern.class) return false;
    // `address.validate()` is handed no text.
    if (call.method_name === 'validate') return call.arguments.length === 0;
    // The `print` / `println` of every writer takes one value.
    if (call.method_name === 'print' || call.method_name === 'println') {
      return call.arguments.length >= 2 && !call.arguments.some(a => OUTPUT_ARGUMENT_RE.test(a.expression ?? a.variable ?? ''));
    }
    return false;
  }

  if ((type === 'xxe' || type === 'code_injection') && call.method_name === 'parse') {
    if (inPackages(PLAIN_PARSER_PACKAGES)) return true;
    if (call.receiver_type !== 'var' || !call.receiver) return false;
    const decl = javaLocalDeclaration(facts, call.receiver, call.location.line);
    return decl !== null && PLAIN_PARSER_GETTER_RE.test(decl.init);
  }

  if (type === 'path_traversal' && !call.receiver && call.arguments.length > 0
    && /(?:^|\.)Print(?:Writer|Stream)$/.test(call.method_name)) {
    return javaIsOpenStream(facts, argAt(call, 0)?.expression ?? '', call.location.line);
  }

  if (type === 'format_string' && pattern.arg_positions.length === 1 && pattern.arg_positions[0] === 0) {
    return isFixedFormat(argAt(call, 0));
  }
  return false;
}
