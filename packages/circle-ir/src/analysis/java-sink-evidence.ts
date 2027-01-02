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
import {
  javaDeclaredReceiverType, javaLocalDeclaration, javaMethodAt, javaTypeRulesOut, type JavaFileFacts,
} from './java-declared-type.js';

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


/**
 * Sink classes with a name that other code can carry too: the package that has
 * to be imported, and whether the object has to be made in the same method, so
 * that its settings are in sight. `limited`: a setting in the method of the
 * call that takes the danger away.
 */
const LIBRARY_CLASSES: Readonly<Record<string, { pkg: string; made?: boolean; limited?: RegExp }>> = {
  HttpUtil: { pkg: 'cn.hutool.http.' },
  DriverManager: { pkg: 'java.sql.' },
  ExpressRunner: { pkg: 'com.ql.util.express.', limited: /\bset(?:ForbidInvokeSecurityRiskMethods|SandBoxMode)\s*\(\s*true\s*\)/ },
  SAXReader: { pkg: 'org.dom4j.io.', made: true },
  SAXBuilder: { pkg: 'org.jdom', made: true },
  Digester: { pkg: 'org.apache.commons.digester', made: true },
};

function isLibraryCall(call: CallInfo, cls: string, facts: JavaFileFacts): boolean {
  const { pkg, made, limited } = LIBRARY_CLASSES[cls]!;
  const method = limited && javaMethodAt(facts.types, call.location.line);
  if (method && limited.test((facts.sourceLines ?? []).slice(method.start_line - 1, method.end_line).join('\n'))) return false;
  const receiver = (call.receiver ?? '').trim();
  const imported = facts.sourceLines?.some(l => l.startsWith('import ') && l.startsWith(pkg, 7) && new RegExp(`\\.(?:${cls}|\\*)\\s*;`).test(l)) ?? false;
  if (!imported && !receiver.startsWith(pkg)) return false;
  if (!made) return call.receiver_type === cls || receiver.split('.').pop() === cls || receiver.startsWith(`new ${cls}(`);
  const init = /^[A-Za-z_]\w*$/.test(receiver) ? javaLocalDeclaration(facts, receiver, call.location.line)?.init ?? '' : receiver;
  return new RegExp(`^new\\s+(?:[\\w.]+\\.)?${cls}\\s*\\(\\s*(?:true|false)?\\s*\\)$`).test(init);
}
function argAt(call: CallInfo, position: number): ArgumentInfo | undefined {
  return call.arguments.find(a => a.position === position);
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

const NUMBER_TYPES: ReadonlySet<string> = new Set([
  'int', 'long', 'short', 'byte', 'double', 'float', 'boolean', 'Integer', 'Long', 'Short', 'Double', 'Float', 'Boolean',
]);

/**
 * Is this format or pattern written out in the code? True when its text names
 * no variable but a number: only string literals, constants and static calls
 * with fixed arguments (`Messages.get("job.missing") + " ({0})"`).
 */
function isFixedText(arg: ArgumentInfo | undefined, facts: JavaFileFacts, line: number): boolean {
  const expr = arg?.expression ?? '';
  if (!expr || expr.length > 2000) return false;
  const bare = expr.replace(/"(?:[^"\\]|\\.)*"/g, '""');
  if (/[Rr]equest|getParameter|getHeader|getenv|getProperty/.test(bare)) return false;
  // A static call starts with a type name; every other name is a variable.
  for (const m of bare.matchAll(/(\.\s*)?\b([A-Za-z_]\w*)\b(\s*\()?/g)) {
    if (/^[A-Z]/.test(m[2])) continue;
    if (m[1] !== undefined && m[3] !== undefined) continue;
    if (m[2] === 'null' || m[2] === 'true' || m[2] === 'false') continue;
    if (m[1] === undefined && m[3] === undefined
      && NUMBER_TYPES.has(javaLocalDeclaration(facts, m[2], line)?.type ?? '')) continue;
    return false;
  }
  return true;
}

/** `Locale.ROOT`, `request.getLocale()`, `userLocale`, `(Locale) null`. */
const LOCALE_RE = /^(?:\w+\s*\.\s*)*Locale\s*\.|^new\s+(?:java\.util\.)?Locale\b|^\(\s*(?:java\.util\.)?Locale\s*\)|(?:^|[\w.])[Ll]ocale(?:\(\))?$|^LOCALE$/;

/**
 * The position of the format in a `format` / `printf` call: the second
 * argument when a `Locale` comes first.
 */
export function javaFormatPosition(call: CallInfo, facts: JavaFileFacts): 0 | 1 {
  if (call.arguments.length < 2 || call.receiver_type === 'MessageFormat' || /\bMessageFormat$/.test(call.receiver ?? '')) return 0;
  const first = (argAt(call, 0)?.expression ?? '').trim();
  if (first === 'null') return 1;
  if (/^[A-Za-z_]\w*$/.test(first)) {
    const type = javaLocalDeclaration(facts, first, call.location.line)?.type;
    if (type !== undefined && type !== 'var') return /^(?:java\.util\.)?Locale$/.test(type) ? 1 : 0;
  }
  return LOCALE_RE.test(first) ? 1 : 0;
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

/** Is what `call` answers used on its line (`x = a.render(b)`, `return render(b)`), and not a call for its effect? */
function isValueOfStatement(call: CallInfo, facts: JavaFileFacts): boolean {
  const line = (facts.sourceLines?.[call.location.line - 1] ?? '').trim();
  // `String page = drawer.render(id)`: named as a page, which another file may send.
  if (/page|html|markup|svg/i.test(`${line} ${javaMethodAt(facts.types, call.location.line)?.name ?? ''}`)) return false;
  const at = line.indexOf(`${call.receiver ? `${call.receiver}.` : ''}${call.method_name}(`);
  return at > 0 && /(?:=|\breturn|[(,?:+])\s*$/.test(line.slice(0, at));
}

/** Is a method called `name` declared by a type of this file around `line`? */
function isOwnMethod(facts: JavaFileFacts, name: string, line: number): boolean {
  return (facts.types ?? []).some(t => line >= t.start_line && line <= t.end_line && t.methods.some(m => m.name === name));
}

/**
 * The declared type of what `call` answers, when it is assigned to a typed
 * local (`Guide guide = render(id)`) or returned as it is from a method. Null
 * when the line shows neither.
 */
function resultType(call: CallInfo, facts: JavaFileFacts): string | null {
  const line = (facts.sourceLines?.[call.location.line - 1] ?? '').trim();
  const written = `${call.receiver ? `${call.receiver}.` : ''}${call.method_name}(`;
  if (written.includes('\n')) return null;
  const at = line.indexOf(written);
  if (at < 0 || !/^\)*\s*;/.test(line.slice(closingParen(line, at + written.length - 1)))) return null;
  const before = line.slice(0, at);
  if (/^return\s+$/.test(before)) return javaMethodAt(facts.types, call.location.line)?.return_type ?? null;
  const declared = /^(?:final\s+)?([A-Z][\w.]*(?:<[^=;()]*>)?(?:\[\])*)\s+\w+\s*=\s*$/.exec(before);
  return declared ? declared[1] : null;
}

/** The index after the parenthesis that closes the one at `open`; the end of the text when it stays open. */
function closingParen(text: string, open: number): number {
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    if (text[i] === '(') depth++;
    else if (text[i] === ')' && --depth === 0) return i + 1;
  }
  return text.length;
}

/** Answers that are, or may hold, the text of a page. */
const PAGE_RESULT_RE = /^[A-Z][A-Z0-9]?$|\b(?:void|String|CharSequence|Object|byte|char|var)\b|String|Buffer|Stream|Writer|Html|HTML|Markup|View|Page|Resp|Resource|Document|Node|Element|Content|\?/;
/** Answers that are, or may name, a place in the file system. */
const PLACE_RESULT_RE = /^[A-Z][A-Z0-9]?$|\b(?:void|String|CharSequence|Object|var)\b|Path|File|Dir|UR[IL]|Resource|Source|Stream|Location|\?/;

/** Names that speak of the markup a check or a renderer handles. */
const MARKUP_NAME_RE = /html|markup|xss|saniti|antisamy|script|css|\btag|wiki|markdown|richtext/i;
/** Names that speak of a place in a file system or on a server. */
const PLACE_NAME_RE = /path|file|dir|folder|root|home|base|ur[il]\b|location|resource|source|parent|workspace|storage/i;
/** `MetricNames.of(…)`, `com.acme.Names.of(…)`: a call on a type, not on an object. */
const TYPE_RECEIVER_RE = /^(?:[a-z]\w*\.)*[A-Z][A-Z0-9_]*[a-z]\w*$/;
const BUILDER_CHAIN_RE = /\b(?:builder|newBuilder)\(\s*\)|\bnew\s+\w*Builder\b/;

/** Values a JAX-RS body writer sends as they are; any other object is serialised. */
const RAW_BODY_RE = /^[A-Z][A-Z0-9]?$|\b(?:String|CharSequence|Object|byte|char|var|File|Path)\b|Buffer|Stream|Reader|Html|HTML/;

/**
 * `Response.ok(entity)`: proven to send no page when the media type is written
 * out and is not one a browser renders, or when the entity is declared as an
 * object, which the framework serialises.
 */
function sendsNoPage(call: CallInfo, facts: JavaFileFacts): boolean {
  const rendered = /html|xml|svg|text|\*|WILDCARD/i;
  const entity = argAt(call, 0);
  const media = (argAt(call, 1)?.expression ?? '').trim();
  if (/^"[^"]*"$|^MediaType\.\w+$/.test(media)) return !rendered.test(media);
  if (media) return false;
  const line = call.location.line;
  const method = javaMethodAt(facts.types, line);
  if (!method) return false;
  const produces = (list: readonly string[]): string | undefined => list.find(a => /^Produces\b/.test(a));
  const type = facts.types?.find(t => line >= t.start_line && line <= t.end_line && t.methods.includes(method));
  const declared = produces(method.annotations) ?? produces(type?.annotations ?? []);
  if (declared && /["_.A-Z]/.test(declared.slice('Produces'.length))) return !rendered.test(declared.slice('Produces'.length));
  const expr = (entity?.expression ?? '').trim();
  if (!/^[a-z_]\w*$/.test(expr)) return false;
  let written = javaLocalDeclaration(facts, expr, line)?.type ?? '';
  // `T entity` with `<T extends BaseModel>` on the type.
  if (/^[A-Z][A-Z0-9]?$/.test(written) && type) {
    const header = (facts.sourceLines ?? []).slice(type.start_line - 1, type.start_line + 5).join(' ');
    written = new RegExp(`[<,]\\s*${written}\\s+extends\\s+([\\w.]+)`).exec(header)?.[1] ?? written;
  }
  return /^[A-Z][\w.]*(?:<.*>)?$/.test(written) && !RAW_BODY_RE.test(written);
}

/** Calls that hand a template a value under a name. */
const TEMPLATE_VALUE_CALLS: ReadonlySet<string> = new Set(['put', 'setVariable', 'addAttribute', 'addObject']);
const TEMPLATE_CLASSES: ReadonlySet<string> = new Set(['VelocityContext', 'Context', 'ModelMap', 'ModelAndView']);

/**
 * `context.put("escape", new EscapeTool())`, `context.put("device", device)`:
 * the template gets a tool, a number or an object of the program. What the
 * template prints of it is decided there; no text goes to the page here.
 */
function givesTemplateNoText(call: CallInfo, facts: JavaFileFacts): boolean {
  const value = (argAt(call, 1)?.expression ?? '').trim();
  if (/^new\s+[A-Z]\w*\(\s*\)$/.test(value)) return !/^new\s+(?:String|Map|\w*Map|\w*List|\w*Set)\b/.test(value);
  if (!/^[a-z_]\w*$/.test(value)) return false;
  const type = javaLocalDeclaration(facts, value, call.location.line)?.type ?? '';
  if (NUMBER_TYPES.has(type)) return true;
  return /^[A-Z][\w.]*(?:<.*>)?$/.test(type) && !RAW_BODY_RE.test(type) && !/^(?:\w*Map|Properties|Model|List|Collection|Set|Iterable)$/.test(type);
}

/** Calls of a name every program uses for its own purposes, seen without a class in the pattern. */
function isOwnPurpose(call: CallInfo, type: SinkType, facts: JavaFileFacts, declared: string | null): boolean {
  const line = call.location.line;
  const receiver = call.receiver ?? '';
  const own = receiver === '' || receiver === 'this';
  const result = resultType(call, facts);
  if (type === 'xss') {
    // A check answers whether a value is right. It writes nothing; only one
    // that handles markup can let it through to a page.
    if (call.method_name === 'validate') {
      if (declared === null && !own && !TYPE_RECEIVER_RE.test(receiver)) return false;
      return ![receiver, declared ?? '', ...call.arguments.map(a => a.expression ?? '')].some(t => MARKUP_NAME_RE.test(t));
    }
    // `ServerResponse.ok().render("tags", model)` names a view; its engine escapes the model.
    if (call.method_name === 'render' && /^ServerResponse\s*\./.test(receiver)) return true;
    if (call.method_name === 'output' && (BUILDER_CHAIN_RE.test(receiver) || (own && isOwnMethod(facts, 'output', line)))) return true;
    if (call.method_name === 'render' || call.method_name === 'output') return result !== null && !PAGE_RESULT_RE.test(result);
    return false;
  }
  if (type === 'path_traversal' && call.method_name === 'resolve') {
    if (result !== null && !PLACE_RESULT_RE.test(result)) return true;
    // `Path.resolve` is a method of an object: not one of this class, nor a static one.
    if (own) return isOwnMethod(facts, 'resolve', line);
    if (TYPE_RECEIVER_RE.test(receiver)) return !PLACE_NAME_RE.test(receiver.split('.').pop() ?? '');
    if (declared && /^[A-Z]/.test(declared) && !/^[A-Z][A-Z0-9]?$/.test(declared)) return !PLACE_NAME_RE.test(declared) && declared !== 'Object';
    // It takes one value, or several strings; a lookup by two keys is another method.
    return call.arguments.length >= 2 && /^(?:this\.)?\w+$/.test(receiver) && !PLACE_NAME_RE.test(receiver);
  }
  return false;
}

/** `Console`, `OsgiConsole`: what a command prints to. */
const CONSOLE_CLASS_RE = /(?:^|\.)\w{0,40}Console$/;

/** Sinks whose danger is in an argument: called without one, the method is another overload. */
const NEEDS_ARGUMENT: ReadonlySet<SinkType> = new Set(['sql_injection', 'xss', 'path_traversal', 'nosql_injection', 'ldap_injection', 'redos']);

/**
 * `statement.executeQuery()` after `statement = c.prepareStatement(sql)` or
 * `statement.addBatch(sql)`, when `sql` is not written out in the code.
 */
function runsBuiltText(call: CallInfo, facts: JavaFileFacts): boolean {
  const method = javaMethodAt(facts.types, call.location.line);
  if (!method || !facts.sourceLines || !/^\w+$/.test(call.receiver ?? '')) return false;
  const before = facts.sourceLines.slice(method.start_line - 1, call.location.line).join('\n');
  const given = new RegExp(`(?<![\\w.])${call.receiver}\\s*(?:=[^;=]*?\\.\\s*prepare(?:Statement|Call)|\\.\\s*addBatch)\\(\\s*("[^"\\n]*"\\s*[,)]|\\w+)?`, 'g');
  return [...before.matchAll(given)].some(([, text]) => {
    if (text === undefined) return true;
    if (text.startsWith('"') || /^[A-Z][A-Z0-9_]+$/.test(text)) return false;
    const init = javaLocalDeclaration(facts, text, call.location.line)?.init;
    return !init || !/^"[^"]*"$/.test(init);
  });
}

/** True when the matched Java sink is proven by the code to be another kind of call. */
export function isDisprovedJavaSink(call: CallInfo, pattern: SinkPattern, facts: JavaFileFacts): boolean {
  const type = pattern.type;
  const fqn = call.receiver_type_fqn ?? '';
  const inPackages = (list: readonly string[] | undefined): boolean => !!fqn && !!list?.some(p => fqn.startsWith(p));

  // `statement.executeQuery()` runs what `prepareStatement(sql)` was given, and
  // `result.output()` reads a value. A method reference passes its argument later.
  if (NEEDS_ARGUMENT.has(type) && call.arguments.length === 0 && pattern.arg_positions.length > 0
    && !call.reference_form && !call.is_constructor && !(type === 'sql_injection' && runsBuiltText(call, facts))) return true;

  // `requests`, `axios`, `etree` are modules of other languages, not Java classes.
  if (/^[a-z][\w]*$/.test(pattern.class ?? '') && pattern.class !== 'constructor') return true;

  const declared = javaDeclaredReceiverType(call, facts);
  // Only the variable's name led to the class; the declaration says otherwise.
  if (pattern.class && pattern.class !== 'constructor' && call.receiver && declared !== pattern.class
    && javaTypeRulesOut(declared, pattern.class, facts)) return true;
  if (!pattern.class && isOwnPurpose(call, type, facts, declared)) return true;

  // A pattern written in the code is no attacker's, whatever it is matched against.
  if (type === 'redos') return isFixedText(argAt(call, 0), facts, call.location.line);

  // `Json.createReader(…).readObject()` answers a map of texts and numbers.
  if (type === 'deserialization' && call.method_name === 'readObject') {
    return /(?:^|[^\w])Json(?:Provider\.provider\(\))?\s*\.\s*createReader\s*\(/.test(call.receiver ?? '')
      || declared === 'JsonReader';
  }

  if (pattern.class && Object.hasOwn(LIBRARY_CLASSES, pattern.class)) return !isLibraryCall(call, pattern.class, facts);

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
    if (pattern.class === 'Response' && call.method_name === 'ok') return sendsNoPage(call, facts);
    if (TEMPLATE_CLASSES.has(pattern.class ?? '') && TEMPLATE_VALUE_CALLS.has(call.method_name)) return givesTemplateNoText(call, facts);
    if (pattern.class) return false;
    // `render(text)` that answers the text: the write of it is the sink.
    if (call.method_name === 'render' && isValueOfStatement(call, facts)) return !mayBeReturnedAsPage(facts, call.location.line);
    // A JSON printer makes the text; the write of it is the sink.
    if (call.method_name === 'print' && /^J(?:son|SON)\w*(?:\.|$)/.test(call.receiver ?? '')) return !mayBeReturnedAsPage(facts, call.location.line);
    // The `print` / `println` of every writer takes one value.
    if (call.method_name === 'print' || call.method_name === 'println') {
      // A command line, not a page.
      if (CONSOLE_CLASS_RE.test(declared ?? '') || /\bSystem\.(?:out|err)\b/.test(call.receiver ?? '')) return true;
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
    return isFixedText(argAt(call, javaFormatPosition(call, facts)), facts, call.location.line);
  }
  return false;
}
