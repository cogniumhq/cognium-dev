/**
 * What a Java file itself says about the type of a receiver.
 *
 * Source and sink patterns that name a class also match by the name of the
 * variable (`context.put` for a template context, `config.get` for a map).
 * When the file declares the variable with a type that has nothing to do with
 * the class, the name proves nothing and the match is dropped. A receiver
 * without a declaration in the file keeps the match by name.
 */
import type { CallInfo, MethodInfo, TypeInfo } from '../types/index.js';

export interface JavaFileFacts {
  sourceLines?: readonly string[];
  types?: readonly TypeInfo[];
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
  // `x instanceof Map<?, ?> name` and `for (Row name : rows)`.
  const bound = new RegExp(`(?:\\binstanceof\\s+(?:final\\s+)?|\\bfor\\s*\\(\\s*(?:final\\s+)?)([\\w.]+)(?:<[^()]*>)?(?:\\[\\])*\\s+${name}\\b(?!\\s*=)`);
  for (let l = line; l >= method.start_line; l--) {
    const text = lines[l - 1] ?? '';
    if (!text.includes(name)) continue;
    const b = bound.exec(text);
    if (b) return { type: b[1], init: '' };
    const m = decl.exec(text);
    if (m && m[1] !== 'return' && m[1] !== 'throw') return { type: m[1], init: (m[2] ?? '').replace(/;\s*(?:\/\/.*)?$/, '').trim() };
  }
  const param = method.parameters.find(p => p.name === name);
  return param?.type ? { type: param.type, init: '' } : null;
}

/** `java.util.Map<String, X>[]` → `Map`. */
export function javaSimpleTypeName(type: string): string {
  const lt = type.indexOf('<');
  return (lt >= 0 ? type.slice(0, lt) : type).replace(/\[\]|\.\.\.|\s/g, '').split('.').pop() ?? '';
}

/** `name` of `this.name` and `name`; null for any other receiver. */
function plainName(receiver: string | null | undefined): { name: string; field: boolean } | null {
  const m = /^(this\.)?([A-Za-z_]\w*)$/.exec(receiver ?? '');
  return m ? { name: m[2], field: m[1] !== undefined } : null;
}

/** The field `name` of the types around `line`, and the type that declares it. */
function fieldAt(facts: JavaFileFacts, name: string, line: number): { type: string; modifiers: string[] } | null {
  for (const t of facts.types ?? []) {
    if (line < t.start_line || line > t.end_line) continue;
    const f = (t.fields ?? []).find(x => x.name === name);
    if (f?.type) return { type: f.type, modifiers: f.modifiers };
  }
  return null;
}

/**
 * The simple name of the type the file declares for the receiver of `call`: a
 * local (a `var` counts when it is made with `new X(…)`), a parameter, or a
 * field. Null when the file does not say.
 */
export function javaDeclaredReceiverType(call: CallInfo, facts: JavaFileFacts): string | null {
  const recv = plainName(call.receiver);
  if (!recv) return null;
  const local = recv.field ? null : javaLocalDeclaration(facts, recv.name, call.location.line);
  if (local) {
    if (local.type !== 'var') return javaSimpleTypeName(local.type);
    const created = /^new\s+([\w.]+)\s*[<(]/.exec(local.init);
    return created ? javaSimpleTypeName(created[1]) : null;
  }
  // A lambda parameter hides a field and has no type in the text.
  const own = (facts.sourceLines?.[call.location.line - 1] ?? '');
  if (!recv.field && new RegExp(`\\b${recv.name}\\s*(?:,[^()]*\\))?\\s*->`).test(own)) return null;
  const field = fieldAt(facts, recv.name, call.location.line);
  // A name the file-wide table resolves to another type is hidden by something this reading missed.
  if (!field) return null;
  const simple = javaSimpleTypeName(field.type);
  return !call.receiver_type || call.receiver_type === simple ? simple : null;
}

/** Types that say nothing about the object behind them. */
const OPEN_TYPES: ReadonlySet<string> = new Set([
  'Object', 'var', 'Appendable', 'Closeable', 'AutoCloseable', 'Flushable', 'Readable', 'Serializable', 'Cloneable',
  'Comparable', 'CharSequence', 'Iterable', 'Collection', 'Wrapper', 'DataInput', 'DataOutput', 'Runnable', 'Callable',
]);

function words(name: string): string[] {
  return name.replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/([A-Z])(?=[A-Z][a-z])/g, '$1 ').toLowerCase().split(/[ _]/);
}

/**
 * Is a receiver declared as `declared` proven not to be a `className`? True
 * when the two names share no word and no class of this file joins them. Two
 * names with a common word (`RestOperations` and `RestTemplate`, `Session` and
 * `HttpSession`) may be related.
 */
export function javaTypeRulesOut(declared: string | null, className: string, facts: JavaFileFacts): boolean {
  if (!declared || !/^[A-Z]/.test(declared) || OPEN_TYPES.has(declared) || /^[A-Z][A-Z0-9]?$/.test(declared)) return false;
  const wanted = new Set(words(className.replace(/^\*/, '').split('.').pop() ?? className));
  if (words(declared).some(w => wanted.has(w))) return false;
  // A type of this file that extends something may be one through its parent.
  const own = facts.types?.find(t => t.name === declared);
  return !own || (!own.extends && (own.implements ?? []).length === 0);
}

/** Code that reads what a visitor sends: the servlet API, Spring and JAX-RS handlers. */
const READS_REQUEST_RE = /\b(?:Http)?Servlet(?:Server)?Request\b|\bServer(?:Http|WebExchange|Request)\w*|@(?:Request(?:Param|Body|Header|Part)|PathVariable|CookieValue|ModelAttribute|QueryParam|PathParam|FormParam|HeaderParam)\b/;
const FIXED_TABLE_RE = /=\s*(?:Map\.(?:of|ofEntries|copyOf)|ImmutableMap\.|Collections\.(?:unmodifiable|empty|singleton)\w*Map)\b/;

/**
 * Is the receiver a field this class fills itself: declared with its own new
 * collection (`private final Map<String, Job> jobs = new HashMap<>()`), or a
 * `static final` table? Reading it back is no input of the program. In a file
 * that reads requests a table that can be filled later may hold their values.
 */
export function javaIsOwnTable(call: CallInfo, facts: JavaFileFacts): boolean {
  const recv = plainName(call.receiver);
  if (!recv || !facts.sourceLines) return false;
  if (!recv.field && javaLocalDeclaration(facts, recv.name, call.location.line)) return false;
  const field = fieldAt(facts, recv.name, call.location.line);
  if (!field) return false;
  const isDeclaration = (l: string): boolean => /\b(?:private|static|final)\b/.test(l) && l.includes(recv.name);
  if (facts.sourceLines.some(l => READS_REQUEST_RE.test(l))) {
    return field.modifiers.includes('final') && facts.sourceLines.some(l => isDeclaration(l) && FIXED_TABLE_RE.test(l));
  }
  if (field.modifiers.includes('static') && field.modifiers.includes('final')) return true;
  if (!field.modifiers.includes('private')) return false;
  const init = new RegExp(`\\b${recv.name}\\s*=\\s*(?:new\\s+[\\w.]*(?:Map|Hashtable|Cache)\\b|[\\w.]*\\b(?:Map\\.of|Collections\\.\\w+|Maps\\.\\w+|CacheBuilder|Caffeine)\\b)`);
  return facts.sourceLines.some(l => /\bprivate\b/.test(l) && l.includes(recv.name) && init.test(l));
}

const JAVA_CONTAINER_TYPE_RE = /^(?:Component|Service|Repository|Controller|RestController|ControllerAdvice|RestControllerAdvice|Configuration|Singleton|ApplicationScoped|SessionScoped|RequestScoped|Dependent|Named|Stateless|Stateful|Path|Provider)\b/;
const JAVA_INJECT_RE = /^(?:Inject|Autowired)\b/;

/** Is the class made by a dependency-injection container (Spring, CDI, Guice, JAX-RS)? */
export function isJavaContainerBuilt(type: TypeInfo, ctor: TypeInfo['methods'][number]): boolean {
  return type.annotations.some(a => JAVA_CONTAINER_TYPE_RE.test(a.split('.').pop() ?? a))
    || type.methods.some(m => m.name === ctor.name && m.annotations.some(a => JAVA_INJECT_RE.test(a.split('.').pop() ?? a)));
}
