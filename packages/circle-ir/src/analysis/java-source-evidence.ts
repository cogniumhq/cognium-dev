/**
 * Java calls that share a method name with an input of the program but are
 * proven to read something of its own: a setting of the virtual machine, a
 * table the class fills itself, a constant, or a value that is no map at all.
 */
import type { CallInfo } from '../types/index.js';
import type { SourcePattern } from '../types/config.js';
import { javaDeclaredReceiverType, javaIsOwnTable, javaTypeRulesOut, type JavaFileFacts } from './java-declared-type.js';

/** Properties the virtual machine sets itself. */
const MACHINE_PROPERTY_RE = /^"(?:user\.(?:dir|home|name|language|country|timezone)|java\.[\w.]+|os\.(?:name|arch|version)|(?:line|file|path)\.separator|file\.encoding|native\.encoding|sun\.[\w.]+)"$/;

/** Holders of one value and lists, whose `get` takes no key: a variable called `current` or `params` is no map by its name. */
const VALUE_HOLDERS: ReadonlySet<string> = new Set([
  'ThreadLocal', 'InheritableThreadLocal', 'ScopedValue', 'AtomicReference', 'AtomicInteger', 'AtomicLong', 'AtomicBoolean',
  'Optional', 'Supplier', 'Future', 'CompletableFuture', 'ObjectProvider', 'Provider', 'Calendar', 'BitSet', 'ByteBuffer',
  'List', 'ArrayList', 'LinkedList', 'Vector',
]);
const MAP_CLASSES: ReadonlySet<string> = new Set(['Map', 'HashMap', 'LinkedHashMap', 'TreeMap', 'ConcurrentHashMap', 'Hashtable']);
/** `Kind.ARCHIVE.getValue()`: a constant of the program answers. */
const CONSTANT_RECEIVER_RE = /^(?:\w+\.)*[A-Z][A-Z0-9_]*[a-z]\w*\.[A-Z][A-Z0-9_]+$/;

/** True when the matched Java source is proven by the code to be no input. */
export function isDisprovedJavaSource(call: CallInfo, pattern: SourcePattern, facts: JavaFileFacts): boolean {
  if (pattern.type === 'env_input') {
    return call.method_name === 'getProperty' && pattern.class === 'System'
      && MACHINE_PROPERTY_RE.test((call.arguments.find(a => a.position === 0)?.expression ?? '').trim());
  }
  // `headers`, `args` and `form` are the request objects of a Python framework.
  if (/^[a-z]\w*$/.test(pattern.class ?? '') && pattern.class !== 'constructor') return true;
  if (!pattern.class && CONSTANT_RECEIVER_RE.test(call.receiver ?? '')) return true;
  // `part.content()` reads an upload; `content(text)` and `builder.content(text)` are given one.
  if (!pattern.class && call.method_name === 'content') return call.arguments.length > 0;
  if (pattern.type !== 'plugin_param' || !MAP_CLASSES.has(pattern.class ?? '')) return false;
  if (call.arguments.length === 0 && !call.reference_form) return true;
  if (javaIsOwnTable(call, facts)) return true;
  const declared = javaDeclaredReceiverType(call, facts);
  return declared !== null && VALUE_HOLDERS.has(declared) && javaTypeRulesOut(declared, 'Map', facts);
}
