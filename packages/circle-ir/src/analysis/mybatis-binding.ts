/**
 * Resolves `mybatis_mapper_call` against the SQL of the mapper.
 *
 * The rule marks a tainted value handed to a mapper method; whether that is an
 * injection depends on the statement, which lives in an annotation or in the
 * mapper's XML file. `#{…}` binds a value as a parameter, `${…}` pastes it into
 * the SQL text. In a project scan the interface is known, and the XML is when
 * the caller passes it in `AnalyzerOptions.resources` (`isProjectResourceFile`
 * lists it). A call is dropped only when the statement was read and holds no
 * `${`, or when every parameter of the method is a number or a boolean. A
 * statement that cannot be read keeps the finding.
 */
import type { CircleIR, MethodInfo, TypeInfo } from '../types/index.js';

export const MYBATIS_XML_RE = /(?:mapper[^\\/]*|(?:^|[\\/])(?:mappers|mybatis)[\\/].*|(?:^|[\\/])mapper[\\/].*)\.xml$/i;

const SQL_ANNOTATION_RE = /^(?:[\w.]+\.)?(Select|Insert|Update|Delete)\s*\(/;
const PROVIDER_RE = /^(?:[\w.]+\.)?(?:Select|Insert|Update|Delete)Provider\b/;
const NOT_TEXT_TYPE_RE = /^(?:(?:java\.lang\.)?(?:Integer|Long|Short|Byte|Double|Float|Boolean)|int|long|short|byte|double|float|boolean)$/;

/** Statement id → whether its text, includes resolved, holds only bound values. */
type Statements = Map<string, boolean>;

/** Mapper namespace → statements of a MyBatis XML file. Null for another XML file. */
function readMapperXml(text: string): { namespace: string; statements: Statements } | null {
  const plain = text.replace(/<!--(?:[^-]|-(?!->))*-->/g, '');
  const ns = /<mapper\s[^>]*?\bnamespace\s*=\s*["']([^"']+)["']/.exec(plain);
  if (!ns) return null;
  const bodies = (tag: string): Array<[string, string]> => {
    const out: Array<[string, string]> = [];
    const open = new RegExp(`<${tag}\\s([^>]*)>`, 'g');
    const close = `</${tag}>`;
    for (let m = open.exec(plain); m; m = open.exec(plain)) {
      const id = /\bid\s*=\s*["']([^"']+)["']/.exec(m[1]);
      const end = plain.indexOf(close, open.lastIndex);
      if (end < 0) break;
      if (id) out.push([id[1], plain.slice(open.lastIndex, end)]);
      open.lastIndex = end;
    }
    return out;
  };
  const fragments = new Map(bodies('sql'));
  const bound = (body: string, depth: number): boolean => {
    if (body.includes('${') || depth > 5) return false;
    for (const inc of body.matchAll(/<include\s[^>]*?\brefid\s*=\s*["']([^"']+)["']/g)) {
      const fragment = fragments.get(inc[1].replace(`${ns[1]}.`, ''));
      if (fragment === undefined || !bound(fragment, depth + 1)) return false;
    }
    return true;
  };
  const statements: Statements = new Map();
  for (const tag of ['select', 'insert', 'update', 'delete']) {
    for (const [id, body] of bodies(tag)) statements.set(id, (statements.get(id) ?? true) && bound(body, 0));
  }
  return { namespace: ns[1], statements };
}

/** The statement written in an annotation: true bound, false not, undefined when there is none to read. */
function annotationBound(method: MethodInfo): boolean | undefined {
  if (method.annotations.some(a => PROVIDER_RE.test(a))) return false;
  const sql = method.annotations.filter(a => SQL_ANNOTATION_RE.test(a));
  if (sql.length === 0) return undefined;
  return sql.every(a => {
    if (a.includes('${')) return false;
    // Text from a constant is not in the annotation.
    const rest = a.slice(a.indexOf('(')).replace(/"(?:[^"\\]|\\.)*"/g, '').replace(/\s+/g, '');
    return /^\((?:value=)?[{},+]*\)$/.test(rest);
  });
}

function onlyNumbers(method: MethodInfo): boolean {
  return method.parameters.length > 0 && method.parameters.every(p => NOT_TEXT_TYPE_RE.test((p.type ?? '').trim()));
}

/** Drop mapper calls whose statement binds every value. Mutates `taint.sinks` and `taint.flows`; returns the number of sinks removed. */
export function dropBoundMapperCalls(
  fileAnalyses: ReadonlyArray<{ file: string; analysis: CircleIR }>,
  resources: ReadonlyMap<string, string> | undefined,
): number {
  const holding = fileAnalyses.filter(f => f.analysis.taint.sinks.some(s => s.type === 'mybatis_mapper_call'));
  if (holding.length === 0) return 0;

  const interfaces = new Map<string, Array<{ fqn: string; type: TypeInfo }>>();
  for (const { analysis } of fileAnalyses) {
    if (analysis.meta.language !== 'java') continue;
    for (const type of analysis.types) {
      if (type.kind !== 'interface') continue;
      const pkg = type.package ?? analysis.meta.package ?? '';
      const list = interfaces.get(type.name) ?? [];
      list.push({ fqn: pkg ? `${pkg}.${type.name}` : type.name, type });
      interfaces.set(type.name, list);
    }
  }
  // One namespace can be spread over files, or be there once per database.
  const xml = new Map<string, Statements[]>();
  for (const [path, text] of resources ?? []) {
    if (!/\.xml$/i.test(path) || !text.includes('<mapper')) continue;
    const mapper = readMapperXml(text);
    if (mapper) xml.set(mapper.namespace, [...(xml.get(mapper.namespace) ?? []), mapper.statements]);
  }

  const isBound = (fqn: string, method: MethodInfo): boolean => {
    if (onlyNumbers(method)) return true;
    const annotated = annotationBound(method);
    const inXml = (xml.get(fqn) ?? []).flatMap(s => s.has(method.name) ? [s.get(method.name) === true] : []);
    if (annotated === undefined && inXml.length === 0) return false;
    return annotated !== false && inXml.every(Boolean);
  };

  let removed = 0;
  for (const { analysis } of holding) {
    const { taint, imports, calls } = analysis;
    const pkg = analysis.meta.package ?? analysis.types[0]?.package ?? '';
    const dropped = new Set<number>();
    const kept = new Set<number>();
    for (const sink of taint.sinks) {
      if (sink.type !== 'mybatis_mapper_call') continue;
      const at = calls.filter(c => c.location.line === sink.line && c.method_name === sink.method
        && (sink.callColumn === undefined || c.location.column === undefined || c.location.column === sink.callColumn));
      const bound = at.length > 0 && at.every(call => {
        const name = (call.receiver_type ?? '').split('.').pop() ?? '';
        const candidates = interfaces.get(name) ?? [];
        const imported = imports.find(i => !i.is_wildcard && i.imported_name === name)?.from_package;
        const target = candidates.length === 1 && (imported === undefined || candidates[0].fqn === `${imported}.${name}`)
          ? candidates[0]
          : candidates.find(c => c.fqn === `${imported ?? pkg}.${name}`);
        // MyBatis allows no overloads; with one, the call cannot be told.
        const methods = target?.type.methods.filter(m => m.name === call.method_name) ?? [];
        return target !== undefined && methods.length === 1 && isBound(target.fqn, methods[0]);
      });
      (bound ? dropped : kept).add(sink.line);
    }
    for (const l of kept) dropped.delete(l);
    if (dropped.size === 0) continue;
    const gone = (type: string, line: number): boolean => type === 'mybatis_mapper_call' && dropped.has(line);
    // In place: the project graph holds the same arrays.
    for (let i = taint.sinks.length - 1; i >= 0; i--) {
      if (gone(taint.sinks[i].type, taint.sinks[i].line)) { taint.sinks.splice(i, 1); removed++; }
    }
    const flows = taint.flows ?? [];
    for (let i = flows.length - 1; i >= 0; i--) if (gone(flows[i].sink_type, flows[i].sink_line)) flows.splice(i, 1);
  }
  return removed;
}
