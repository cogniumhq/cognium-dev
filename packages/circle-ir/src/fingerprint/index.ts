/**
 * Function fingerprints (`fp@0`) — experimental, opt-in.
 *
 * Nothing in `analyze()` calls this module, so analysis output is unchanged;
 * a consumer that wants fingerprints calls `deriveFunctionFingerprints`.
 * Covers Java, TypeScript and JavaScript.
 *
 * Each function body becomes a labelled program dependence graph (see
 * `graph.ts`) whose labels carry operations, library names, small literals
 * and erased types, never names declared in the file (`labels.ts`). From it:
 * - `fp_exact`: an order-free hash; equal bodies up to renaming and the
 *   order of independent statements share it.
 * - `fp_wl`: Weisfeiler-Lehman feature bags at depths 1–3 for similarity
 *   (`wlSimilarity`, weighted Jaccard).
 * When `ids@0.1` covers the function, its `decl` and `body` ids are attached.
 */

import { disposeTree, parse, type Node, type SupportedLanguage, type Tree } from '../core/parser.js';
import { deriveJavaIds } from '../stable-ids/java.js';
import { deriveTypeScriptIds } from '../stable-ids/typescript.js';
import type { StableDecl, StableIdFile } from '../stable-ids/types.js';
import { PdgBuilder, erasedSignature, type Pdg } from './graph.js';
import { FINGERPRINT_SCHEME, fingerprintGraph, type FingerprintScheme, type WlFeatures } from './hash.js';
import type { FileNames, LabelScope } from './labels.js';

export { FINGERPRINT_SCHEME, wlSimilarity, type FingerprintScheme, type WlFeatures } from './hash.js';
export { eraseType } from './labels.js';
export type { Pdg, PdgNode, PdgEdge } from './graph.js';

export interface FunctionFingerprint {
  scheme: FingerprintScheme;
  /** The function's own name, or null when anonymous. */
  name: string | null;
  /** The syntax node kind (`method_declaration`, `arrow_function`, …). */
  kind: string;
  /** 1-based, inclusive (display only; never a key). */
  start_line: number;
  end_line: number;
  /** `ids@0.1` declaration and body ids, when the function has them. */
  decl: string | null;
  body: string | null;
  /** Size of the labelled graph. */
  nodes: number;
  edges: number;
  fp_exact: string;
  fp_wl: WlFeatures[];
}

export interface FingerprintFile {
  scheme: FingerprintScheme;
  file: string;
  language: 'java' | 'typescript' | 'javascript';
  functions: FunctionFingerprint[];
  /** True when the parse had errors; functions under an error region may be missing. */
  partial: boolean;
}

export interface FingerprintOptions {
  /** Attach `ids@0.1` decl and body ids (default true). */
  stableIds?: boolean;
  /** Keep each function's labelled graph on the result (debugging; default false). */
  keepGraph?: boolean;
}

/** True when `fp@0` covers the language. */
export function fingerprintSupport(language: SupportedLanguage): boolean {
  return language === 'java' || language === 'typescript' || language === 'javascript' || language === 'tsx';
}

const JAVA_FUNCTIONS = new Set(['method_declaration', 'constructor_declaration', 'lambda_expression']);
const TS_FUNCTIONS = new Set([
  'function_declaration', 'generator_function_declaration', 'method_definition',
  'arrow_function', 'function_expression', 'function', 'generator_function',
]);
const NESTED_FUNCTIONS = new Set([...JAVA_FUNCTIONS, ...TS_FUNCTIONS]);
const TYPE_DECLS = new Set([
  'class_declaration', 'interface_declaration', 'enum_declaration', 'record_declaration',
  'type_alias_declaration', 'abstract_class_declaration', 'annotation_type_declaration', 'class',
]);

function walk(node: Node, visit: (n: Node) => void): void {
  const stack: Node[] = [node];
  while (stack.length > 0) {
    const n = stack.pop()!;
    visit(n);
    for (let i = n.namedChildCount - 1; i >= 0; i--) {
      const c = n.namedChild(i);
      if (c) stack.push(c);
    }
  }
}

function patternNames(node: Node | null): string[] {
  if (!node) return [];
  if (node.type === 'identifier' || node.type === 'shorthand_property_identifier_pattern') return [node.text];
  const out: string[] = [];
  walk(node, n => {
    if (n !== node && (n.type === 'identifier' || n.type === 'shorthand_property_identifier_pattern')) {
      // Skip default values' reads and type names.
      const p = n.parent;
      if (p && (p.type === 'assignment_pattern' || p.type === 'object_assignment_pattern') && p.childForFieldName('right')?.id === n.id) return;
      out.push(n.text);
    }
  });
  return out;
}

function collectFileNames(root: Node, language: 'java' | 'typescript'): FileNames {
  const names: FileNames = { functions: new Set(), methods: new Set(), types: new Set(), members: new Set(), imports: new Map() };
  walk(root, n => {
    const t = n.type;
    if (TYPE_DECLS.has(t)) {
      const nm = n.childForFieldName('name');
      if (nm) names.types.add(nm.text);
    } else if (t === 'method_declaration' || t === 'constructor_declaration' || t === 'function_declaration' || t === 'generator_function_declaration' || t === 'method_definition' || t === 'method_signature' || t === 'abstract_method_signature') {
      const nm = n.childForFieldName('name');
      if (nm) {
        names.functions.add(nm.text);
        if (t !== 'function_declaration' && t !== 'generator_function_declaration') names.methods.add(nm.text);
      }
    } else if (t === 'variable_declarator' && language === 'typescript') {
      const v = n.childForFieldName('value');
      const nm = n.childForFieldName('name');
      if (v && nm && nm.type === 'identifier' && (v.type === 'arrow_function' || v.type === 'function_expression' || v.type === 'function')) names.functions.add(nm.text);
    } else if (t === 'field_declaration') {
      for (const d of n.namedChildren) if (d.type === 'variable_declarator') {
        const nm = d.childForFieldName('name');
        if (nm) names.members.add(nm.text);
      }
    } else if (t === 'public_field_definition' || t === 'property_signature' || t === 'field_definition') {
      const nm = n.childForFieldName('name') ?? n.childForFieldName('property');
      if (nm) names.members.add(nm.text.replace(/^#/, ''));
    } else if (t === 'pair') {
      const k = n.childForFieldName('key');
      if (k && k.type === 'property_identifier') names.members.add(k.text);
    } else if (t === 'enum_constant') {
      const nm = n.childForFieldName('name');
      if (nm) names.members.add(nm.text);
    } else if (t === 'import_statement' && language === 'typescript') {
      const src = n.childForFieldName('source');
      const mod = src ? src.text.slice(1, -1) : '';
      const relative = mod.startsWith('.') || mod.startsWith('/');
      walk(n, m => {
        if (m.type === 'import_specifier') {
          const orig = m.childForFieldName('name');
          const alias = m.childForFieldName('alias') ?? orig;
          if (alias && orig) names.imports.set(alias.text, relative ? 'local' : `lib:${mod}.${orig.text}`);
        } else if (m.type === 'namespace_import') {
          const id = m.namedChildren.find(x => x.type === 'identifier');
          if (id) names.imports.set(id.text, relative ? 'local' : `lib:${mod}`);
        } else if (m.type === 'import_clause') {
          const id = m.namedChildren.find(x => x.type === 'identifier');
          if (id) names.imports.set(id.text, relative ? 'local' : `lib:${mod}.default`);
        }
      });
    }
  });
  return names;
}

interface FunctionParts {
  name: string | null;
  params: string[];
  paramTypes: (string | null)[];
  returnType: string | null;
  body: Node | null;
}

function functionParts(fn: Node, language: 'java' | 'typescript'): FunctionParts {
  let name: string | null = fn.childForFieldName('name')?.text ?? null;
  if (name === null && (fn.type === 'arrow_function' || fn.type === 'function_expression' || fn.type === 'function')) {
    const p = fn.parent;
    if (p && p.type === 'variable_declarator') name = p.childForFieldName('name')?.text ?? null;
    else if (p && (p.type === 'public_field_definition' || p.type === 'field_definition')) name = (p.childForFieldName('name') ?? p.childForFieldName('property'))?.text ?? null;
    else if (p && p.type === 'pair') name = p.childForFieldName('key')?.text ?? null;
  }
  const params: string[] = [];
  const paramTypes: (string | null)[] = [];
  const plist = fn.childForFieldName('parameters') ?? fn.childForFieldName('parameter');
  if (plist) {
    if (plist.type === 'identifier') { params.push(plist.text); paramTypes.push(null); }
    else for (const p of plist.namedChildren) {
      if (language === 'java') {
        if (p.type === 'formal_parameter' || p.type === 'spread_parameter' || p.type === 'receiver_parameter') {
          const nm = p.childForFieldName('name') ?? p.namedChildren.find(x => x.type === 'variable_declarator')?.childForFieldName('name') ?? null;
          const ty = p.childForFieldName('type') ?? p.namedChildren.find(x => /type/.test(x.type)) ?? null;
          params.push(nm?.text ?? `_${params.length}`);
          paramTypes.push(p.type === 'spread_parameter' ? `${ty?.text ?? ''}[]` : ty?.text ?? null);
        } else if (p.type === 'identifier') { params.push(p.text); paramTypes.push(null); }
      } else if (p.type === 'required_parameter' || p.type === 'optional_parameter' || p.type === 'identifier' || p.type === 'rest_pattern' || p.type === 'assignment_pattern' || p.type === 'object_pattern' || p.type === 'array_pattern') {
        const pat = p.childForFieldName('pattern') ?? p.childForFieldName('left') ?? p;
        const ty = p.childForFieldName('type');
        const ns = patternNames(pat);
        if (ns.length === 0) ns.push(`_${params.length}`);
        for (const nm of ns) { params.push(nm); paramTypes.push(ty?.text ?? null); }
      }
    }
  }
  const ret = fn.type === 'constructor_declaration' ? 'void' : (fn.childForFieldName('type') ?? fn.childForFieldName('return_type'))?.text ?? null;
  return { name, params, paramTypes, returnType: ret, body: fn.childForFieldName('body') };
}

function collectLocals(body: Node, params: string[]): Set<string> {
  const locals = new Set(params);
  const stack: Node[] = [body];
  while (stack.length > 0) {
    const n = stack.pop()!;
    if (n !== body && NESTED_FUNCTIONS.has(n.type)) {
      const nm = n.type === 'function_declaration' ? n.childForFieldName('name') : null;
      if (nm) locals.add(nm.text);
      continue;
    }
    const t = n.type;
    if (t === 'variable_declarator') for (const x of patternNames(n.childForFieldName('name'))) locals.add(x);
    else if (t === 'enhanced_for_statement') { const nm = n.childForFieldName('name'); if (nm) locals.add(nm.text); }
    else if (t === 'for_in_statement') for (const x of patternNames(n.childForFieldName('left'))) locals.add(x);
    else if (t === 'catch_formal_parameter') { const nm = n.childForFieldName('name'); if (nm) locals.add(nm.text); }
    else if (t === 'catch_clause') for (const x of patternNames(n.childForFieldName('parameter'))) locals.add(x);
    else if (t === 'resource') { const nm = n.childForFieldName('name'); if (nm) locals.add(nm.text); }
    for (const c of n.namedChildren) stack.push(c);
  }
  return locals;
}

class FileFingerprinter {
  private readonly memo = new Map<number, { pdg: Pdg; exact: string; wl: WlFeatures[] }>();

  constructor(private readonly language: 'java' | 'typescript', private readonly names: FileNames) {}

  graph(fn: Node, captured: Set<string>): { pdg: Pdg; exact: string; wl: WlFeatures[] } {
    const hit = this.memo.get(fn.id);
    if (hit) return hit;
    const parts = functionParts(fn, this.language);
    const locals = parts.body ? collectLocals(parts.body, parts.params) : new Set(parts.params);
    const inner = new Set([...captured].filter(c => !locals.has(c)));
    const scope: LabelScope = {
      language: this.language,
      names: this.names,
      selfName: parts.name,
      locals,
      captured: inner,
      closure: (node, cap) => this.graph(node, cap).exact,
    };
    const builder = new PdgBuilder(scope, erasedSignature(parts.paramTypes, parts.returnType), parts.params);
    const pdg = parts.body ? builder.build(parts.body) : builder.build(fn);
    const { exact, wl } = fingerprintGraph(pdg, 3);
    const out = { pdg, exact, wl };
    this.memo.set(fn.id, out);
    return out;
  }
}

function matchDecl(decls: StableDecl[], fn: Node): StableDecl | null {
  const start = fn.startPosition.row + 1;
  const end = fn.endPosition.row + 1;
  let best: StableDecl | null = null;
  for (const d of decls) {
    if (d.kind !== 'function' && d.kind !== 'method') continue;
    if (d.start_line > start || d.end_line !== end) continue;
    if (d.end_column !== fn.endPosition.column) continue;
    if (best === null || d.start_line > best.start_line || (d.start_line === best.start_line && d.start_column > best.start_column)) best = d;
  }
  return best;
}

/** Fingerprint every function of an already-parsed tree. */
export function fingerprintTree(
  tree: Tree,
  filePath: string,
  language: 'java' | 'typescript' | 'javascript',
  options: FingerprintOptions & { ids?: StableIdFile } = {},
): FingerprintFile & { graphs?: Pdg[] } {
  const rules = language === 'java' ? 'java' : 'typescript';
  const root = tree.rootNode;
  const names = collectFileNames(root, rules);
  const fp = new FileFingerprinter(rules, names);
  const kinds = rules === 'java' ? JAVA_FUNCTIONS : TS_FUNCTIONS;
  const decls = options.ids?.decls ?? [];
  const functions: FunctionFingerprint[] = [];
  const graphs: Pdg[] = [];
  const fnNodes: { node: Node; captured: Set<string> }[] = [];
  // Outer locals seen by nested functions: computed top-down.
  const visit = (n: Node, captured: Set<string>): void => {
    let cap = captured;
    if (kinds.has(n.type) && n.childForFieldName('body')) {
      fnNodes.push({ node: n, captured });
      const parts = functionParts(n, rules);
      cap = new Set([...captured, ...(parts.body ? collectLocals(parts.body, parts.params) : parts.params)]);
    }
    for (const c of n.namedChildren) visit(c, cap);
  };
  visit(root, new Set());
  for (const { node, captured } of fnNodes) {
    const { pdg, exact, wl } = fp.graph(node, captured);
    const parts = functionParts(node, rules);
    const decl = matchDecl(decls, node);
    functions.push({
      scheme: FINGERPRINT_SCHEME,
      name: parts.name,
      kind: node.type,
      start_line: node.startPosition.row + 1,
      end_line: node.endPosition.row + 1,
      decl: decl?.id ?? null,
      body: decl?.body_id ?? null,
      nodes: pdg.nodes.length,
      edges: pdg.edges.length,
      fp_exact: exact,
      fp_wl: wl,
    });
    if (options.keepGraph) graphs.push(pdg);
  }
  return {
    scheme: FINGERPRINT_SCHEME,
    file: filePath,
    language,
    functions,
    partial: root.hasError,
    ...(options.keepGraph ? { graphs } : {}),
  };
}

/**
 * Parse `code` and fingerprint every function in it. `.tsx`/`.jsx` files (or
 * `language: 'tsx'`) parse with the JSX-aware grammar.
 */
export async function deriveFunctionFingerprints(
  code: string,
  filePath: string,
  language: SupportedLanguage,
  options: FingerprintOptions = {},
): Promise<FingerprintFile & { graphs?: Pdg[] }> {
  if (!fingerprintSupport(language)) {
    throw new Error(`fingerprint: ${language} is not covered by fp@0 (Java, TypeScript and JavaScript)`);
  }
  const withIds = options.stableIds !== false;
  if (language === 'java') {
    const tree = await parse(code, 'java');
    try {
      return fingerprintTree(tree, filePath, 'java', { ...options, ids: withIds ? deriveJavaIds(tree, filePath) : undefined });
    } finally {
      disposeTree(tree);
    }
  }
  const lower = filePath.toLowerCase();
  const jsx = language === 'tsx' || lower.endsWith('.tsx') || lower.endsWith('.jsx');
  const lang: 'javascript' | 'typescript' = language === 'javascript' ? 'javascript' : 'typescript';
  const tree = await parse(code, jsx ? 'tsx' : lang);
  try {
    return fingerprintTree(tree, filePath, lang, { ...options, ids: withIds ? deriveTypeScriptIds(tree, filePath, lang) : undefined });
  } finally {
    disposeTree(tree);
  }
}

