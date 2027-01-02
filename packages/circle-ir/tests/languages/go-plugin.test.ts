/**
 * Comprehensive tests for GoPlugin
 * (detectFramework, getBuiltinSources, getBuiltinSinks, getReceiverType,
 *  isStringLiteral, getStringValue, extractTypes, extractCalls,
 *  extractImports, extractPackage)
 *
 * The plugin methods are part of the public LanguagePlugin contract
 * (exported via src/languages/index.ts and src/index.ts) even though the
 * main analyze() path uses its own extractors. These tests exercise the
 * plugin directly — with synthetic imports for framework detection and
 * real tree-sitter parses for the extract* methods — so a regression in
 * the contract (e.g. a framework name or confidence change, a dropped
 * sink pattern, a broken import alias) is caught here rather than by a
 * downstream consumer. Mirrors tests/languages/rust-plugin.test.ts and
 * tests/languages/python-plugin.test.ts.
 */

import { describe, it, expect } from 'vitest';
import { GoPlugin } from '../../src/languages/plugins/go.js';
import { runtimeSinks, runtimeSources } from './runtime-sinks.js';
import { parse } from '../../src/core/parser.js';
import type { Node as SyntaxNode } from 'web-tree-sitter';
import type { ImportInfo } from '../../src/types/index.js';
import type { ExtractionContext } from '../../src/languages/types.js';

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function makeImport(from_package: string, imported_name = ''): ImportInfo {
  return {
    imported_name,
    from_package,
    alias: undefined,
    imported_names: [],
    line: 1,
    is_wildcard: false,
  } as ImportInfo;
}

function makeCtx(
  imports: ImportInfo[] = [],
  tree?: ExtractionContext['tree'],
  pkg?: string,
): ExtractionContext {
  return {
    filePath: 'main.go',
    sourceCode: '',
    // tree is only read by the extract* methods; detectFramework tests
    // pass no tree (cast through unknown at the call sites that need one).
    tree: tree as ExtractionContext['tree'],
    imports,
    package: pkg,
  } as ExtractionContext;
}

function makeNode(type: string, text: string): SyntaxNode {
  return { type, text } as unknown as SyntaxNode;
}

/** Depth-first search for the first node matching `pred`. */
function findNode(node: any, pred: (n: any) => boolean): any {
  if (pred(node)) return node;
  for (let i = 0; i < node.childCount; i++) {
    const child = node.child(i);
    if (child) {
      const found = findNode(child, pred);
      if (found) return found;
    }
  }
  return null;
}

const plugin = new GoPlugin();

// ---------------------------------------------------------------------------
// identity / nodeTypes
// ---------------------------------------------------------------------------

describe('GoPlugin identity', () => {
  it('has id go, name Go, .go extension and the go wasm grammar', () => {
    expect(plugin.id).toBe('go');
    expect(plugin.name).toBe('Go');
    expect(plugin.extensions).toEqual(['.go']);
    expect(plugin.wasmPath).toBe('tree-sitter-go.wasm');
    expect(plugin.canHandle('main.go')).toBe(true);
    expect(plugin.canHandle('main.GO')).toBe(true);
    expect(plugin.canHandle('main.py')).toBe(false);
  });

  it('maps node types for Go constructs (no enums/annotations/decorators)', () => {
    expect(plugin.nodeTypes.classDeclaration).toContain('type_declaration');
    expect(plugin.nodeTypes.interfaceDeclaration).toContain('type_declaration');
    expect(plugin.nodeTypes.enumDeclaration).toEqual([]);
    expect(plugin.nodeTypes.functionDeclaration).toContain('function_declaration');
    expect(plugin.nodeTypes.methodDeclaration).toContain('method_declaration');
    expect(plugin.nodeTypes.methodCall).toContain('call_expression');
    expect(plugin.nodeTypes.functionCall).toContain('call_expression');
    expect(plugin.nodeTypes.assignment).toEqual(
      expect.arrayContaining(['short_var_declaration', 'assignment_statement', 'var_declaration']),
    );
    expect(plugin.nodeTypes.importStatement).toContain('import_declaration');
    expect(plugin.nodeTypes.annotation).toEqual([]);
    expect(plugin.nodeTypes.decorator).toEqual([]);
    expect(plugin.nodeTypes.whileStatement).toEqual([]);
    expect(plugin.nodeTypes.tryStatement).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// detectFramework
// ---------------------------------------------------------------------------

describe('GoPlugin.detectFramework()', () => {
  it('detects gin at 0.95', () => {
    const r = plugin.detectFramework(makeCtx([makeImport('github.com/gin-gonic/gin')]));
    expect(r!.name).toBe('gin');
    expect(r!.confidence).toBe(0.95);
    expect(r!.indicators).toEqual(['import: github.com/gin-gonic/gin']);
  });

  it('detects echo at 0.95 (including versioned path)', () => {
    const r = plugin.detectFramework(makeCtx([makeImport('github.com/labstack/echo/v4')]));
    expect(r!.name).toBe('echo');
    expect(r!.confidence).toBe(0.95);
  });

  it('detects fiber at 0.95', () => {
    const r = plugin.detectFramework(makeCtx([makeImport('github.com/gofiber/fiber/v2')]));
    expect(r!.name).toBe('fiber');
    expect(r!.confidence).toBe(0.95);
  });

  it('detects chi at 0.9', () => {
    const r = plugin.detectFramework(makeCtx([makeImport('github.com/go-chi/chi/v5')]));
    expect(r!.name).toBe('chi');
    expect(r!.confidence).toBe(0.9);
  });

  it('detects net/http stdlib at 0.8 only on an exact path match', () => {
    const r = plugin.detectFramework(makeCtx([makeImport('net/http')]));
    expect(r!.name).toBe('net/http');
    expect(r!.confidence).toBe(0.8);
  });

  it('does not detect net/http from a longer path that merely contains it', () => {
    const r = plugin.detectFramework(makeCtx([makeImport('example.com/net/http')]));
    expect(r).toBeUndefined();
  });

  it('gorm alone adds no framework (indicator only, no name)', () => {
    expect(plugin.detectFramework(makeCtx([makeImport('gorm.io/gorm')]))).toBeUndefined();
  });

  it('gorm alongside gin keeps gin and records both indicators', () => {
    const r = plugin.detectFramework(makeCtx([
      makeImport('gorm.io/gorm'),
      makeImport('github.com/gin-gonic/gin'),
    ]));
    expect(r!.name).toBe('gin');
    expect(r!.indicators).toEqual([
      'import: gorm.io/gorm',
      'import: github.com/gin-gonic/gin',
    ]);
  });

  it('a later named framework overrides net/http (framework || net/http guard)', () => {
    const r = plugin.detectFramework(makeCtx([
      makeImport('net/http'),
      makeImport('github.com/gin-gonic/gin'),
    ]));
    expect(r!.name).toBe('gin');
    expect(r!.confidence).toBe(0.95);
    expect(r!.indicators).toEqual([
      'import: net/http',
      'import: github.com/gin-gonic/gin',
    ]);
  });

  it('net/http after gin does not downgrade gin nor its 0.95 confidence', () => {
    const r = plugin.detectFramework(makeCtx([
      makeImport('github.com/gin-gonic/gin'),
      makeImport('net/http'),
    ]));
    expect(r!.name).toBe('gin');
    expect(r!.confidence).toBe(0.95);
  });

  it('falls back to imported_name when from_package is empty', () => {
    const r = plugin.detectFramework(makeCtx([
      makeImport('', 'github.com/gofiber/fiber'),
    ]));
    expect(r!.name).toBe('fiber');
  });

  it('returns undefined for unknown imports and for no imports', () => {
    expect(plugin.detectFramework(makeCtx([makeImport('fmt')]))).toBeUndefined();
    expect(plugin.detectFramework(makeCtx([]))).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// getBuiltinSources
// ---------------------------------------------------------------------------

describe('GoPlugin.getBuiltinSources()', () => {
  const sources = plugin.getBuiltinSources();

  it('returns a non-empty tainted-return source list', () => {
    expect(sources.length).toBeGreaterThan(0);
    expect(sources.every(s => s.returnTainted === true)).toBe(true);
  });

  it('includes net/http Request form/query/header/cookie sources', () => {
    const formValue = sources.find(s => s.method === 'FormValue' && s.class === 'Request');
    expect(formValue!.type).toBe('http_param');
    expect(formValue!.severity).toBe('high');

    const postForm = sources.find(s => s.method === 'PostFormValue' && s.class === 'Request');
    expect(postForm!.type).toBe('http_param');

    const query = sources.find(s => s.method === 'Query' && s.class === 'URL');
    expect(query!.type).toBe('http_param');

    const header = sources.find(s => s.method === 'Get' && s.class === 'Header');
    expect(header!.type).toBe('http_header');

    const cookie = sources.find(s => s.method === 'Cookie' && s.class === 'Request');
    expect(cookie!.type).toBe('http_cookie');
  });

  it('distinguishes synthetic RequestForm / RequestPostForm Get sources (#492)', () => {
    const postFormGet = sources.find(s => s.method === 'Get' && s.class === 'RequestPostForm');
    expect(postFormGet!.type).toBe('http_body');
    const formGet = sources.find(s => s.method === 'Get' && s.class === 'RequestForm');
    expect(formGet!.type).toBe('http_param');
  });

  it('includes gin Context.GetRawData as http_body and stdlib I/O sources', () => {
    expect(sources.find(s => s.method === 'GetRawData' && s.class === 'Context')!.type).toBe('http_body');
    expect(sources.find(s => s.method === 'Getenv' && s.class === 'os')!.type).toBe('env_var');
    expect(sources.find(s => s.method === 'ReadAll' && s.class === 'io')!.type).toBe('io_input');
    expect(sources.find(s => s.method === 'ReadFile' && s.class === 'os')!.type).toBe('file_input');
    expect(sources.find(s => s.method === 'Text' && s.class === 'Scanner')!.type).toBe('io_input');
  });

  it('registers URL.Query as http_param in the effective (config+plugin) registry', () => {
    const s = runtimeSources('go').find(x => x.method === 'Query' && x.class === 'URL');
    expect(s).toBeDefined();
    expect(s!.type).toBe('http_param');
    expect(s!.returnTainted).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// getBuiltinSinks
// ---------------------------------------------------------------------------

describe('GoPlugin.getBuiltinSinks()', () => {
  const sinks = plugin.getBuiltinSinks();

  it('returns a non-empty sink list', () => {
    expect(sinks.length).toBeGreaterThan(0);
  });

  it('registers database/sql and Tx sinks as CWE-89 sql_injection at arg 0', () => {
    for (const [method, cls] of [['Query', 'DB'], ['QueryRow', 'DB'], ['Exec', 'DB'], ['Query', 'Tx']] as const) {
      const s = sinks.find(x => x.method === method && x.class === cls);
      expect(s, `${method}/${cls}`).toBeDefined();
      expect(s!.type).toBe('sql_injection');
      expect(s!.cwe).toBe('CWE-89');
      expect(s!.severity).toBe('critical');
      expect(s!.argPositions).toEqual([0]);
    }
  });

  it('registers exec.Command/CommandContext as CWE-78 with every arg position (variadic)', () => {
    for (const method of ['Command', 'CommandContext']) {
      const s = sinks.find(x => x.method === method && x.class === 'exec');
      expect(s!.type).toBe('command_injection');
      expect(s!.cwe).toBe('CWE-78');
      expect(s!.argPositions).toEqual([]);
    }
  });

  it('registers os/ioutil path sinks as CWE-22 path_traversal at arg 0', () => {
    for (const method of ['Open', 'ReadFile', 'WriteFile', 'Create', 'OpenFile', 'Remove', 'RemoveAll']) {
      const s = sinks.find(x => x.method === method && x.class === 'os');
      expect(s, `os.${method}`).toBeDefined();
      expect(s!.type).toBe('path_traversal');
      expect(s!.cwe).toBe('CWE-22');
      expect(s!.argPositions).toEqual([0]);
    }
    expect(sinks.find(x => x.method === 'ReadFile' && x.class === 'ioutil')!.cwe).toBe('CWE-22');
    expect(sinks.find(x => x.method === 'WriteFile' && x.class === 'ioutil')!.cwe).toBe('CWE-22');
  });

  it('registers fmt/io/template XSS sinks (CWE-79) with writer-offset positions', () => {
    // Fprintf/Fprint/Fprintln take the writer at arg 0, so tainted
    // format/data args start at 1.
    const fprintf = sinks.find(x => x.method === 'Fprintf' && x.class === 'fmt');
    expect(fprintf!.type).toBe('xss');
    expect(fprintf!.cwe).toBe('CWE-79');
    expect(fprintf!.argPositions).toEqual([1, 2, 3, 4, 5, 6]);

    const write = sinks.find(x => x.method === 'Write' && x.class === 'ResponseWriter');
    expect(write!.argPositions).toEqual([0]);

    const execTemplate = sinks.find(x => x.method === 'ExecuteTemplate' && x.class === 'Template');
    expect(execTemplate!.argPositions).toEqual([2]);
  });

  it('registers http/fasthttp SSRF sinks (CWE-918) and json.Unmarshal deserialization', () => {
    const httpGet = sinks.find(x => x.method === 'Get' && x.class === 'http');
    expect(httpGet!.type).toBe('ssrf');
    expect(httpGet!.cwe).toBe('CWE-918');
    expect(httpGet!.argPositions).toEqual([0]);

    const httpPost = sinks.find(x => x.method === 'Post' && x.class === 'http');
    expect(httpPost!.argPositions).toEqual([0]); // not the body (#2142)

    const fastGet = sinks.find(x => x.method === 'Get' && x.class === 'fasthttp');
    expect(fastGet!.argPositions).toEqual([1]);

    const unmarshal = sinks.find(x => x.method === 'Unmarshal' && x.class === 'json');
    expect(unmarshal!.type).toBe('deserialization');
    expect(unmarshal!.cwe).toBe('CWE-502');
  });

  it('exposes a CWE-89 DB.Query sink in the effective registry', () => {
    const s = runtimeSinks('go').find(x => x.method === 'Query' && x.class === 'DB');
    expect(s).toBeDefined();
    expect(s!.cwe).toBe('CWE-89');
  });
});

// ---------------------------------------------------------------------------
// isStringLiteral / getStringValue
// ---------------------------------------------------------------------------

describe('GoPlugin.isStringLiteral() / getStringValue()', () => {
  it('recognises interpreted and raw string literals, not runes/identifiers', () => {
    expect(plugin.isStringLiteral(makeNode('interpreted_string_literal', '"hi"'))).toBe(true);
    expect(plugin.isStringLiteral(makeNode('raw_string_literal', '`hi`'))).toBe(true);
    expect(plugin.isStringLiteral(makeNode('rune_literal', "'x'"))).toBe(false);
    expect(plugin.isStringLiteral(makeNode('identifier', 'x'))).toBe(false);
  });

  it('strips double quotes from an interpreted string', () => {
    expect(plugin.getStringValue(makeNode('interpreted_string_literal', '"hello"'))).toBe('hello');
  });

  it('strips backquotes from a raw string (backslashes stay literal)', () => {
    expect(plugin.getStringValue(makeNode('raw_string_literal', '`raw\\n`'))).toBe('raw\\n');
  });

  it('returns the bare text when neither quote pair matches', () => {
    expect(plugin.getStringValue(makeNode('interpreted_string_literal', 'bare'))).toBe('bare');
    // Mismatched delimiters are not a matching pair, so text is returned as-is.
    expect(plugin.getStringValue(makeNode('interpreted_string_literal', '"hi\''))).toBe('"hi\'');
  });

  it('returns undefined for a non-string node even if its text looks quoted', () => {
    expect(plugin.getStringValue(makeNode('identifier', '"hi"'))).toBeUndefined();
  });

  it('handles escapes inside a real parsed interpreted string', async () => {
    const tree: any = await parse('package p\nvar a = "hi\\n"\nvar b = `raw`\n', 'go');
    const interpreted = findNode(tree.rootNode, (n: any) => n.type === 'interpreted_string_literal');
    expect(interpreted).not.toBeNull();
    expect(plugin.getStringValue(interpreted)).toBe('hi\\n');
    const raw = findNode(tree.rootNode, (n: any) => n.type === 'raw_string_literal');
    expect(plugin.getStringValue(raw)).toBe('raw');
  });
});

// ---------------------------------------------------------------------------
// getReceiverType (real parses)
// ---------------------------------------------------------------------------

describe('GoPlugin.getReceiverType()', () => {
  it('returns the selector operand for pkg.Function() and obj.Method() calls', async () => {
    const code = 'package p\nfunc h() { fmt.Println("x"); db.Query(q) }\n';
    const tree: any = await parse(code, 'go');
    const ctx = makeCtx([], tree);
    const println = findNode(tree.rootNode, (n: any) => n.type === 'call_expression' && n.text.includes('fmt.Println'));
    expect(plugin.getReceiverType(println, ctx)).toBe('fmt');
    const query = findNode(tree.rootNode, (n: any) => n.type === 'call_expression' && n.text.includes('db.Query'));
    expect(plugin.getReceiverType(query, ctx)).toBe('db');
  });

  it('returns undefined for a plain function call (no selector)', async () => {
    const code = 'package p\nfunc h() { plain(1) }\n';
    const tree: any = await parse(code, 'go');
    const plain = findNode(tree.rootNode, (n: any) => n.type === 'call_expression' && n.text.startsWith('plain('));
    expect(plugin.getReceiverType(plain, makeCtx([], tree))).toBeUndefined();
  });

  it('returns undefined for a non-call node', async () => {
    const code = 'package p\nfunc h() { plain(1) }\n';
    const tree: any = await parse(code, 'go');
    expect(plugin.getReceiverType(tree.rootNode, makeCtx([], tree))).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// extractPackage / extractImports (real parses)
// ---------------------------------------------------------------------------

describe('GoPlugin.extractPackage() / extractImports()', () => {
  it('extracts the package clause text', async () => {
    const tree: any = await parse('package handlers\nfunc H() {}\n', 'go');
    expect(plugin.extractPackage(makeCtx([], tree))).toBe('handlers');
  });

  it('returns undefined when there is no package clause', async () => {
    const tree: any = await parse('func f() {}\n', 'go');
    expect(plugin.extractPackage(makeCtx([], tree))).toBeUndefined();
  });

  it('parses a single import', async () => {
    const tree: any = await parse('package p\nimport "fmt"\nfunc f() {}\n', 'go');
    const imports = plugin.extractImports(makeCtx([], tree));
    expect(imports).toHaveLength(1);
    expect(imports[0]).toMatchObject({ imported_name: 'fmt', from_package: 'fmt', alias: null, is_wildcard: false });
  });

  it('parses grouped imports with alias, blank and dot forms', async () => {
    const code = [
      'package p',
      'import (',
      '  "fmt"',
      '  mydb "database/sql"',
      '  _ "github.com/lib/pq"',
      '  . "math"',
      ')',
      'func f() {}',
    ].join('\n');
    const tree: any = await parse(code, 'go');
    const imports = plugin.extractImports(makeCtx([], tree));
    expect(imports.map(i => i.from_package)).toEqual(['fmt', 'database/sql', 'github.com/lib/pq', 'math']);
    // Short name is the last path segment when unaliased.
    expect(imports[0].imported_name).toBe('fmt');
    expect(imports[0].alias).toBeNull();
    expect(imports[0].is_wildcard).toBe(false);
    // Aliased import keeps the alias as its imported name.
    expect(imports[1]).toMatchObject({ imported_name: 'mydb', alias: 'mydb', is_wildcard: false });
    expect(imports[2]).toMatchObject({ imported_name: '_', alias: '_', is_wildcard: false });
    // Dot import is a wildcard import.
    expect(imports[3]).toMatchObject({ imported_name: '.', alias: '.', is_wildcard: true });
    // Line numbers are 1-based source lines of each spec.
    expect(imports.map(i => i.line_number)).toEqual([3, 4, 5, 6]);
  });

  it('returns no imports for a file without an import declaration', async () => {
    const tree: any = await parse('package p\nfunc f() {}\n', 'go');
    expect(plugin.extractImports(makeCtx([], tree))).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// extractTypes (real parses)
// ---------------------------------------------------------------------------

describe('GoPlugin.extractTypes()', () => {
  const code = [
    'package handlers', // 1
    'type User struct {', // 2
    '  ID int', // 3
    '  Name string', // 4
    '  *Embedded', // 5 (embedded field: no name/type fields -> skipped)
    '}', // 6
    'type Embedded struct { X int }', // 7
    'type Service interface {', // 8
    '  Get(id int) (string, error)', // 9
    '}', // 10
    'type MyInt int', // 11 (neither struct nor interface -> skipped)
    'func (u *User) Greet(prefix string) string { return prefix }', // 12
    'func (u User) Shout() string { return u.Name }', // 13
    'func (o *Other) Nope() {}', // 14 (receiver for a different type)
  ].join('\n');

  it('extracts struct types with named fields, skipping embedded fields', async () => {
    const tree: any = await parse(code, 'go');
    const types = plugin.extractTypes(makeCtx([], tree, 'handlers'));
    const user = types.find(t => t.name === 'User');
    expect(user).toBeDefined();
    expect(user!.kind).toBe('class');
    expect(user!.package).toBe('handlers');
    expect(user!.fields).toEqual([
      { name: 'ID', type: 'int', modifiers: [], annotations: [] },
      { name: 'Name', type: 'string', modifiers: [], annotations: [] },
    ]);
    expect(user!.start_line).toBe(2);
    expect(user!.end_line).toBe(6);
  });

  it('attaches methods whose receiver mentions the type (pointer and value receivers)', async () => {
    const tree: any = await parse(code, 'go');
    const types = plugin.extractTypes(makeCtx([], tree, 'handlers'));
    const user = types.find(t => t.name === 'User')!;
    expect(user.methods.map(m => m.name)).toEqual(['Greet', 'Shout']);
    expect(user.methods[0]).toMatchObject({
      name: 'Greet',
      return_type: 'string',
      parameters: [{ name: 'prefix', type: 'string', annotations: [] }],
    });
    expect(user.methods[1].parameters).toEqual([]);
    // A method on an unrelated receiver is not attached.
    expect(user.methods.some(m => m.name === 'Nope')).toBe(false);
  });

  it('extracts interface types as kind interface with no fields', async () => {
    const tree: any = await parse(code, 'go');
    const types = plugin.extractTypes(makeCtx([], tree, 'handlers'));
    const service = types.find(t => t.name === 'Service');
    expect(service!.kind).toBe('interface');
    expect(service!.fields).toEqual([]);
    expect(service!.methods).toEqual([]);
  });

  it('skips type aliases to non-struct/non-interface types', async () => {
    const tree: any = await parse(code, 'go');
    const types = plugin.extractTypes(makeCtx([], tree, 'handlers'));
    expect(types.map(t => t.name)).toEqual(['User', 'Embedded', 'Service']);
  });

  it('handles grouped type declarations (type ( A ...; B ... ))', async () => {
    const grouped = 'package p\ntype (\n  A struct { X int }\n  B interface { M() }\n  C int\n)\n';
    const tree: any = await parse(grouped, 'go');
    const types = plugin.extractTypes(makeCtx([], tree));
    expect(types.map(t => t.name)).toEqual(['A', 'B']);
    expect(types[0].kind).toBe('class');
    expect(types[1].kind).toBe('interface');
    // No package in context -> package null.
    expect(types[0].package).toBeNull();
  });

  it('returns an empty list when there are no type declarations', async () => {
    const tree: any = await parse('package p\nfunc f() {}\n', 'go');
    const treeAgain: any = await parse('package p\nfunc f() {}\n', 'go');
    expect(plugin.extractTypes(makeCtx([], treeAgain))).toEqual([]);
    expect(plugin.extractTypes(makeCtx([], tree))).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// extractCalls (real parses)
// ---------------------------------------------------------------------------

describe('GoPlugin.extractCalls()', () => {
  it('extracts selector calls with receiver, literal and identifier arguments', async () => {
    const code = [
      'package p',
      'func h(x string) {',
      '  fmt.Println("hi", 42, x)',
      '}',
    ].join('\n');
    const tree: any = await parse(code, 'go');
    const calls = plugin.extractCalls(makeCtx([], tree));
    const println = calls.find(c => c.method_name === 'Println')!;
    expect(println.receiver).toBe('fmt');
    expect(println.location).toEqual({ line: 3, column: 2 });
    expect(println.arguments).toEqual([
      { position: 0, expression: '"hi"', variable: null, literal: '"hi"' },
      { position: 1, expression: '42', variable: null, literal: '42' },
      { position: 2, expression: 'x', variable: 'x', literal: null },
    ]);
  });

  it('extracts plain function calls with a null receiver', async () => {
    const code = 'package p\nfunc h() { plain(1, "lit") }\n';
    const tree: any = await parse(code, 'go');
    const calls = plugin.extractCalls(makeCtx([], tree));
    const plain = calls.find(c => c.method_name === 'plain')!;
    expect(plain.receiver).toBeNull();
    expect(plain.arguments[0]).toMatchObject({ position: 0, expression: '1', variable: null, literal: '1' });
    expect(plain.arguments[1]).toMatchObject({ position: 1, expression: '"lit"', variable: null, literal: '"lit"' });
  });

  it('extracts chained calls: outer receiver is the whole operand text', async () => {
    const code = 'package p\nfunc h(r any) { r.URL.Query().Get("k") }\n';
    const tree: any = await parse(code, 'go');
    const calls = plugin.extractCalls(makeCtx([], tree));
    const get = plugin.extractCalls(makeCtx([], tree)).find(c => c.method_name === 'Get')!;
    expect(get.receiver).toBe('r.URL.Query()');
    expect(calls.some(c => c.method_name === 'Query' && c.receiver === 'r.URL')).toBe(true);
  });

  it('returns no calls for a file with no call expressions', async () => {
    const tree: any = await parse('package p\nfunc f() {}\n', 'go');
    expect(plugin.extractCalls(makeCtx([], tree))).toEqual([]);
  });
});
