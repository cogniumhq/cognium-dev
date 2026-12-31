/**
 * Java calls that a sink rule matches by name, although what is written at the
 * call makes the danger impossible:
 *
 *   Path tmp = Files.createTempFile("in", ".pdf");
 *   Files.write(tmp, bytes);                       // what is written is no part of the path
 *   Files.copy(in, dir.resolve(UUID.randomUUID() + ".pdf"));
 *   OutputStream out = Files.newOutputStream(tmp); out.write(bytes);  // a file, no page
 *
 * Read from the syntax tree. A call counts as such only in the forms listed
 * here; any other form stays a sink.
 */

import type { Node as SyntaxNode } from 'web-tree-sitter';

const MAX_DEPTH = 8;
/** Methods of `Files` whose first argument alone is a path. */
const FIRST_IS_PATH_RE = /^(?:write|writeString|readAllBytes|readString|readAllLines|lines|size|delete|deleteIfExists|exists|notExists|isRegularFile|isDirectory|newInputStream|newOutputStream|newBufferedReader|newBufferedWriter|newByteChannel|createFile|createDirectory|createDirectories|list|walk|walkFileTree|setPosixFilePermissions)$/;
/** Constructors that open the file their first argument names. */
const OPENS_FILE_RE = /^(?:java\.io\.)?(?:FileOutputStream|FileInputStream|FileWriter|FileReader|RandomAccessFile|File|PrintWriter|PrintStream)$/;
/** Methods that give a path another form, or a part of it that leads nowhere else. */
const SAME_PLACE_RE = /^(?:toPath|toFile|toString|getPath|getAbsolutePath|getCanonicalPath|toAbsolutePath|toRealPath|normalize|getFileName|getName|getAbsoluteFile|getCanonicalFile)$/;
const NUMBER_TYPE_RE = /^(?:int|long|short|byte|Integer|Long|Short|UUID|java\.util\.UUID)$/;
/** Streams that hand on to another one. */
const WRAPS_STREAM_RE = /^(?:java\.io\.)?(?:Buffered|Data|Digest|Cipher|GZIP|Zip|Object|Filter|Deflater|Print)\w*(?:OutputStream|Stream|Writer)$|^(?:java\.io\.)?(?:OutputStreamWriter|PrintWriter)$/;
/** A file with one of these may hand what it gathered in memory to a browser. */
const ANSWERS_WEB_RE = /\b(?:Http\w*Response|ServletResponse|ResponseEntity|HttpExchange|RoutingContext|ServerResponse|ResponseBody|RestController|Controller|StreamingOutput|JspWriter|PageContext)\b|text\/html|TEXT_HTML|javax?\.ws\.rs|jakarta\.ws\.rs/;
/** The `HttpResponse` of the client in the JDK is one the program was given. */
const answersWeb = (code: string): boolean => ANSWERS_WEB_RE.test(/\bimport\s{1,9}java\.net\.http\./.test(code) ? code.replace(/\bHttpResponse\b/g, '') : code);
/** Content types that no browser shows as a page. */
const DATA_TYPE_RE = /^(?:MediaType\.)?(?:APPLICATION_(?:JSON|PDF|OCTET_STREAM|NDJSON|PROBLEM_JSON|CBOR)|TEXT_PLAIN|TEXT_EVENT_STREAM|IMAGE_(?:PNG|JPEG|GIF))$/;
const MEMORY_STREAM_RE = /^(?:java\.io\.)?(?:ByteArrayOutputStream|StringWriter|CharArrayWriter)$/;

const kids = (node: SyntaxNode | null | undefined): SyntaxNode[] => (node?.namedChildren ?? []).filter((c): c is SyntaxNode => !!c && !/comment$/.test(c.type));
const argumentsOf = (call: SyntaxNode): SyntaxNode[] => kids(call.childForFieldName('arguments'));
const nameOf = (call: SyntaxNode): string => (call.childForFieldName('name') ?? call.childForFieldName('type'))?.text ?? '';

interface Local { type: string; init: SyntaxNode | null }

class HarmlessCalls {
  private readonly calls = new Map<number, SyntaxNode[]>();
  private answersWeb: boolean | undefined;

  constructor(private readonly root: SyntaxNode) {
    for (const call of root.descendantsOfType(['method_invocation', 'object_creation_expression'])) {
      if (!call) continue;
      for (const row of new Set([call.startPosition.row, call.childForFieldName('name')?.startPosition.row ?? call.startPosition.row])) {
        const list = this.calls.get(row + 1);
        if (list) list.push(call);
        else this.calls.set(row + 1, [call]);
      }
    }
  }

  is(type: string, method: string, line: number): boolean {
    const found = (this.calls.get(line) ?? []).filter(call => nameOf(call).split('.').pop() === method.split('.').pop());
    return found.length > 0 && found.every(call => {
      if (type === 'path_traversal') return this.takesOwnPaths(call);
      if (type !== 'xss') return false;
      if (method === 'body' || method === 'writeValueAsString') return this.isDataAnswer(call);
      if (!/^(?:write|print|println|printf|append|format)$/.test(method)) return false;
      const stream = call.childForFieldName('object');
      return this.isFileStream(stream, 0) || (this.isMemoryStream(stream, 0) && !(this.answersWeb ??= answersWeb(this.root.text)));
    });
  }

  // --- paths ----------------------------------------------------------------

  private takesOwnPaths(call: SyntaxNode): boolean {
    const args = argumentsOf(call);
    const name = nameOf(call);
    if (call.type === 'object_creation_expression') {
      if (!OPENS_FILE_RE.test(name) || args.length === 0) return false;
      return (/File$/.test(name) && !/Random/.test(name) ? args : args.slice(0, 1)).every(a => this.isOwnPath(a, 0));
    }
    const object = call.childForFieldName('object')?.text ?? '';
    if (/^(?:java\.nio\.file\.)?Files$/.test(object)) {
      if (FIRST_IS_PATH_RE.test(name)) return this.isOwnPath(args[0], 0);
      // `copy(in, target)`, `copy(source, out)`, `copy(source, target)`
      if (/^(?:copy|move)$/.test(name)) return args.length >= 2 && args.slice(0, 2).every(a => this.isOwnPath(a, 0) || this.isStream(a));
      return false;
    }
    if (/^(?:resolve|resolveSibling|of|get)$/.test(name)) return this.isOwnPath(call, 0);
    return name === 'transferTo' && args.length === 1 && this.isOwnPath(args[0], 0);
  }

  /** A path of written parts, a temporary file of the program, a number or a random name. */
  private isOwnPath(node: SyntaxNode | null | undefined, depth: number): boolean {
    if (!node || depth > MAX_DEPTH) return false;
    const own = (n: SyntaxNode | null | undefined): boolean => this.isOwnPath(n, depth + 1);
    switch (node.type) {
      case 'string_literal':
      case 'character_literal':
      case 'decimal_integer_literal':
        return true;
      case 'parenthesized_expression':
        return own(kids(node)[0]);
      case 'binary_expression':
        return node.childForFieldName('operator')?.text === '+' && own(node.childForFieldName('left')) && own(node.childForFieldName('right'));
      case 'identifier': {
        const local = this.localOf(node);
        // `static final Path UPLOADS = …`
        if (!local) return this.isConstant(node.text);
        return NUMBER_TYPE_RE.test(local.type) || (!!local.init && own(local.init));
      }
      case 'object_creation_expression': {
        const args = argumentsOf(node);
        return /^(?:java\.io\.)?File$/.test(nameOf(node)) && args.length > 0 && args.every(own);
      }
      case 'method_invocation': {
        const object = node.childForFieldName('object');
        const call = `${object?.text ?? ''}.${nameOf(node)}`.replace(/^java\.(?:nio\.file|io|util|lang)\./, '');
        const args = argumentsOf(node);
        // The JDK refuses a prefix or an ending with a slash in it.
        if (call === 'File.createTempFile') return args.length < 3 || own(args[2]);
        if (call === 'Files.createTempFile') return args.length < 3 ? this.isText(args[0]) : own(args[0]);
        if (call === 'Files.createTempDirectory') return args.length < 2 ? this.isText(args[0]) : own(args[0]);
        if (/^(?:UUID\.randomUUID|System\.(?:currentTimeMillis|nanoTime)|Integer\.(?:parseInt|valueOf)|Long\.(?:parseLong|valueOf)|UUID\.fromString)$/.test(call)) return true;
        if (/^(?:Path\.of|Paths\.get|String\.valueOf)$/.test(call)) return args.length > 0 && args.every(own);
        if (/^(?:resolve|resolveSibling)$/.test(nameOf(node))) return own(object) && args.length > 0 && args.every(own);
        return SAME_PLACE_RE.test(nameOf(node)) && args.length === 0 && own(object);
      }
      default:
        return false;
    }
  }

  private isConstant(name: string): boolean {
    return /^[A-Z][A-Z0-9_]*$/.test(name) && this.root.descendantsOfType('field_declaration').some(d => !!d
      && kids(d).some(c => c.type === 'variable_declarator' && c.childForFieldName('name')?.text === name)
      && ['static', 'final'].every(word => new RegExp(`\\b${word}\\b`).test(kids(d).find(c => c.type === 'modifiers')?.text ?? '')));
  }

  /** The first argument is the prefix, not a folder that somebody else named. */
  private isText(node: SyntaxNode | undefined): boolean {
    return node?.type === 'string_literal' || node?.type === 'null_literal' || (node?.type === 'identifier' && this.localOf(node)?.type === 'String')
      || (node?.type === 'binary_expression' && kids(node).some(n => this.isText(n)));
  }

  // --- streams --------------------------------------------------------------

  private isStream(node: SyntaxNode): boolean {
    if (node.type === 'method_invocation') return /^(?:getInputStream|getOutputStream|openStream|newInputStream|newOutputStream|getResourceAsStream)$/.test(nameOf(node));
    const type = node.type === 'object_creation_expression' ? nameOf(node) : node.type === 'identifier' ? this.localOf(node, true)?.type ?? '' : '';
    return /^(?:java\.io\.)?\w*(?:Input|Output)Stream$/.test(type);
  }

  /** `Files.newOutputStream(…)`, `new FileOutputStream(…)`, and a stream around one: what is written there is a file. */
  private isFileStream(node: SyntaxNode | null, depth: number): boolean {
    if (!node || depth > MAX_DEPTH) return false;
    if (node.type === 'identifier') {
      const init = this.localOf(node)?.init;
      return !!init && this.isFileStream(init, depth + 1);
    }
    if (node.type === 'method_invocation') return /^(?:java\.nio\.file\.)?Files\.new(?:OutputStream|BufferedWriter)$/.test(`${node.childForFieldName('object')?.text ?? ''}.${nameOf(node)}`);
    if (node.type !== 'object_creation_expression' || kids(node).some(c => c.type === 'class_body')) return false;
    if (/^(?:java\.io\.)?(?:FileOutputStream|FileWriter)$/.test(nameOf(node))) return true;
    return WRAPS_STREAM_RE.test(nameOf(node)) && this.isFileStream(argumentsOf(node)[0] ?? null, depth + 1);
  }

  /** `new ByteArrayOutputStream()`, by what the name is declared as, and a stream around one. */
  private isMemoryStream(node: SyntaxNode | null, depth: number): boolean {
    if (!node || depth > MAX_DEPTH) return false;
    if (node.type === 'object_creation_expression') {
      return MEMORY_STREAM_RE.test(nameOf(node)) || (WRAPS_STREAM_RE.test(nameOf(node)) && this.isMemoryStream(argumentsOf(node)[0] ?? null, depth + 1));
    }
    if (node.type !== 'identifier') return false;
    if (MEMORY_STREAM_RE.test(this.localOf(node, true)?.type ?? '')) return true;
    const init = this.localOf(node)?.init;
    return !!init && this.isMemoryStream(init, depth + 1);
  }

  /** `ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).body(x)`, or a method that is mapped to give JSON alone. */
  private isDataAnswer(call: SyntaxNode): boolean {
    const types: SyntaxNode[] = [];
    let step = nameOf(call) === 'body' ? call.childForFieldName('object') : null;
    for (; step?.type === 'method_invocation'; step = step.childForFieldName('object')) {
      if (nameOf(step) === 'contentType') types.push(step);
      else if (nameOf(step) === 'headers' || (nameOf(step) === 'header' && /content.?type/i.test(argumentsOf(step)[0]?.text ?? '') )) return false;
    }
    if (types.length > 0) return types.every(t => DATA_TYPE_RE.test(argumentsOf(t)[0]?.text ?? ''));
    let method: SyntaxNode | null = call.parent;
    while (method && !/^(?:method_declaration|lambda_expression|class_body)$/.test(method.type)) method = method.parent;
    if (method?.type !== 'method_declaration' || /contentType|content-type|text\/html|TEXT_HTML|\bheaders?\b/i.test(method.text)) return false;
    const mapping = kids(kids(method).find(c => c.type === 'modifiers')).find(a => /Mapping$/.test(a.childForFieldName('name')?.text ?? ''));
    return /\bproduces\s{0,9}=\s{0,9}(?:MediaType\.APPLICATION_JSON_VALUE|APPLICATION_JSON_VALUE|"application\/json(?:;[^",]{0,40})?")\s{0,9}[,)]/.test(mapping?.text ?? '');
  }

  // --- names ----------------------------------------------------------------

  /** The declaration of a local that keeps its value; with `mayChange`, only its type counts. A field or a parameter has no value here. */
  private localOf(id: SyntaxNode, mayChange = false): Local | undefined {
    let scope: SyntaxNode | null = id.parent;
    while (scope && !/^(?:method_declaration|constructor_declaration|static_initializer|class_declaration)$/.test(scope.type)) scope = scope.parent;
    if (!scope || scope.type === 'class_declaration') return undefined;
    const found: Local[] = [];
    for (const other of scope.descendantsOfType('identifier')) {
      if (!other || other.text !== id.text) continue;
      const up = other.parent;
      if (!up) continue;
      if (up.childForFieldName('name')?.id === other.id) {
        if (up.type === 'variable_declarator') found.push({ type: up.parent?.childForFieldName('type')?.text ?? '', init: up.childForFieldName('value') });
        else if (up.type === 'resource') found.push({ type: up.childForFieldName('type')?.text ?? '', init: up.childForFieldName('value') });
        else if (/^(?:formal_parameter|catch_formal_parameter|enhanced_for_statement|spread_parameter)$/.test(up.type)) found.push({ type: up.childForFieldName('type')?.text ?? '', init: null });
      } else if (up.type === 'inferred_parameters' || (up.type === 'lambda_expression' && up.childForFieldName('parameters')?.id === other.id)) return undefined;
      else if (up.type === 'update_expression') continue;
      else if (up.type === 'assignment_expression' && up.childForFieldName('left')?.id === other.id && !mayChange) return undefined;
    }
    return found.length === 1 ? found[0] : undefined;
  }
}

/** Is every call of `method` on a line harmless as far as a sink of `type` goes? */
export function javaHarmlessCalls(root: SyntaxNode): (type: string, method: string, line: number) => boolean {
  let calls: HarmlessCalls | undefined;
  return (type, method, line) => (type === 'path_traversal' || type === 'xss') && (calls ??= new HarmlessCalls(root)).is(type, method, line);
}
