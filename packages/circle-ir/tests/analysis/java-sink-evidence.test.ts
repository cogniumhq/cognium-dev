/**
 * Java calls that share a name with a sink but are proven to be another kind
 * of call (java-sink-evidence.ts), and the near misses that stay reported.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

beforeAll(async () => { await initAnalyzer(); });

const file = (body: string, imports = '', head = 'public class A'): string =>
  `package app;\n${imports}\n${head} {\n${body}\n}\n`;
const servlet = 'import javax.servlet.http.*;\n';
const handler = (body: string): string =>
  `  public void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {\n    String q = request.getParameter("q");\n${body}\n  }`;

async function sinks(code: string, type: string): Promise<string[]> {
  const r = await analyze(code, 'A.java', 'java');
  return r.taint.sinks.filter(s => s.type === type).map(s => s.method ?? '');
}
async function flows(code: string, type: string): Promise<string[]> {
  const r = await analyze(code, 'A.java', 'java');
  const lines = code.split('\n');
  return (r.taint.flows ?? []).filter(f => f.sink_type === type && !f.sanitized).map(f => lines[f.sink_line - 1].trim());
}

describe('Java ssrf: a record lookup is no request', () => {
  it('does not report get(<Type>.class, name)', async () => {
    const code = file('  RecordClient client;\n  Object find(String name) { return client.get(Post.class, name); }');
    expect(await sinks(code, 'ssrf')).toEqual([]);
  });
  it('does not report a client of a store', async () => {
    const code = file('  JedisClient client;\n  Object find(String key) { return client.get(key); }', 'import redis.clients.jedis.JedisClient;');
    expect(await sinks(code, 'ssrf')).toEqual([]);
  });
  it.each([
    ['a client type of the project', 'ApiClient client;', 'client.get(url)', ''],
    ['an untyped client', '', 'client.get(url)', ''],
    ['a class literal after the address', 'ApiClient client;', 'client.get(url, Post.class)', ''],
    ['RestTemplate', 'RestTemplate restTemplate;', 'restTemplate.getForObject(url, Post.class)', 'import org.springframework.web.client.RestTemplate;'],
  ])('reports %s', async (_n, field, call, imports) => {
    const code = file(`  ${field}\n  Object load(String url) throws Exception { return ${call}; }`, imports);
    expect((await sinks(code, 'ssrf')).length).toBeGreaterThan(0);
  });
});

describe('Java xss: serialising, validating and printing to another object write no page', () => {
  const jackson = servlet + 'import com.fasterxml.jackson.databind.ObjectMapper;\nimport org.springframework.web.bind.annotation.*;';
  it('reports the write of the JSON, not the serialisation', async () => {
    const code = file('  ObjectMapper mapper;\n' + handler([
      '    String json = mapper.writeValueAsString(q);',
      '    response.getWriter().println("<script>var x = " + json + "</script>");',
    ].join('\n')), jackson);
    expect(await flows(code, 'xss')).toEqual(['response.getWriter().println("<script>var x = " + json + "</script>");']);
  });
  it('reports a serialisation written in the same statement', async () => {
    const code = file('  ObjectMapper mapper;\n' + handler('    response.getWriter().write(mapper.writeValueAsString(q));'), jackson);
    expect(await flows(code, 'xss')).toHaveLength(1);
  });
  it.each([
    ['GetMapping("/a")', 1],
    ['GetMapping(value = "/a", produces = "application/json")', 0],
  ])('JSON returned as the body of @%s: %i', async (annotation, count) => {
    const code = file(`  ObjectMapper mapper;\n  @${annotation}\n  public String a(@RequestParam String q) throws Exception {\n    return mapper.writeValueAsString(q);\n  }`, jackson, '@RestController public class A');
    expect(await flows(code, 'xss')).toHaveLength(count);
  });
  it('keeps a helper that such a handler returns', async () => {
    const code = file('  ObjectMapper mapper;\n  @GetMapping("/a")\n  public String a(@RequestParam String q) throws Exception {\n    return json(q);\n  }\n  private String json(Object o) throws Exception { return mapper.writeValueAsString(o); }', jackson, '@RestController public class A');
    expect(await sinks(code, 'xss')).toContain('writeValueAsString');
  });
  it.each(['org.springframework.validation.Validator', 'jakarta.validation.Validator', 'javax.validation.Validator'])('does not report %s', async (type) => {
    const code = file('  Validator validator;\n  void f(Object form, Object r) { validator.validate(form, r); }', `import ${type};`);
    expect(await sinks(code, 'xss')).toEqual([]);
  });
  it('reports validate of an unknown type, and not a validate without a value', async () => {
    expect(await sinks(file('  void f(String s) { cleaner.validate(s); }'), 'xss')).toEqual(['validate']);
    expect(await sinks(file('  void f(String s) { address.validate(); }'), 'xss')).toEqual([]);
  });
  it('does not report print(buffer, prefix, suffix) of a class that is no writer', async () => {
    const code = file('  void f(StringBuilder buffer, Node next) { next.print(buffer, "a", "b"); }');
    expect(await sinks(code, 'xss')).toEqual([]);
  });
  it.each(['next.print(text)', 'page.print(text, response)', 'page.print(writer, text)'])('reports %s', async (call) => {
    expect(await sinks(file(`  void f(String text) { ${call}; }`), 'xss')).toEqual(['print']);
  });
});

describe('Java xss: a command line and a text that is answered are no page', () => {
  it.each([
    ['a console', '  void f(String[] args, Console console) { console.println("Error: " + args[0]); }'],
    ['the output of the program', '  void f(String[] args) { Objects.requireNonNull(System.out).println(args[0]); }'],
    ['a rendered text kept in a local', '  void f(String text) { String s = context.render(text); use(s); }'],
    ['a rendered text that a helper returns', '  String f(String text) { return templates.render(text, values); }'],
  ])('does not report %s', async (_what, body) => {
    expect(await sinks(file(body), 'xss')).toEqual([]);
  });
  it('reports a render that writes, and a page made of the rendered text', async () => {
    expect(await sinks(file('  void f(String text) { view.render(text); }'), 'xss')).toEqual(['render']);
    expect(await flows(file(handler('    String s = view.render(q);\n    response.getWriter().println(s);'), servlet), 'xss')).toEqual(['response.getWriter().println(s);']);
    const page = file('  @GetMapping("/a")\n  public String a(@RequestParam String q) { return view.render(q); }', 'import org.springframework.web.bind.annotation.*;', '@RestController public class A');
    expect(await sinks(page, 'xss')).toContain('render');
  });
});

describe('Java xxe / code_injection: parsers of neither XML nor code', () => {
  const both = async (code: string): Promise<string[]> => [...await sinks(code, 'xxe'), ...await sinks(code, 'code_injection')];
  it.each([
    ['org.springframework.web.util.pattern.PathPatternParser', 'PathPatternParser parser;', 'parser.parse(text)'],
    ['org.springframework.web.util.pattern.PathPatternParser', 'static final PathPatternParser PARSER = null;', 'java.util.stream.Stream.of(text).map(PARSER::parse)'],
    ['org.commonmark.parser.Parser', 'Parser parser;', 'parser.parse(text)'],
  ])('does not report %s', async (type, field, call) => {
    expect(await both(file(`  ${field}\n  Object f(String text) { return ${call}; }`, `import ${type};`))).toEqual([]);
  });
  it('reads the type of a local from its getter', async () => {
    expect(await both(file('  Object f(String text) {\n    var parser = getPathPatternParser();\n    return parser.parse(text);\n  }'))).toEqual([]);
  });
  it.each([
    ['an XML parser', 'import javax.xml.parsers.SAXParser;', 'SAXParser parser;', ''],
    ['a parser of the project', '', 'FeedParser parser;', ''],
    ['a local from another getter', '', '', 'var parser = getParser();'],
  ])('reports %s', async (_n, imports, field, local) => {
    const code = file(`  ${field}\n  Object f(java.io.InputStream text) throws Exception {\n    ${local}\n    return parser.parse(text);\n  }`, imports);
    expect((await both(code)).length).toBeGreaterThan(0);
  });
});

describe('Java path_traversal: a PrintWriter around a writer opens no file', () => {
  it.each([
    ['StringWriter w = new StringWriter();', 'w'],
    ['var w = new StringWriter();', 'w'],
    ['', 'new StringWriter()'],
    ['OutputStream w = socket.getOutputStream();', 'w'],
  ])('does not report %s new PrintWriter(%s)', async (decl, arg) => {
    const code = file(`  void f(Throwable t, java.net.Socket socket) throws Exception {\n    ${decl}\n    t.printStackTrace(new PrintWriter(${arg}));\n  }`, 'import java.io.*;');
    expect(await sinks(code, 'path_traversal')).toEqual([]);
  });
  it.each([
    ['String w = name;', 'w'],
    ['var w = name;', 'w'],
    ['', 'name'],
  ])('reports %s new PrintWriter(%s)', async (decl, arg) => {
    const code = file(`  void f(Throwable t, String name) throws Exception {\n    ${decl}\n    t.printStackTrace(new PrintWriter(${arg}));\n  }`, 'import java.io.*;');
    expect(await sinks(code, 'path_traversal')).toEqual(['PrintWriter']);
  });
});

describe('Java format_string: the format itself has to come from outside', () => {
  it.each([
    'MessageFormat.format("job {0}", q)',
    'MessageFormat.format((Texts.get("job") + "({0})" + Texts.get("missing")), q)',
    'String.format(FORMAT, q)',
  ])('does not report %s', async (call) => {
    expect(await sinks(file(`  String f(String q) { return ${call}; }`, 'import java.text.MessageFormat;'), 'format_string')).toEqual([]);
  });
  it.each([
    'MessageFormat.format(q, "x")',
    'MessageFormat.format("a" + q, "x")',
    'MessageFormat.format(Texts.get(q), "x")',
    'MessageFormat.format(texts.get("job"), "x")',
    'String.format(Web.getRequest().getParameter("f"), "x")',
    'String.format(Locale.ROOT, q, "x")',
  ])('reports %s', async (call) => {
    expect(await sinks(file(`  String f(String q) { return ${call}; }`, 'import java.text.MessageFormat;'), 'format_string')).toContain('format');
  });
});

describe('Java deserialization: Jackson without default typing', () => {
  const code = (setup: string, decl: string): string => file(
    `  Object f(String json, java.lang.reflect.Type type) throws Exception {\n    ${decl}\n    ${setup}\n    return mapper.readValue(json, type);\n  }`,
    'import com.fasterxml.jackson.databind.*;\nimport com.fasterxml.jackson.databind.json.JsonMapper;');
  it.each(['var mapper = mappers.get();', 'JsonMapper mapper = new JsonMapper();', 'ObjectMapper mapper = new ObjectMapper();'])('does not report %s', async (decl) => {
    expect(await sinks(code('', decl), 'deserialization')).toEqual([]);
  });
  it.each([
    'mapper.enableDefaultTyping();',
    'mapper.activateDefaultTyping(validator);',
    'mapper.activateDefaultTypingAsProperty(validator, null, "@class");',
    'mapper.setDefaultTyping(resolver);',
  ])('reports it after %s', async (setup) => {
    for (const decl of ['var mapper = mappers.get();', 'JsonMapper mapper = new JsonMapper();']) {
      expect(await sinks(code(setup, decl), 'deserialization')).toEqual(['readValue']);
    }
  });
});
