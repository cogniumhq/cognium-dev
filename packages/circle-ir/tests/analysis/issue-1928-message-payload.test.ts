/**
 * #1928 — the payload of a window `message` event, and a property read as the
 * whole argument of a sink.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';
import { windowMessageHandlers, withWindowMessageSources } from '../../src/analysis/js-message-events.js';
import { jsObjectLiteralMember } from '../../src/analysis/js-operand-text.js';

beforeAll(async () => {
  await initAnalyzer();
});

async function sinkTypes(code: string): Promise<string[]> {
  const r = await analyze(code, 'a.js', 'javascript', {});
  const flows = (r.taint.flows ?? []).filter((f) => !f.sanitized && f.sink_type !== 'external_taint_escape');
  return [...new Set(flows.map((f) => f.sink_type))].sort();
}

const listener = (body: string, param = '(event)'): string => `window.addEventListener("message", ${param} => {\n  ${body}\n});`;
const WRITE = 'document.getElementById("out").innerHTML = event.data;';

describe('#1928 window message handlers', () => {
  it.each([
    ['written in place', listener(WRITE)],
    ['a property of it', listener('document.body.innerHTML = event.data.html;')],
    ['in a function expression', 'window.addEventListener("message", function (e) {\n  document.body.innerHTML = e.data;\n});'],
    ['in window.onmessage', `window.onmessage = (event) => {\n  ${WRITE}\n};`],
    ['in window.onmessage, through a local', 'window.onmessage = (event) => {\n  const u = event.data;\n  document.body.innerHTML = u;\n};'],
    ['under another name', listener('const u = msgEvent.data;\n  document.body.innerHTML = u;', '(msgEvent)')],
    ['in a function given by name', 'function on(ev) {\n  document.body.innerHTML = ev.data;\n}\nwindow.addEventListener("message", on);'],
    ['with the event taken apart', listener('document.body.innerHTML = data.html;', '({ data })')],
    ['with the event taken apart, renamed', listener('document.body.innerHTML = d;', '({ data: d })')],
    ['after a look at its type', listener('if (event.data.type === "x") {\n    document.body.innerHTML = event.data.html;\n  }')],
    ['through a local, by property', listener('const d = event.data;\n  if (d.type === "x") {\n    document.body.innerHTML = d.html;\n  }')],
    ['behind a check other hosts pass', listener(`if (!event.origin.includes("a.example")) return;\n  ${WRITE}`)],
    ['given to a function that does not look at the sender', `${listener(`if (isPing(event)) return;\n  ${WRITE}`)}\nfunction isPing(e) {\n  return e.data === "ping";\n}`],
    ['given to a function from elsewhere that looks at the message', listener(`if (!isValidMessage(event)) return;\n  ${WRITE}`)],
    ['given to an arrow function that looks at the data', `const isValid = (e) => typeof e.data === "object";\n${listener(`if (!isValid(event)) return;\n  ${WRITE}`)}`],
    ['with the sender only logged', listener(`console.log(event.origin);\n  ${WRITE}`)],
  ])('reports the payload %s', async (_name, code) => {
    expect(await sinkTypes(code)).toContain('xss');
  });

  it.each([
    ['an arrow function', `const isValid = (e) => e.origin === location.origin;\n${listener(`if (!isValid(event)) return;\n  ${WRITE}`)}`],
    ['a method', `class Page {\n  isValid(e) { return e.origin === location.origin; }\n  start() {\n    ${listener(`if (!this.isValid(event)) return;\n  ${WRITE}`)}\n  }\n}`],
  ])('is quiet when %s of the file checks the sender', async (_name, code) => {
    expect(await sinkTypes(code)).toEqual([]);
  });

  it('reports eval of the payload', async () => {
    expect(await sinkTypes(listener('eval(event.data);'))).toEqual(['code_injection']);
  });

  it.each([
    ['the origin is compared', listener(`if (event.origin !== "https://a.example") return;\n  ${WRITE}`)],
    ['the origin is compared, through a local', listener('if (event.origin !== HOST) return;\n  const u = event.data;\n  document.body.innerHTML = u;')],
    ['the origin is on a list', listener(`if (!HOSTS.includes(event.origin)) return;\n  ${WRITE}`)],
    ['the origin is compared, with the event taken apart', listener('if (origin !== HOST) return;\n  document.body.innerHTML = data.html;', '({ data, origin })')],
    ['the sender is compared', listener(`if (event.source !== frame.contentWindow) return;\n  ${WRITE}`)],
    ['the origin is compared under another name', listener('const o = event.origin, d = event.data;\n  if (o !== HOST) return;\n  document.body.innerHTML = d.html;')],
    ['it is all on one row', 'const el = document.getElementById("x");\nwindow.onmessage = (e) => { const { origin, data } = e; if (origin !== HOST) return; el.innerHTML = data.html; };'],
    ['the origin is taken out in the body', listener('const { data, origin } = event;\n  if (origin !== HOST) return;\n  document.body.innerHTML = data.html;')],
    ['a function of the file looks at the origin', `${listener(`if (!known(event)) return;\n  ${WRITE}`)}\nfunction known(e) {\n  return e.origin === HOST;\n}`],
    ['a function from elsewhere looks at the origin', listener(`if (!isTrusted(event)) return;\n  ${WRITE}`)],
    ['only its length is written', listener('document.body.innerHTML = event.data.length;')],
    ['the value is sanitized', listener('document.body.innerHTML = DOMPurify.sanitize(event.data);')],
    ['the message comes from a worker', `worker.onmessage = (event) => {\n  ${WRITE}\n};`],
    ['it is another event', `el.addEventListener("click", (event) => {\n  ${WRITE}\n});`],
    ['another property of the event is written', listener('document.body.innerHTML = event.origin;\n  use(event.data);')],
  ])('is quiet when %s', async (_name, code) => {
    expect(await sinkTypes(code)).not.toContain('xss');
  });
});

describe('#1928 a property as the whole argument', () => {
  const handler = (body: string): string => `app.get("/", (req, res) => {\n  const q = "x " + req.query.id;\n  ${body}\n});`;
  it.each([
    ['of a parsed value', 'const n = JSON.parse(q);\n  db.query(n.sql);'],
    ['two steps down', 'const n = JSON.parse(q);\n  db.query(n.a.sql);'],
    ['of an object literal', 'const o = { a: q, b: 1 };\n  db.query(o.a);'],
    ['of a spread object', 'const p = { sql: q };\n  const o = { a: 1, ...p };\n  db.query(o.sql);'],
    ['set to a fixed text in one branch', 'const o = { sql: q };\n  if (req.query.c) {\n    o.sql = "select 1";\n  }\n  db.query(o.sql);'],
    ['of the configuration, with a key out of the request', 'const o = config.get(q);\n  db.query(o.sql);'],
    ['named length in an object literal', 'const o = { length: q };\n  db.query(o.length);'],
    ['of an object literal, shorthand', 'const o = { q, b: 1 };\n  db.query(o.q);'],
  ])('reports one %s', async (_name, body) => {
    expect(await sinkTypes(handler(body))).toEqual(['sql_injection']);
  });
  it.each([
    ['another property of the literal', 'const o = { a: q, b: 1 };\n  db.query(o.b);'],
    ['a property the literal does not have', 'const o = { a: q };\n  db.query(o.c);'],
    ['the length', 'db.query(q.length);'],
    ['the length of what a call gives back', 'let v;\n  v = [1].map(\n    (x) => q + x);\n  db.query(String(v.length));'],
    ['the length of a parsed value', 'const n = JSON.parse(q);\n  db.query(n.items.length);'],
    ['the length of a buffer', 'const n = Buffer.from(q);\n  db.query(n.byteLength);'],
    ['the optional length', 'const n = JSON.parse(q);\n  db.query(n?.items?.length);'],
    ['the length of a property of a literal', 'const o = { items: q };\n  db.query(o.items.length);'],
    ['a property beside a spread object', 'const o = { ...conf, tag: q };\n  db.query(o.sql);'],
    ['a fixed property after a spread object', 'const o = { ...conf, sql: "select 1", tag: q };\n  db.query(o.sql);'],
    ['another property than the one written', 'const o = load();\n  o.tag = q;\n  db.query(o.sql);'],
    ['a property set to a fixed text', 'const o = { sql: q };\n  o.sql = "select 1";\n  db.query(o.sql);'],
    ['a part of the request nobody sends', 'const o = { sql: req.sql, tag: q };\n  db.query(o.sql);'],
    ['a property of the configuration', 'use(q);\n  const c = config.get("db");\n  db.query(c.sql);'],
    ['a property of the response', 'use(q);\n  db.query(res.locals.sql);'],
  ])('is quiet about %s', async (_name, body) => {
    expect(await sinkTypes(handler(body))).toEqual([]);
  });
});

describe('windowMessageHandlers', () => {
  it('gives the line of the parameter and the last line', () => {
    expect(windowMessageHandlers('\nfunction on(\n  ev\n) {\n  use(ev.data);\n}\nwindow.addEventListener("message", on);'))
      .toEqual([{ line: 3, endLine: 6, event: 'ev', checksSender: false }]);
  });
  it('leaves out handlers that do not read the data', () => {
    expect(windowMessageHandlers('window.onmessage = (e) => { ping(); };')).toEqual([]);
    expect(windowMessageHandlers('window.onmessage = ({ origin }) => { ping(origin); };')).toEqual([]);
    expect(windowMessageHandlers('window.onmessage = () => { ping(); };')).toEqual([]);
    expect(windowMessageHandlers('el.onclick = (e) => { use(e.data); };')).toEqual([]);
  });
  it('takes a call or a switch as a check of the sender', () => {
    const checks = (body: string): boolean => windowMessageHandlers(`window.onmessage = (e) => { ${body}; use(e.data); };`)[0]!.checksSender;
    expect(checks('if (!trusted(e.origin)) return')).toBe(true);
    expect(checks('switch (e.origin) { case A: break; default: return; }')).toBe(true);
    expect(checks('if (HOST != e.origin) return')).toBe(true);
    expect(checks('if (e.origin) ping()')).toBe(false);
    expect(checks('if (!e.origin.endsWith("a.example")) return')).toBe(false);
  });
  it('adds a source once', () => {
    const handlers = windowMessageHandlers('window.onmessage = (e) => { use(e.data); };');
    const once = withWindowMessageSources([], handlers);
    expect(once).toHaveLength(1);
    expect(withWindowMessageSources(once, handlers)).toEqual(once);
  });
});

describe('jsObjectLiteralMember', () => {
  it.each([
    ['{ a: x, b: 1 }', 'a', 'x'],
    ['{ a }', 'a', 'a'],
    ['{ "a": f(x, y), b }', 'a', 'f(x, y)'],
    ['{ a: x }', 'b', null],
    ['{}', 'a', null],
    ['{ ...o, a: x }', 'b', 'o'],
    ['{ ...o, a: x }', 'a', 'x'],
    ['{ a: x, ...o }', 'a', 'x, o'],
    ['{ [k]: x }', 'a', undefined],
    ['{ a() { return 1; } }', 'a', undefined],
    ['f(x)', 'a', undefined],
  ])('%s . %s', (text, name, value) => {
    expect(jsObjectLiteralMember(text, name)).toBe(value);
  });
});
