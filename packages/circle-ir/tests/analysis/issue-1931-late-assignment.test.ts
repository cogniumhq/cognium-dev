/**
 * #1931 — a value read with `URLSearchParams.get()` and assigned to a variable
 * that was declared before.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => {
  await initAnalyzer();
});

const PARAMS = 'const params = new URLSearchParams(location.search);\nconst next = params.get("next");\n';
const WRITE = '\ndocument.body.innerHTML = html;';

async function xss(code: string): Promise<Array<Array<string>>> {
  const r = await analyze(code, 'a.js', 'javascript', {});
  return (r.taint.flows ?? []).filter((f) => f.sink_type === 'xss' && !f.sanitized).map((f) => f.path.map((s) => s.variable));
}

describe('#1931 a variable assigned after its declaration', () => {
  it.each([
    ['joined text', 'let html = "";\nhtml = "<b>" + next + "</b>";'],
    ['without a first value', 'let html;\nhtml = "<b>" + next + "</b>";'],
    ['the value alone', 'let html = "";\nhtml = next;'],
    ['a template', 'let html = "";\nhtml = `<b>${next}</b>`;'],
    ['in a condition', 'let html = "";\nif (next) {\n  html = "<b>" + next + "</b>";\n}'],
    ['through a second one', 'let a = "";\na = next;\nlet html = "";\nhtml = "<b>" + a;'],
  ])('is followed: %s', async (_name, body) => {
    expect(await xss(PARAMS + body + WRITE)).toHaveLength(1);
    expect(await xss(`function f() {\n${PARAMS}${body}${WRITE}\n}`)).toHaveLength(1);
  });

  it('names the variable the value is read into first', async () => {
    const [path] = await xss(`${PARAMS}let html = "";\nhtml = "<b>" + next;${WRITE}`);
    expect(path![0]).not.toBe('html');
    expect(path![path!.length - 1]).toBe('html');
  });

  it.each([
    ['a sanitized value', 'let html = "";\nhtml = DOMPurify.sanitize(next);'],
    ['a number', 'let html = "";\nhtml = "<b>" + Number(next);'],
    ['another value', 'let html = "";\nhtml = "<b>" + title;\nuse(next);'],
    ['a choice between fixed texts', 'let html = "";\nhtml = next ? "<b>a</b>" : "<b>b</b>";'],
  ])('is quiet with %s', async (_name, body) => {
    expect(await xss(`function f() {\n${PARAMS}${body}${WRITE}\n}`)).toEqual([]);
  });
});

describe('#1931 a source without a name of its own still reaches a MongoDB filter', () => {
  const handler = (rows: string[]) => `export function h() {
  return async (req: Request, res: Response) => {
    ${rows.join('\n    ')}
  };
}
`;
  const FIND = 'const orders = await db.ordersCollection.find({ email: masked });';

  it.each([
    ['a looked-up record', ["const user = sessions.get(req.headers?.authorization?.replace('Bearer ', ''));", 'const email = user.data.email;', "const masked = email.replace(/[aeiou]/gi, '*');", FIND]],
    ['a record assigned later', ['let user;', 'user = sessions.get(req.query.t);', 'const masked = user.data.email;', FIND]],
    ['a call inside a try', ['try {', 'const user = sessions.get(req.headers.authorization);', 'const masked = user.data.email;', FIND, '} catch (e) { res.end(); }']],
  ])('is reported: %s', async (_name, rows) => {
    const r = await analyze(handler(rows), 'a.ts', 'typescript', {});
    const flows = (r.taint.flows ?? []).filter((f) => f.sink_type === 'nosql_injection' && !f.sanitized);
    expect(flows).toHaveLength(1);
    expect(flows[0]!.path[0]!.variable).toBe('user');
    expect(flows[0]!.path.at(-1)!.variable).toBe('masked');
  });

  it('is quiet when the filter holds another value', async () => {
    const r = await analyze(handler(['const user = sessions.get(req.query.t);', 'const masked = user.data.email;', "const other = 'a';", 'const orders = await db.ordersCollection.find({ email: other });']), 'a.ts', 'typescript', {});
    expect((r.taint.flows ?? []).filter((f) => f.sink_type === 'nosql_injection')).toEqual([]);
  });
});

describe('#1931 safe handlers stay quiet when the source is named', () => {
  const flows = async (code: string, type: string) =>
    ((await analyze(code, 'a.ts', 'typescript', {})).taint.flows ?? []).filter((f) => f.sink_type === type && !f.sanitized);

  it('a value made a string in a MongoDB filter', async () => {
    const code = `app.post('/login', (req: Request, res: Response) => {
  const user = String(req.body.user ?? '');
  db.collection('users').findOne({ user, active: true }).then((u) => res.json(u));
});
`;
    expect(await flows(code, 'nosql_injection')).toEqual([]);
  });

  const fetching = (guard: string) => `const ALLOWED = new Set(['api.example.com', 'cdn.example.com']);
app.get('/fetch', async (req: Request, res: Response) => {
  const target = String(req.query.url ?? '');
  let u: URL;
  try { u = new URL(target); } catch { res.status(400).end(); return; }
  ${guard}
  const r = await fetch(u.href);
  res.json({ ok: r.ok });
});
`;

  it.each([
    ['the host alone', 'if (!ALLOWED.has(u.hostname)) { res.status(403).end(); return; }'],
    ['the scheme or the host', "if (u.protocol !== 'https:' || !ALLOWED.has(u.hostname)) { res.status(403).end(); return; }"],
    ['the last of two statements leaves, without semicolons', "if (x || !ALLOWED.has(u.hostname)) {\n    res.status(403).end()\n    return\n  }"],
    ['the block throws', "if (x || !ALLOWED.has(u.hostname)) { throw new Error('host'); }"],
    ['the same over rows', "if (u.protocol !== 'https:' || !ALLOWED.has(u.hostname)) {\n    return res.status(403).end();\n  }"],
  ])('a request to a listed host, checked by %s', async (_name, guard) => {
    expect(await flows(fetching(guard), 'ssrf')).toEqual([]);
  });

  it.each([
    ['no check', ''],
    ['the block leaves only sometimes', 'if (x || !ALLOWED.has(u.hostname)) { if (strict) return; }'],
    ['the block leaves only sometimes, over rows', 'if (x || !ALLOWED.has(u.hostname)) {\n    if (strict)\n      return\n  }'],
    ['a callback in the block returns', 'if (x || !ALLOWED.has(u.hostname)) { hooks.forEach((h) => { if (!h) return; h(u); }); }'],
    ['only the catch leaves', 'if (!ALLOWED.has(u.hostname)) { try { audit(u); } catch (e) { return; } }'],
    ['return is a word of a text', "if (!ALLOWED.has(u.hostname)) { console.warn('will not return early'); }"],
    ['return is a word of a comment', 'if (x || !ALLOWED.has(u.hostname)) { log(u); /* no return on purpose */ }'],
    ['the set is no allow-list', 'const seen = new Set(); if (x || !seen.has(u.hostname)) { res.end(); return; }'],
    ['the check stands in another block', 'if (strict) { if (x || !ALLOWED.has(u.hostname)) { res.end(); return; } }'],
    ['the check stands in another function', 'const check = () => {\n    if (x || !ALLOWED.has(u.hostname)) { res.end(); return; }\n  };'],
    ['the value changes after the check', 'if (x || !ALLOWED.has(u.hostname)) { res.end(); return; }\n  u = new URL(String(req.query.o));'],
    ['both have to fail', "if (u.protocol !== 'https:' && !ALLOWED.has(u.hostname)) { res.status(403).end(); return; }"],
    ['a part of it has to fail with another', 'if (x || u.port && !ALLOWED.has(u.hostname)) { res.status(403).end(); return; }'],
    ['the handler goes on', 'if (x || !ALLOWED.has(u.hostname)) { res.status(403).end(); }'],
    ['another host is checked', 'if (x || !ALLOWED.has(other.hostname)) { res.status(403).end(); return; }'],
    ['listed hosts are refused', 'if (x || ALLOWED.has(u.hostname)) { res.status(403).end(); return; }'],
  ])('is reported when %s', async (_name, guard) => {
    expect(await flows(fetching(guard), 'ssrf')).toHaveLength(1);
  });
});
