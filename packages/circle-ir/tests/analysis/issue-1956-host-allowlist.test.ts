/**
 * #1931, #1956: a host that was looked up in a fixed list does not lead a request
 * elsewhere, whichever way the check is written. The list has to be fixed in the
 * file, the branch has to leave, the check has to be on every way to the request,
 * and the name must keep its value.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

const TOP = `const express = require('express');
const app = express();
const ALLOWED = new Set(['example.com', 'example.org']);
const LIST = ['example.com'];
`;
const h = (body: string, pre = ''): string => `${TOP}${pre}app.get('/x', async (req, res) => {
  let host = String(req.query.host ?? '');
  const target = String(req.query.u ?? '');
  const raw = String(req.query.r ?? '');
  ${body}
});
`;
const F = "const r = await fetch('https://' + host + '/data');\n  res.json(await r.json());";
const U = 'const u = new URL(target);\n  if (!ALLOWED.has(u.hostname)) return res.status(403).end();\n  ';
const G = 'if (!ALLOWED.has(host)) return res.status(403).end();\n  ';

describe.each(['javascript', 'typescript'] as const)('#1956: a host checked against a fixed list, %s', (language) => {
  beforeAll(async () => { await initAnalyzer(); });
  const reported = async (code: string): Promise<boolean> =>
    ((await analyze(code, language === 'typescript' ? 'src/h.ts' : 'src/h.js', language)).taint.flows ?? []).some(f => f.sink_type === 'ssrf');

  it.each([
    ['braceless', h(G+F)],
    ['braceless next row', h('if (!ALLOWED.has(host))\n    return res.status(403).end();\n  '+F)],
    ['or braceless', h('if (!host || !ALLOWED.has(host)) return res.status(403).end();\n  '+F)],
    ['else if', h('if (!host) { return res.end(); } else if (!ALLOWED.has(host)) { return res.status(403).end(); }\n  '+F)],
    ['else branch', h('if (!ALLOWED.has(host)) return res.end();\n  else {\n    '+F+'\n  }')],
    ['url braceless', h("const u = new URL(target);\n  if (!ALLOWED.has(u.hostname)) return res.status(403).end();\n  const r = await fetch(u);\n  res.json(await r.json());")],
    ['list', h('if (!LIST.includes(host)) return res.end();\n  '+F)],
    ['indexOf', h('if (LIST.indexOf(host) === -1) return res.end();\n  '+F)],
    ['indexOf<0', h('if (LIST.indexOf(host) < 0) return res.end();\n  '+F)],
    ['has false', h('if (ALLOWED.has(host) === false) return res.end();\n  '+F)],
    ['throw', h("if (!ALLOWED.has(host)) throw new Error('x');\n  "+F)],
    ['template', h(G+"const r = await fetch(`https://${host}/a/${raw}`);\n  res.json(await r.json());")],
    ['const url', h(G+"const url = 'https://' + host + '/a';\n  const r = await fetch(url);\n  res.json(await r.json());")],
    ['axios', h(G+"const r = await axios.get(`https://${host}/a`);\n  res.json(r.data);")],
    ['multi row', h(G+"const r = await fetch(\n    'https://' + host + '/a',\n    { method: 'GET' },\n  );\n  res.json(await r.json());")],
    ['env', h("const allowed = (process.env.HOSTS || '').split(',');\n  if (!allowed.includes(host)) return res.end();\n  "+F)],
    ['port', h(G+"const r = await fetch('https://' + host + ':8443/a');\n  res.json(await r.json());")],
    ['try', h(G+"try {\n    "+F+"\n  } catch (e) { res.end(); }")],
    ['options object', h(G+"const r = await axios({ url: 'https://' + host + '/a', headers: { 'x-id': raw } });\n  res.json(r.data);")],
    ['hostname option', h(G+"https.request({ hostname: host, path: raw }).end();")],
    ['path on the url', h(U+"const r = await fetch(new URL('/data', u.origin));\n  res.json(await r.json());")],
    ['the host in a local first', h("const u = new URL(target);\n  const name = u.hostname;\n  if (!ALLOWED.has(name)) return res.end();\n  const r = await fetch(u.href);\n  res.json(await r.json());")],
    ['then chain', h(G+"fetch('https://' + host + '/a').then((r) => r.json()).then((d) => res.json(d));")],
    ['trimmed list', h("const allowed = (process.env.HOSTS || '').split(',').map((s) => s.trim());\n  if (!allowed.includes(host)) return res.end();\n  "+F)],
    ['callback', h(G+"setTimeout(() => { fetch('https://' + host + '/a'); }, 10);")],
  ])('is quiet: %s', async (_name, code) => {
    expect(await reported(code)).toBe(false);
  });

  it.each([
    ['no check', h(F)],
    ['strict', h('if (process.env.STRICT) if (!ALLOWED.has(host)) return res.end();\n  '+F)],
    ['queue', h('if (!QUEUE.has(host)) { QUEUE.add(host); return res.end(); }\n  '+F,'const QUEUE = new Set();\n')],
    ['reassigned', h(G+'host = raw;\n  '+F)],
    ['reassigned in if', h(G+'if (raw) host = raw;\n  '+F)],
    ['reassigned in loop', h(G+"while (host) { await fetch('https://' + host + '/a'); host = String(req.query.next); }")],
    ['raw suffix', h(G+"const r = await fetch('https://' + host + raw);\n  res.json(await r.json());")],
    ['raw prefix', h(G+"const r = await fetch('https://' + raw + host + '/a');\n  res.json(await r.json());")],
    ['userinfo', h(G+"const r = await fetch(`https://${host}@${raw}/a`);\n  res.json(await r.json());")],
    ['header only', h(G+"const r = await fetch(target, { headers: { host } });\n  res.json(await r.json());")],
    ['header only obj', h(G+"const r = await axios.request({ url: target, headers: { host } });\n  res.json(r.data);")],
    ['switch', h("switch (raw) {\n    case 'a':\n      if (!ALLOWED.has(host)) return res.end();\n      break;\n    default:\n      await fetch('https://' + host + '/open');\n  }")],
    ['param', h(G+"const get = (host) => fetch('https://' + host + '/data');\n  await get(raw);")],
    ['closure write', h("const set = () => { host = raw; };\n  "+G+"set();\n  "+F)],
    ['list from request', h("const list = new Set([raw]);\n  if (!list.has(host)) return res.end();\n  "+F)],
    ['list filled', h(G+F,"app.post('/a', (req, res) => { ALLOWED.add(req.query.h); res.end(); });\n")],
    ['substring', h("if (!'example.com,example.org'.includes(host)) return res.end();\n  "+F)],
    ['substring const', h("const S = 'example.com,example.org';\n  if (!S.includes(host)) return res.end();\n  "+F)],
    ['no leave', h("if (!ALLOWED.has(host)) res.status(403);\n  "+F)],
    ['and', h("if (raw && !ALLOWED.has(host)) return res.end();\n  "+F)],
    ['hostname set', h("const u = new URL('https://' + host + '/a');\n  if (!ALLOWED.has(u.hostname)) return res.end();\n  u.hostname = raw;\n  const r = await fetch('https://' + host + '/z');\n  res.end();")],
    ['before', h("await fetch('https://' + host + '/a');\n  "+G+"res.end();")],
    ['a raw address or the checked one', h(G+"const r = await fetch(raw ? raw : 'https://' + host + '/a');\n  res.end();")],
    ['the same with ||', h(G+"const r = await fetch(raw || `https://${host}/a`);\n  res.end();")],
    ['the same through a local', h(G+"const url = raw ? raw : 'https://' + host + '/a';\n  const r = await fetch(url);\n  res.end();")],
    ['the same over rows, block', h("if (!ALLOWED.has(host)) {\n    return res.end();\n  }\n  const r = await fetch(raw ? raw\n    : 'https://' + host + '/a');\n  res.end();")],
    ['raw against the host as base', h(G+"const r = await fetch(new URL(raw, 'https://' + host));\n  res.end();")],
    ['a function gets both', h(G+"const r = await fetch(pick(host, raw));\n  res.end();")],
    ['an index', h(G+"const r = await fetch(req.query[host]);\n  res.end();")],
    ['another field of the query', h("const q = req.query;\n  if (!ALLOWED.has(q.host)) return res.end();\n  const r = await fetch(q.url);\n  res.end();")],
    ['another part of the url', h(U+"const r = await fetch('https://' + u.username + '/x');\n  res.end();")],
    ['another key of an object', h(G+"const cfg = { base: 'https://' + host, cb: raw };\n  const r = await fetch(cfg.cb);\n  res.end();")],
    ['another local of the row', h(G+"const a = 'https://' + host + '/a', b = String(req.query.b);\n  const r = await fetch(b);\n  res.end();")],
    ['the host is only logged', h(G+"const t = String(req.query.t); console.log(host);\n  const r = await fetch(t);\n  res.end();")],
    ['list out of the request', h("const hosts = ['api', 'cdn'].map((s) => s + '.' + raw);\n  if (!hosts.includes(host)) return res.end();\n  "+F)],
    ['list under another name', h(G+F, "const same = ALLOWED;\napp.post('/a', (req, res) => { same.add(req.query.h); res.end(); });\n")],
    ['list given to a function', h(G+F, "app.post('/a', (req, res) => { fill(ALLOWED, req.query.h); res.end(); });\n")],
    ['url under another name', h(U+"const v = u;\n  v.hostname = raw;\n  const r = await fetch(u);\n  res.end();")],
    ['url changed by Object.assign', h(U+"Object.assign(u, { hostname: raw });\n  const r = await fetch(u);\n  res.end();")],
    ['url changed before the check of a copy', h("const u = new URL(target);\n  const name = u.hostname;\n  u.hostname = raw;\n  if (!ALLOWED.has(name)) return res.end();\n  const r = await fetch(u);\n  res.end();")],
    ['another host in the options', h(G+"https.request('https://' + host + '/a', { host: raw }).end();")],
    ['other fetch same row', h(G+"await fetch('https://' + host + '/a'); await fetch(target);")],
  ])('is reported: %s', async (_name, code) => {
    expect(await reported(code)).toBe(true);
  });
});
