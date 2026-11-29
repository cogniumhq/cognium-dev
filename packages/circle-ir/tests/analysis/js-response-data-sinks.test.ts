/**
 * HTTP client response data reaching HTML and URL sinks.
 *
 * Data an app's own API returns was stored by other users: written as HTML
 * (`dangerouslySetInnerHTML`, `innerHTML`) or used as a link / frame URL
 * (`<a href>`, `<iframe src>`, where a `javascript:` URL runs) it is stored
 * XSS. The response is followed through React `useState` setters to the state
 * variable rendered in JSX. It is a source for those sinks only.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

type Flow = { source_line: number; sink_line: number; source_type: string; sink_type: string; path: Array<{ line: number; type: string }> };
const xss = (r: { taint: { flows?: Flow[] } }): Array<[number, number]> =>
  (r.taint.flows ?? []).filter((f) => f.sink_type === 'xss').map((f) => [f.source_line, f.sink_line]);

describe('HTTP response data into HTML / URL sinks', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('axios `.then(res => setLink(res.data.link))` → `<a href={link}>`', async () => {
    const code = [
      "import React, { useEffect, useState } from 'react';",
      "import axios from 'axios';",
      '',
      'export function Profile({ url }) {',
      "  const [link, setLink] = useState('');",
      '  useEffect(() => {',
      '    axios.get(url).then(res => {',
      '      setLink(res.data.link);',
      '    });',
      '  }, []);',
      '  return <a href={link}>homepage</a>;',
      '}',
    ].join('\n');
    const r = await analyze(code, 'Profile.jsx', 'javascript');
    expect(xss(r)).toEqual([[8, 11]]);
    const flow = (r.taint.flows ?? []).find((f) => f.sink_type === 'xss')!;
    expect(flow.source_type).toBe('http_response');
    expect(flow.path.map((s) => [s.type, s.line])).toEqual([['source', 8], ['assignment', 8], ['sink', 11]]);
  });

  it('`.then(response => setX(response.data.y))`, fetch `.json()` chain, destructured `await`', async () => {
    const code = [
      "import React, { useEffect, useState } from 'react';",
      "import axios from 'axios';",
      'export function Avatar({ id }) {',
      '  const [frame, setFrame] = useState(null);',
      '  useEffect(() => {',
      '    axios.get(`/api/u/${id}`).then(response => setFrame(response.data.embed));',
      '  }, [id]);',
      '  return <iframe src={frame} />;',
      '}',
      'export function Bio({ id }) {',
      "  const [bio, setBio] = useState('');",
      '  useEffect(() => {',
      '    fetch(`/api/users/${id}`)',
      '      .then(r => r.json())',
      '      .then(data => setBio(data.bio));',
      '  }, [id]);',
      '  return <div dangerouslySetInnerHTML={{ __html: bio }} />;',
      '}',
      'export function Notes() {',
      "  const [html, setHtml] = useState('');",
      '  useEffect(() => {',
      '    (async () => {',
      "      const { data } = await axios.get('/api/notes');",
      '      setHtml(data.body);',
      '    })();',
      '  }, []);',
      '  return <section dangerouslySetInnerHTML={{ __html: html }} />;',
      '}',
    ].join('\n');
    expect(xss(await analyze(code, 'Links.jsx', 'javascript'))).toEqual([[6, 8], [15, 17], [23, 27]]);
  });

  it('TypeScript: an `axios.create()` client, typed callback, `await r.json()` into state', async () => {
    const code = [
      "import { useEffect, useState } from 'react';",
      "import axios, { AxiosResponse } from 'axios';",
      "const api = axios.create({ baseURL: '/api' });",
      'interface User { website: string; bio: string }',
      'export function Card({ id }: { id: string }) {',
      "  const [site, setSite] = useState<string>('');",
      "  const [bio, setBio] = useState<string>('');",
      '  useEffect(() => {',
      '    api.get<User>(`/users/${id}`).then((res: AxiosResponse<User>) => {',
      '      setSite(res.data.website);',
      '    });',
      '    const load = async () => {',
      '      const r = await fetch(`/api/users/${id}`);',
      '      const user: User = await r.json();',
      '      setBio(user.bio);',
      '    };',
      '    load();',
      '  }, [id]);',
      '  return (',
      '    <div>',
      '      <a href={site}>site</a>',
      '      <div dangerouslySetInnerHTML={{ __html: bio }} />',
      '    </div>',
      '  );',
      '}',
    ].join('\n');
    expect(xss(await analyze(code, 'Card.tsx', 'typescript'))).toEqual([[10, 21], [14, 22]]);
  });

  it('response data written straight to innerHTML', async () => {
    const code = [
      "import axios from 'axios';",
      'export function a(u, el) {',
      '  axios.get(u).then(res => { el.innerHTML = res.data.html; });',
      '}',
      'export async function b(u, el) {',
      '  const res = await axios.get(u);',
      '  el.innerHTML = res.data.html;',
      '}',
      'export async function d(u, el) {',
      '  const data = await (await fetch(u)).json();',
      '  el.innerHTML = data.html;',
      '}',
      'export async function e(u, el) {',
      '  const response = await fetch(u);',
      '  const body = await response.json();',
      '  el.insertAdjacentHTML("beforeend", body.bio);',
      '}',
    ].join('\n');
    expect(xss(await analyze(code, 'render.js', 'javascript'))).toEqual([[3, 3], [7, 7], [10, 11], [15, 16]]);
  });

  it('no flow: a URL check, `new URL(x).protocol`, text child, encodeURI, DOMPurify, a literal, <img src>', async () => {
    const code = [
      "import React, { useEffect, useState } from 'react';",
      "import axios from 'axios';",
      "import DOMPurify from 'dompurify';",
      'export function Checked({ url }) {',
      "  const [link, setLink] = useState('');",
      '  useEffect(() => { axios.get(url).then(res => setLink(res.data.link)); }, []);',
      '  if (!isSafeUrl(link)) return null;',
      '  return <a href={link}>homepage</a>;',
      '}',
      'export function Protocol({ url }) {',
      "  const [site, setSite] = useState('');",
      '  useEffect(() => { axios.get(url).then(res => setSite(res.data.site)); }, []);',
      "  if (new URL(site, window.location.origin).protocol !== 'https:') return null;",
      '  return <a href={site}>site</a>;',
      '}',
      'export function AsText({ url }) {',
      "  const [link, setLink] = useState('');",
      '  useEffect(() => { axios.get(url).then(res => setLink(res.data.link)); }, []);',
      '  return <p>{link}</p>;',
      '}',
      'export function Encoded({ url }) {',
      "  const [next, setNext] = useState('');",
      '  useEffect(() => { axios.get(url).then(res => setNext(res.data.next)); }, []);',
      '  return <a href={encodeURI(next)}>next</a>;',
      '}',
      'export function Purified({ id }) {',
      "  const [bio, setBio] = useState('');",
      '  useEffect(() => {',
      '    fetch(`/api/users/${id}`).then(r => r.json()).then(data => setBio(DOMPurify.sanitize(data.bio)));',
      '  }, [id]);',
      '  return <div dangerouslySetInnerHTML={{ __html: bio }} />;',
      '}',
      'export function Status({ url }) {',
      "  const [label, setLabel] = useState('');",
      "  useEffect(() => { axios.get(url).then(res => setLabel(res.status === 200 ? 'ok' : 'failed')); }, []);",
      '  return <div dangerouslySetInnerHTML={{ __html: label }} />;',
      '}',
      'export function Image({ url }) {',
      "  const [img, setImg] = useState('');",
      '  useEffect(() => { axios.get(url).then(res => setImg(res.data.avatar)); }, []);',
      '  return <img src={img} alt="" />;',
      '}',
    ].join('\n');
    expect(xss(await analyze(code, 'SafeLinks.jsx', 'javascript'))).toEqual([]);
  });

  it('no flow: the response value checked before it is stored in state', async () => {
    const code = [
      "import { useEffect, useState } from 'react';",
      "import axios from 'axios';",
      'export function Stored({ url }) {',
      "  const [site, setSite] = useState('#');",
      '  useEffect(() => {',
      '    axios.get(url).then((res) => {',
      '      const s = res.data.site;',
      '      if (/^https?:\\/\\//i.test(s)) setSite(s);',
      '    });',
      '  }, []);',
      '  return <a href={site}>site</a>;',
      '}',
      'export function Unchecked({ url }) {',
      "  const [site, setSite] = useState('#');",
      "  const [home, setHome] = useState('#');",
      '  useEffect(() => {',
      '    axios.get(url).then((res) => {',
      '      const h = res.data.home;',
      '      if (/^https?:\\/\\//i.test(h)) setHome(h);',
      '      setSite(res.data.site);',
      '    });',
      '  }, []);',
      '  return <a href={site}>{home}</a>;',
      '}',
    ].join('\n');
    expect(xss(await analyze(code, 'Stored.jsx', 'javascript')).map(([, sink]) => sink)).toEqual([23]);
  });

  it('a fixed leading scheme or path, joined with `+` or as template text, keeps out `javascript:`', async () => {
    const code = [
      "import { useEffect, useState } from 'react';",
      "import axios from 'axios';",
      'export function Contact({ url }) {',
      '  const [user, setUser] = useState(null);',
      '  useEffect(() => { axios.get(url).then((res) => setUser(res.data)); }, []);',
      '  if (!user) return null;',
      '  return (',
      '    <div>',
      "      <a href={'mailto:' + user.email}>mail</a>",
      "      <a href={\"tel:\" + user.phone}>call</a>",
      "      <a href={'https://example.com/u/' + user.id}>profile</a>",
      "      <a href={('/u/' + user.id)}>local</a>",
      '      <a href={`mailto:${user.email}`}>mail</a>',
      "      <a href={'' + user.site}>site</a>",
      "      <a href={'java' + user.rest}>other</a>",
      '      <a href={`${user.scheme}:${user.rest}`}>built</a>',
      '      <a href={user.site}>site</a>',
      '    </div>',
      '  );',
      '}',
    ].join('\n');
    expect(xss(await analyze(code, 'Contact.jsx', 'javascript')).map(([, sink]) => sink)).toEqual([14, 15, 16, 17]);
  });

  it('response data is not a source for other sinks', async () => {
    const code = [
      "import axios from 'axios';",
      'export async function sync(u, db) {',
      '  const res = await axios.get(u);',
      "  db.query('SELECT * FROM t WHERE id = ' + res.data.id);",
      '  require("child_process").exec("echo " + res.data.name);',
      '}',
    ].join('\n');
    const r = await analyze(code, 'sync.js', 'javascript');
    expect((r.taint.flows ?? []).filter((f) => f.source_type === 'http_response')).toEqual([]);
    expect(r.taint.sources.some((s) => s.type === 'http_response')).toBe(false);
  });
});

describe('response-data sinks in a file that also has a taint source', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  // A DOM read is a taint source; once a file has one, the XSS line filter
  // keeps a sink only where a tainted variable appears. Response data is no
  // taint source, so its sinks must be kept for the response-data rule.
  const page = (render: string): string => [
    "import React, { useEffect, useState } from 'react';",
    "import { Button } from 'reactstrap';",
    "import axios from 'axios';",
    "import DOMPurify from 'dompurify';",
    'export default function Page() {',
    '  useEffect(() => {',
    "    const rows = document.querySelectorAll('.table-responsive');",
    '    console.log(rows.length);',
    '  }, []);',
    "  const [link, setLink] = useState('');",
    "  const [html, setHtml] = useState('');",
    "  const home = '/home';",
    '  useEffect(() => {',
    "    axios.get('https://registry.example.com/pkg').then(res => { setLink(res.data.link); setHtml(res.data.html); });",
    '  }, []);',
    `  return ${render};`,
    '}',
  ].join('\n');

  it('keeps an href and an __html sink that write response data', async () => {
    const r = await analyze(page('<div><Button href={link}>Get</Button><p dangerouslySetInnerHTML={{ __html: html }} /></div>'), 'Page.js', 'javascript');
    expect(xss(r)).toEqual([[14, 16]]);
    expect(r.taint.sources.some(s => s.type === 'dom_input')).toBe(true);
  });

  it('still drops a constant href and a sanitised __html', async () => {
    const r = await analyze(page('<div><Button href={home}>Home</Button><p dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} /></div>'), 'Page.js', 'javascript');
    expect(xss(r)).toEqual([]);
    expect(r.taint.sinks.filter(s => s.type === 'xss').map(s => s.line)).toEqual([]);
  });

  it('a long template page: a reactstrap Button href and an unquoted alt in __html', async () => {
    const file = fileURLToPath(new URL('../fixtures/react-page/ProfilePage.js', import.meta.url));
    const r = await analyze(readFileSync(file, 'utf8'), file, 'javascript');
    // setLink(t) from res.data.link (98) → href={link} (373); setNote(response.data.note) (123) →
    // alt=${clean(note)} in the __html template (657): clean() escapes < > & " ' but not a space.
    expect(xss(r).sort((a, b) => a[1] - b[1])).toEqual([[98, 373], [123, 657]]);
    expect(r.taint.sources.some(s => s.type === 'dom_input')).toBe(true);
  });
});
