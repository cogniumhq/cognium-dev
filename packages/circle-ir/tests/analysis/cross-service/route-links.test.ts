/**
 * Which front-end calls are linked to a project route, how sure the link is,
 * and when it decides the call's per-file flows. One Express backend serves
 * the cases: `/api/user` and `/api/search` return request input,
 * `/api/status` and `/api/plain` do not.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer } from '../../../src/analyzer.js';
import { crossService, crossServiceWithConfidence, lines, runProject, xssLines } from './helpers.js';

const server = lines(
  "const express = require('express');",
  'const app = express();',
  "app.get('/api/status', (req, res) => res.json({ message: 'ok' }));",
  "app.get('/api/search', (req, res) => res.json({ results: req.query.q }));",
  "app.get('/api/user', (req, res) => res.json({ name: req.query.name, bio: req.query.bio }));",
  "app.get('/api/plain', (req, res) => res.json({ name: 'fixed', bio: 'none' }));",
  'module.exports = app;',
);

beforeAll(async () => {
  await initAnalyzer();
});

describe('a call is linked only to a server the code shows is the project\'s own', () => {
  it('a base read from a page global matches no route, and the per-file flow stays', async () => {
    const p = await runProject({
      'server/app.js': server,
      'web/status.js': lines(
        'export async function show(el) {',
        '  const base = window.STATUS_API;',
        '  const r = await fetch(`${base}/status`);',
        '  el.innerHTML = (await r.json()).message;',
        '}',
      ),
    });
    expect(crossService(p)).toEqual([]);
    expect(xssLines(p, 'web/status.js')).toEqual([4]);
  });

  it('a base the caller passes in is not linked to a project route that reflects input', async () => {
    const p = await runProject({
      'server/app.js': server,
      'web/find.js': lines(
        'export async function find(el, remote) {',
        '  const r = await fetch(`${remote}/search`);',
        '  el.innerHTML = (await r.json()).results;',
        '}',
      ),
    });
    expect(crossService(p)).toEqual([]);
    expect(xssLines(p, 'web/find.js')).toEqual([3]);
  });

  it('a URL to another host is a weak link: reported only with includeSpeculative, never deciding the per-file flow', async () => {
    const files = {
      'server/app.js': server,
      'web/remote.js': lines(
        'export async function remote(el) {',
        "  const r = await fetch('https://catalog.example.com/api/search?q=x');",
        '  el.innerHTML = (await r.json()).results;',
        '}',
      ),
    };
    const p = await runProject(files);
    expect(crossService(p)).toEqual([]);
    expect(xssLines(p, 'web/remote.js')).toEqual([3]);
    const s = await runProject(files, { includeSpeculative: true });
    expect(crossServiceWithConfidence(s)).toEqual(['server/app.js:4 -> web/remote.js:3 @0.4']);
    const flows = s.files.find(f => f.file === 'web/remote.js')?.analysis.taint.flows ?? [];
    expect(flows.some(f => f.sink_line === 3 && f.source_file === undefined)).toBe(true);
  });

  it('a dynamic segment standing for a literal one is a weak link', async () => {
    const files = {
      'server/app.js': server,
      'web/pick.js': lines(
        'export async function pick(el, which) {',
        "  const r = await fetch('/api/' + which);",
        '  el.innerHTML = (await r.json()).name;',
        '}',
      ),
    };
    const p = await runProject(files);
    expect(crossService(p)).toEqual([]);
    expect(xssLines(p, 'web/pick.js')).toEqual([3]);
    const s = await runProject(files, { includeSpeculative: true });
    expect(crossServiceWithConfidence(s)).toEqual(['server/app.js:5 -> web/pick.js:3 @0.4']);
    const flows = s.files.find(f => f.file === 'web/pick.js')?.analysis.taint.flows ?? [];
    expect(flows.some(f => f.sink_line === 3 && f.source_file === undefined)).toBe(true);
  });

  it('a relative URL and one on the page\'s own origin are exact: confidence 0.8, and they decide the per-file flow', async () => {
    const p = await runProject({
      'server/app.js': server,
      'web/own.js': lines(
        'export async function own(a, b, c) {',
        "  const u = await (await fetch('/api/user')).json();",
        '  a.innerHTML = u.bio;',
        "  const o = await (await fetch(location.origin + '/api/user')).json();",
        '  b.innerHTML = o.name;',
        '  const k = await (await fetch(`${window.location.protocol}//${window.location.host}/api/plain`)).json();',
        '  c.innerHTML = k.bio;',
        '}',
      ),
    });
    expect(crossServiceWithConfidence(p)).toEqual([
      'server/app.js:5 -> web/own.js:3 @0.8',
      'server/app.js:5 -> web/own.js:5 @0.8',
    ]);
    // The constant route decides its call clean; the other two are replaced by the paths.
    expect(xssLines(p, 'web/own.js')).toEqual([3, 5]);
    const flows = p.files.find(f => f.file === 'web/own.js')?.analysis.taint.flows ?? [];
    expect(flows.filter(f => f.sink_type === 'xss').every(f => f.source_file === 'server/app.js')).toBe(true);
  });

  it('a loopback host is the development server: an exact link', async () => {
    const p = await runProject({
      'server/app.js': server,
      'web/dev.js': lines(
        'export async function dev(el) {',
        "  const u = await (await fetch('http://localhost:3000/api/user')).json();",
        '  el.innerHTML = u.bio;',
        '}',
      ),
    });
    expect(crossServiceWithConfidence(p)).toEqual(['server/app.js:5 -> web/dev.js:3 @0.8']);
  });

  it('the page\'s own path is the project\'s base: a tail link at 0.6 that keeps the per-file flow', async () => {
    const p = await runProject({
      'server/app.js': server,
      'web/page.js': lines(
        "const BASE = window.location.pathname.replace(/\\/[^/]*$/, '');",
        'export async function page(a, b) {',
        "  const u = await (await fetch(BASE + '/api/user')).json();",
        '  a.innerHTML = u.bio;',
        "  const k = await (await fetch(`${BASE}/api/plain`)).json();",
        '  b.innerHTML = k.bio;',
        '}',
      ),
    });
    expect(crossServiceWithConfidence(p)).toEqual(['server/app.js:5 -> web/page.js:4 @0.6']);
    // Neither call decides its per-file flow: the constant route's sink (6) keeps it too.
    const flows = p.files.find(f => f.file === 'web/page.js')?.analysis.taint.flows ?? [];
    expect(flows.some(f => f.sink_line === 4 && f.source_file === undefined)).toBe(true);
    expect(flows.some(f => f.sink_line === 6 && f.source_file === undefined)).toBe(true);
  });

  it('an axios instance whose baseURL is a build setting or relative is the project\'s API; a page global is not', async () => {
    const p = await runProject({
      'server/app.js': server,
      'web/clients.js': lines(
        "import axios from 'axios';",
        'const settings = axios.create({ baseURL: process.env.API_BASE });',
        "const relative = axios.create({ baseURL: '/api' });",
        'const remote = axios.create({ baseURL: window.REMOTE_API });',
        'export async function show(a, b, c, d) {',
        "  const { data: s } = await settings.get('/user');",
        '  a.innerHTML = s.bio;',
        "  const { data: r } = await relative.get('/user');",
        '  b.innerHTML = r.bio;',
        "  const { data: x } = await remote.get('/user');",
        '  c.innerHTML = x.bio;',
        // A build setting in a fetch URL is not shown to be the project's API.
        '  const f = await (await fetch(`${process.env.API_BASE}/user`)).json();',
        '  d.innerHTML = f.bio;',
        '}',
      ),
    });
    expect(crossServiceWithConfidence(p)).toEqual([
      'server/app.js:5 -> web/clients.js:7 @0.6',
      'server/app.js:5 -> web/clients.js:9 @0.8',
    ]);
  });

  it('a URL is read through locals: a query added keeps the path, another assignment loses it', async () => {
    const p = await runProject({
      'server/app.js': server,
      'web/local.js': lines(
        'export async function local(a, b, term, other) {',
        "  let url = '/api/user';",
        "  if (term) url += '?name=' + encodeURIComponent(term);",
        '  const one = await (await fetch(url)).json();',
        '  a.innerHTML = one.bio;',
        "  let next = '/api/user';",
        '  if (other) next = other;',
        '  const two = await (await fetch(next)).json();',
        '  b.innerHTML = two.bio;',
        '}',
      ),
    });
    expect(crossService(p)).toEqual(['server/app.js:5 -> web/local.js:5']);
    // `next` may be any URL: its per-file flow stays.
    expect(xssLines(p, 'web/local.js')).toEqual([5, 9]);
  });

  it('an Angular environment value is the project\'s API: build variants that agree on the path give an exact link, others a tail link', async () => {
    const service = lines(
      "import { Injectable } from '@angular/core';",
      "import { HttpClient } from '@angular/common/http';",
      "import { environment } from '../environments/environment';",
      "@Injectable({ providedIn: 'root' })",
      'export class ProfileService {',
      '  private base = environment.apiUrl;',
      '  constructor(private http: HttpClient) {}',
      '  bio() { return this.http.get<any>(`${this.base}/user`); }',
      '}',
    );
    const component = lines(
      "import { DomSanitizer } from '@angular/platform-browser';",
      "import { ProfileService } from './profile.service';",
      'export class ProfileComponent {',
      "  html: any = '';",
      '  constructor(private profiles: ProfileService, private sanitizer: DomSanitizer) {}',
      '  ngOnInit() {',
      '    this.profiles.bio().subscribe(u => { this.html = this.sanitizer.bypassSecurityTrustHtml(u.bio); });',
      '  }',
      '}',
    );
    const agree = await runProject({
      'server/app.js': server,
      'web/src/environments/environment.ts': "export const environment = { production: false, apiUrl: 'http://localhost:3000/api' };",
      'web/src/environments/environment.prod.ts': "export const environment = { production: true, apiUrl: 'https://shop.example.com/api' };",
      'web/src/app/profile.service.ts': service,
      'web/src/app/profile.component.ts': component,
    });
    expect(crossServiceWithConfidence(agree)).toEqual(['server/app.js:5 -> web/src/app/profile.component.ts:7 @0.8']);
    const differ = await runProject({
      'server/app.js': server,
      'web/src/environments/environment.ts': "export const environment = { production: false, apiUrl: 'http://localhost:3000/api' };",
      'web/src/environments/environment.prod.ts': "export const environment = { production: true, apiUrl: 'https://shop.example.com/gateway/api' };",
      'web/src/app/profile.service.ts': service,
      'web/src/app/profile.component.ts': component,
    });
    expect(crossServiceWithConfidence(differ)).toEqual(['server/app.js:5 -> web/src/app/profile.component.ts:7 @0.6']);
  });
});

describe('a backend call is clean only when it encodes or does not return text', () => {
  it('decoders and path reads carry the request value; escapes and checks do not', async () => {
    const backend = lines(
      "const express = require('express');",
      "const he = require('he');",
      "const validator = require('validator');",
      "const _ = require('lodash');",
      'const app = express();',
      "app.get('/api/a', (req, res) => res.json({ v: he.decode(req.query.v) }));",
      "app.get('/api/b', (req, res) => res.json({ v: validator.unescape(req.query.v) }));",
      "app.get('/api/c', (req, res) => res.json({ v: _.unescape(req.query.v) }));",
      "app.get('/api/d', (req, res) => res.json({ v: _.get(req.query, 'v') }));",
      "app.get('/api/e', (req, res) => res.json({ v: he.encode(req.query.v) }));",
      "app.get('/api/f', (req, res) => res.json({ v: validator.escape(req.query.v) }));",
      "app.get('/api/g', (req, res) => res.json({ v: _.escape(req.query.v) }));",
      "app.get('/api/h', (req, res) => res.json({ v: validator.isEmail(req.query.v) }));",
      'module.exports = app;',
    );
    const client = lines(
      'export async function all(el) {',
      ...['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'].map(k => `  el.${k}.innerHTML = (await (await fetch('/api/${k}')).json()).v;`),
      '}',
    );
    const p = await runProject({ 'server/app.js': backend, 'web/all.js': client });
    expect(crossService(p)).toEqual([
      'server/app.js:6 -> web/all.js:2',
      'server/app.js:7 -> web/all.js:3',
      'server/app.js:8 -> web/all.js:4',
      'server/app.js:9 -> web/all.js:5',
    ]);
  });
});

describe('the response is followed through the page\'s own functions', () => {
  it('a function that writes markup is followed into, not taken for a DOM escape', async () => {
    const p = await runProject({
      'server/app.js': server,
      'static/index.html': lines(
        '<!DOCTYPE html>',
        '<html><body><p id="n"></p><ul id="list"></ul>',
        '<script>',
        '  function row(r) {',
        "    return `<li title=\"${r.bio}\">${r.name}</li>`;",
        '  }',
        // Sets text and writes innerHTML, like a DOM escape's body, but returns nothing.
        '  function render(rows) {',
        "    document.getElementById('n').textContent = rows.length;",
        "    document.getElementById('list').innerHTML = rows.map(r => row(r)).join('');",
        '  }',
        "  fetch('/api/user').then(r => r.json()).then(u => render([u]));",
        '</script>',
        '</body></html>',
      ),
    });
    // The attribute is its own sink, on its line; the text is reported where the markup is written.
    expect(crossService(p)).toEqual(['server/app.js:5 -> static/index.html:5', 'server/app.js:5 -> static/index.html:9']);
  });

  it('callers two modules away from the call are found, one round each', async () => {
    const p = await runProject({
      'server/app.js': server,
      'web/api.js': lines(
        'export function fetchProfile() {',
        "  return fetch('/api/user').then(r => r.json());",
        '}',
      ),
      'web/profile-store.js': lines(
        "import { fetchProfile } from './api';",
        'export function profileOnce() { return fetchProfile(); }',
      ),
      'web/profile-panel.js': lines(
        "import { profileOnce } from './profile-store';",
        'export function panelData() { return profileOnce(); }',
      ),
      'web/profile-view.js': lines(
        "import { panelData } from './profile-panel';",
        'export function mount(el) {',
        '  panelData().then(u => { el.innerHTML = u.bio; });',
        '}',
      ),
    });
    expect(crossService(p)).toEqual(['server/app.js:5 -> web/profile-view.js:3']);
  });
});

describe('a React link component and an unquoted attribute fed by a third-party response', () => {
  const component = lines(
    "import React, { useEffect, useState } from 'react';",
    'import {',
    '  Button,',
    '  Card,',
    '  CardBody,',
    '  Col,',
    '  Container,',
    '  Row,',
    "} from 'reactstrap';",
    "import axios from 'axios';",
    '',
    'function encodeEntities(s) {',
    '  return String(s)',
    "    .replace(/&/g, '&amp;')",
    "    .replace(/</g, '&lt;')",
    "    .replace(/>/g, '&gt;')",
    "    .replace(/\"/g, '&quot;')",
    "    .replace(/'/g, '&#39;');",
    '}',
    '',
    'export default function Release(props) {',
    '  const [link, setLink] = useState([]);',
    "  const [note, setNote] = useState('');",
    "  const icon = '/img/icon.png';",
    '  useEffect(() => {',
    "    axios.get('https://registry.example.com/pkg').then(res => {",
    '      const t = res.data.link;',
    "      if (t.toLowerCase().indexOf('javascript:', 0) === 0) {",
    "        setLink('#');",
    '      } else {',
    '        setLink(t);',
    '      }',
    '    });',
    '  }, []);',
    '  useEffect(() => {',
    '    axios.get(`${props.registry}/pkg/note`).then(response => {',
    '      setNote(response.data.note);',
    '    });',
    '  }, []);',
    '  return (',
    '    <Container><Row><Col><Card><CardBody>',
    '      <Button className="mt-2" color="primary" href={link} id="get">Get</Button>',
    '      <div dangerouslySetInnerHTML={{__html: `',
    '<img src=${icon}',
    ' alt=${encodeEntities(note)} />',
    '`}} />',
    '    </CardBody></Card></Col></Row></Container>',
    '  );',
    '}',
  );
  // Routes whose paths the two calls share: the third-party host and the
  // caller's base are not the project's, so neither decides the calls.
  const backend = lines(
    "const express = require('express');",
    'const app = express();',
    "app.get('/pkg', (req, res) => res.json({ link: '/files/app.zip' }));",
    "app.get('/api/pkg/note', (req, res) => res.json({ note: 'notes' }));",
    'module.exports = app;',
  );

  it('both are reported on their own', async () => {
    const p = await runProject({ 'web/Release.jsx': component });
    expect(xssLines(p, 'web/Release.jsx')).toEqual([42, 43]);
  });

  it('both stay reported in a project whose backend serves the same paths', async () => {
    const p = await runProject({ 'server/app.js': backend, 'web/Release.jsx': component });
    expect(crossService(p)).toEqual([]);
    expect(xssLines(p, 'web/Release.jsx')).toEqual([42, 43]);
  });
});
