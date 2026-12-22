/**
 * Front-end shapes the response is followed through, and the sinks and
 * escapes that decide whether it is reported. One Express backend serves
 * every case: `/api/user` echoes request input, `/api/static` does not.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer } from '../../../src/analyzer.js';
import { crossService, lines, runProject, xssLines } from './helpers.js';

const server = lines(
  "const express = require('express');",
  'const app = express();',
  "app.get('/api/user', (req, res) => res.json({ name: req.query.name, bio: req.query.bio, id: 7 }));",
  "app.get('/api/static', (req, res) => res.json({ name: 'fixed', bio: '<i>none</i>' }));",
  'module.exports = app;',
);

async function sinks(files: Record<string, string>): Promise<string[]> {
  const p = await runProject({ 'server/app.js': server, ...files });
  return crossService(p).map(s => s.replace(/^server\/app\.js:3 -> /, ''));
}

beforeAll(async () => {
  await initAnalyzer();
});

describe('following the response', () => {
  it('through a module function that returns it, to a caller in a file with no HTTP call', async () => {
    expect(await sinks({
      'web/api.js': lines(
        'export async function getUser(name) {',
        "  const r = await fetch('/api/user?name=' + name);",
        '  return r.json();',
        '}',
      ),
      'web/view.js': lines(
        "import { getUser } from './api';",
        "getUser('x').then(u => {",
        "  document.getElementById('n').innerHTML = u.name;",
        "  document.getElementById('i').innerHTML = u.id;",
        '});',
      ),
    })).toEqual(['web/view.js:3']);
  });

  it('through jQuery getJSON callbacks', async () => {
    expect(await sinks({
      'web/jq.js': lines(
        "$.getJSON('/api/user', u => {",
        "  $('#bio').html(u.bio);",
        '});',
      ),
    })).toEqual(['web/jq.js:2']);
  });

  it('through a React state setter passed to then()', async () => {
    expect(await sinks({
      'web/User.jsx': lines(
        "import { useEffect, useState } from 'react';",
        'export function User() {',
        '  const [user, setUser] = useState(null);',
        "  useEffect(() => { fetch('/api/user').then(res => res.json()).then(setUser); }, []);",
        '  if (!user) return null;',
        '  return <div><h1>{user.name}</h1><p dangerouslySetInnerHTML={{ __html: user.bio }} /></div>;',
        '}',
      ),
    })).toEqual(['web/User.jsx:6']);
  });

  it('through `await (await fetch(u)).json()`, which the grammar reads as a call of `await`', async () => {
    expect(await sinks({
      'web/w.js': lines(
        'async function w() {',
        "  const u = await (await fetch('/api/user')).json();",
        "  document.getElementById('b').innerHTML = u.bio;",
        '}',
      ),
    })).toEqual(['web/w.js:3']);
  });

  it('into insertAdjacentHTML and document.write', async () => {
    expect(await sinks({
      'web/a.js': lines(
        'async function a() {',
        "  const res = await fetch('/api/user');",
        '  const u = await res.json();',
        "  document.body.insertAdjacentHTML('beforeend', `<p>${u.bio}</p>`);",
        '  document.write(u.name);',
        '}',
      ),
    })).toEqual(['web/a.js:4', 'web/a.js:5']);
  });
});

describe('what stays clean', () => {
  it('a route that returns only constants, a path no route has, a field the handler sets itself', async () => {
    const files = {
      'web/b.js': lines(
        'async function b() {',
        "  const s = await (await fetch('/api/static')).json();",
        "  document.getElementById('s').innerHTML = s.bio;",
        "  const m = await (await fetch('/api/missing')).json();",
        "  document.getElementById('m').innerHTML = m.name;",
        "  const u = await (await fetch('/api/user')).json();",
        "  document.getElementById('i').innerHTML = `<b>${u.id}</b>`;",
        '}',
      ),
    };
    expect(await sinks(files)).toEqual([]);
    // The constant route (3) and the handler's own field (7) are decided clean by
    // their route. `/api/missing` (5) is a path no backend route serves: data from
    // an unknown remote stays untrusted, so the per-file response-data flow is kept.
    const p = await runProject({ 'server/app.js': server, ...files });
    expect(xssLines(p, 'web/b.js')).toEqual([5]);
  });

  it('text sinks, sanitisers, and a sink fed by a constant', async () => {
    expect(await sinks({
      'web/c.js': lines(
        "import DOMPurify from 'dompurify';",
        'async function c() {',
        "  const u = await (await fetch('/api/user')).json();",
        "  document.getElementById('t').textContent = u.name;",
        "  document.getElementById('p').innerHTML = DOMPurify.sanitize(u.bio);",
        "  document.getElementById('k').innerHTML = '<b>' + 'static' + '</b>';",
        "  document.getElementById('e').innerHTML = encodeURIComponent(u.name);",
        '}',
      ),
    })).toEqual([]);
  });
});

describe('project escape functions', () => {
  const page = (body: string): string => lines(
    '<!DOCTYPE html>',
    '<html><body><div id="out"></div>',
    '<script>',
    '  function esc(s) {',
    "    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');",
    '  }',
    '  function attr(s) {',
    "    return String(s).replace(/[&<>\"']/g, c => '&#' + c.charCodeAt(0) + ';');",
    '  }',
    "  fetch('/api/user').then(res => res.json()).then(u => {",
    `    ${body}`,
    '  });',
    '</script>',
    '</body></html>',
  );

  it('an escape for & < > is enough between tags', async () => {
    expect(await sinks({ 'static/a.html': page("document.getElementById('out').innerHTML = `<p>${esc(u.name)}</p>`;") })).toEqual([]);
  });

  it('it is not enough inside a double-quoted attribute', async () => {
    expect(await sinks({ 'static/b.html': page("document.getElementById('out').innerHTML = '<img alt=\"' + esc(u.name) + '\">';") }))
      .toEqual(['static/b.html:11']);
  });

  it('an escape that also covers quotes is enough there', async () => {
    expect(await sinks({ 'static/c.html': page("document.getElementById('out').innerHTML = `<img alt=\"${attr(u.name)}\">`;") })).toEqual([]);
  });

  it('no escape stops a javascript: URL in href, unless the markup fixes the path', async () => {
    expect(await sinks({ 'static/d.html': page("document.getElementById('out').innerHTML = `<a href=\"${attr(u.bio)}\">x</a>`;") }))
      .toEqual(['static/d.html:11']);
    expect(await sinks({ 'static/e.html': page("document.getElementById('out').innerHTML = `<a href=\"/people/${attr(u.bio)}\">x</a>`;") }))
      .toEqual([]);
  });

  it('an escape of the whole markup covers everything in it', async () => {
    expect(await sinks({ 'static/f.html': page("document.getElementById('out').innerHTML = esc(`<a title=\"${u.name}\">x</a>`);") }))
      .toEqual([]);
  });
});
