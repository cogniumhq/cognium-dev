/**
 * Same-file HTML escape helpers and page-URL sources (JS/TS).
 *
 * A helper written in the file (`clean(s)`) cleans XSS only if it escapes the
 * characters that matter where its result goes: `<` and `>` in element
 * content, also `"` and `'` inside an attribute value. One that only strips
 * `<script>` cleans neither. `document.URL` and `location.toString()` are the
 * page URL, like `location.href`.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';
import {
  jsCallInHtmlAttribute,
  jsHelperCleansHtmlAt,
  jsHelperHtmlEscape,
  jsMapCallbackHtmlEscapesCollection,
} from '../../src/analysis/js-html-escape-helper.js';

type Flow = { source_line: number; sink_line: number; sink_type: string };
const xssSinks = (r: { taint: { flows?: Flow[] } }): number[] =>
  [...new Set((r.taint.flows ?? []).filter((f) => f.sink_type === 'xss').map((f) => f.sink_line))].sort((a, b) => a - b);

describe('jsHelperHtmlEscape', () => {
  it('judges a helper from its replace calls', () => {
    const code = [
      "function stripScript(s) { return s.replace(/<script>/gi, ''); }",
      "function escapeText(s) { return s.replace(/</g, '&lt;').replace(/>/g, '&gt;'); }",
      "function escapeAttr(s) { return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/\"/g, '&quot;').replace(/'/g, '&#39;'); }",
      "const esc = (s) => String(s).replace(/[<>\"']/g, '');",
      "function once(s) { return s.replace(/[<>\"']/, ''); }",
      "function all(s) { return s.replaceAll('<', '').replaceAll('>', '').replaceAll('\"', '').replaceAll(\"'\", ''); }",
      'function lib(s) { return DOMPurify.sanitize(s); }',
      'function trim(s) { return s.trim(); }',
    ].join('\n');
    expect(jsHelperHtmlEscape(code, 'stripScript')).toBe('none');
    expect(jsHelperHtmlEscape(code, 'escapeText')).toBe('content');
    expect(jsHelperHtmlEscape(code, 'escapeAttr')).toBe('attribute');
    expect(jsHelperHtmlEscape(code, 'esc')).toBe('attribute');
    expect(jsHelperHtmlEscape(code, 'once')).toBe('none');
    expect(jsHelperHtmlEscape(code, 'all')).toBe('attribute');
    expect(jsHelperHtmlEscape(code, 'lib')).toBe('unknown');
    expect(jsHelperHtmlEscape(code, 'trim')).toBe('unknown');
    expect(jsHelperHtmlEscape(code, 'missing')).toBe('unknown');
  });

  it('recognises map callbacks that html-escape each element (#1636)', () => {
    const code = [
      'function escapeHtml(s) {',
      "  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/\"/g, '&quot;').replace(/'/g, '&#39;');",
      '}',
    ].join('\n');
    const safe =
      "  res.send('<ul>' + names.map((n) => '<li>' + escapeHtml(n) + '</li>').join('') + '</ul>');";
    const bad = "  res.send('<ul>' + names.map((n) => '<li>' + n + '</li>').join('') + '</ul>');";
    expect(jsMapCallbackHtmlEscapesCollection(code, safe, 'names')).toBe(true);
    expect(jsMapCallbackHtmlEscapesCollection(code, bad, 'names')).toBe(false);
  });

  it('tells an attribute value from element content', () => {
    expect(jsCallInHtmlAttribute('el.innerHTML = `<img src="/a.png" alt=${')).toBe(true);
    expect(jsCallInHtmlAttribute(`html = '<a title="' + `)).toBe(true);
    expect(jsCallInHtmlAttribute('res.write("<p>" + ')).toBe(false);
    expect(jsCallInHtmlAttribute('el.innerHTML = ')).toBe(false);
    expect(jsCallInHtmlAttribute('if (a < b) el.innerHTML = ')).toBe(false);
  });

  it('holds where it is written to the same bar as the route analysis', () => {
    expect(jsHelperCleansHtmlAt('attribute', 'el.innerHTML = `<img alt="${')).toBe(true);
    expect(jsHelperCleansHtmlAt('content', 'el.innerHTML = `<p>${')).toBe(true);
    expect(jsHelperCleansHtmlAt('content', 'el.innerHTML = `<img alt="${')).toBe(false);
    // No HTML escape stops a `javascript:` URL, unless a fixed path comes first.
    expect(jsHelperCleansHtmlAt('attribute', 'el.innerHTML = `<a href="${')).toBe(false);
    expect(jsHelperCleansHtmlAt('attribute', 'el.innerHTML = `<a href="/people/${')).toBe(true);
    // An event handler, an unquoted value (a space ends it) and script content.
    expect(jsHelperCleansHtmlAt('attribute', `el.innerHTML = '<button onclick="go(\'' + `)).toBe(false);
    expect(jsHelperCleansHtmlAt('attribute', 'el.innerHTML = `<img alt=${')).toBe(false);
    expect(jsHelperCleansHtmlAt('content', 'el.innerHTML = `<script>var n = "${')).toBe(false);
    expect(jsHelperCleansHtmlAt('unknown', 'el.innerHTML = `<a href="${')).toBe(true);
    expect(jsHelperCleansHtmlAt('none', 'el.innerHTML = `<p>${')).toBe(false);
  });
});

describe('custom sanitiser in an HTML attribute', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('a `<script>` strip does not clean an attribute or element content', async () => {
    const code = [
      'function clean(s) {',
      "  return s.replace(/<script>/gi, '');",
      '}',
      'export function Avatar() {',
      "  const name = new URLSearchParams(window.location.search).get('name');",
      "  const el = document.getElementById('avatar');",
      '  el.innerHTML = `<img src="/a.png" alt=${clean(name)} />`;',
      '  return <div dangerouslySetInnerHTML={{ __html: `<img src="/a.png" alt=${clean(name)} />` }} />;',
      '}',
      'export function Body() {',
      "  const text = new URLSearchParams(window.location.search).get('text');",
      "  document.getElementById('body').innerHTML = clean(text);",
      '}',
    ].join('\n');
    expect(xssSinks(await analyze(code, 'avatar.jsx', 'javascript'))).toEqual([7, 8, 12]);
  });

  it('a `<`/`>` escape cleans element content but not an attribute value', async () => {
    const code = [
      "function escapeText(s) { return s.replace(/</g, '&lt;').replace(/>/g, '&gt;'); }",
      'export function Card() {',
      "  const title = new URLSearchParams(window.location.search).get('t');",
      "  const el = document.getElementById('card');",
      '  el.innerHTML = `<h2>${escapeText(title)}</h2>`;',
      '  el.innerHTML = `<img alt="${escapeText(title)}" src="/c.png">`;',
      '}',
    ].join('\n');
    expect(xssSinks(await analyze(code, 'card.js', 'javascript'))).toEqual([6]);
  });

  it('no flow: helpers that escape all four characters, or a library sanitiser', async () => {
    const code = [
      "import DOMPurify from 'dompurify';",
      'function escapeAttr(s) {',
      "  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/\"/g, '&quot;').replace(/'/g, '&#39;');",
      '}',
      "const sanitize = (s) => String(s).replace(/[<>\"']/g, '');",
      'export function Avatar() {',
      "  const name = new URLSearchParams(window.location.search).get('name');",
      "  const el = document.getElementById('avatar');",
      '  el.innerHTML = `<img src="/a.png" alt="${escapeAttr(name)}" />`;',
      '  el.innerHTML = `<img src="/a.png" alt="${sanitize(name)}" />`;',
      '  return <div dangerouslySetInnerHTML={{ __html: `<img alt="${DOMPurify.sanitize(name)}" />` }} />;',
      '}',
    ].join('\n');
    expect(xssSinks(await analyze(code, 'safe-avatar.jsx', 'javascript'))).toEqual([]);
  });

  it('an attribute escape does not clean a link URL unless a fixed path comes first', async () => {
    const code = [
      "function escapeAttr(s) { return s.replace(/[&<>\"']/g, (c) => '&#' + c.charCodeAt(0) + ';'); }",
      'export function Link() {',
      "  const to = new URLSearchParams(window.location.search).get('to');",
      "  const el = document.getElementById('link');",
      '  el.innerHTML = `<a href="${escapeAttr(to)}">go</a>`;',
      '  el.innerHTML = `<a href="/people/${escapeAttr(to)}">go</a>`;',
      '}',
    ].join('\n');
    expect(xssSinks(await analyze(code, 'link.js', 'javascript'))).toEqual([5]);
  });
});

describe('page URL sources', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('document.URL and location.toString(), assigned or inline', async () => {
    const code = [
      'const u = document.URL;',
      "document.getElementById('a').innerHTML = u;",
      'const w = location.toString();',
      "document.getElementById('b').innerHTML = w;",
      "document.getElementById('c').innerHTML = document.URL;",
      'document.write(window.location.toString());',
    ].join('\n');
    expect(xssSinks(await analyze(code, 'page.js', 'javascript'))).toEqual([2, 4, 5, 6]);
  });

  it('no flow: a constant, or the URL encoded', async () => {
    const code = [
      "const home = 'https://example.com/';",
      "document.getElementById('a').innerHTML = home;",
      "document.getElementById('b').innerHTML = encodeURIComponent(location.toString());",
    ].join('\n');
    expect(xssSinks(await analyze(code, 'page-safe.js', 'javascript'))).toEqual([]);
  });
});
