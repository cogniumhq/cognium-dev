/**
 * Route path matching, HTML contexts, and which escapes cover which context.
 */
import { describe, it, expect } from 'vitest';
import { clientUrl, DYNAMIC, matchRoutes, OWN, routeSegments } from '../../../src/analysis/cross-service/paths.js';
import { contextAfter, escapeFromBody, knownEscape, pinsScheme, safeIn } from '../../../src/analysis/cross-service/html-context.js';
import type { BackendRoute } from '../../../src/analysis/cross-service/types.js';
import { jsHelperHtmlEscape } from '../../../src/analysis/js-html-escape-helper.js';

const route = (method: string | null, path: string): BackendRoute => ({
  methods: method ? new Set([method]) : null, segments: routeSegments(path), file: 'b', line: 1, handler: path,
  response: null, responseLine: 1,
});

describe('paths', () => {
  const handlers = (m: { routes: BackendRoute[] }): string[] => m.routes.map(r => r.handler);

  it('maps every parameter spelling to one segment', () => {
    expect(routeSegments('/items/{id}')).toEqual(['items', '{}']);
    expect(routeSegments('/items/:id/')).toEqual(['items', '{}']);
    expect(routeSegments('/items/<int:id>')).toEqual(['items', '{}']);
    expect(routeSegments('/items/{id:[0-9]+}')).toEqual(['items', '{}']);
    expect(clientUrl(`/items/${DYNAMIC}?x=1`)).toEqual({ segments: ['items', '{}'], base: 'path' });
  });

  it('drops the host and query of an absolute URL, and tells the page\'s server from another host', () => {
    expect(clientUrl('http://localhost:8080/api/pages')).toEqual({ segments: ['api', 'pages'], base: 'path' });
    expect(clientUrl('http://127.0.0.1:5000/api/pages?x=1')).toEqual({ segments: ['api', 'pages'], base: 'path' });
    // `location.protocol + '//' + location.host`: the page's own origin, read as empty.
    expect(clientUrl('///api/pages')).toEqual({ segments: ['api', 'pages'], base: 'path' });
    expect(clientUrl('https://registry.example.com/api/pages')).toEqual({ segments: ['api', 'pages'], base: 'host' });
    expect(clientUrl('//cdn.example.com/api/pages')).toEqual({ segments: ['api', 'pages'], base: 'host' });
    expect(clientUrl(`${OWN}/auth/invite`)).toEqual({ segments: ['auth', 'invite'], base: 'own' });
    expect(clientUrl(OWN)).toBeNull();
    expect(clientUrl('mailto:x@y')).toBeNull();
  });

  it('matches no route for a URL whose base is unknown', () => {
    expect(clientUrl(`${DYNAMIC}/auth/invite`)).toBeNull();
    expect(clientUrl(DYNAMIC)).toBeNull();
  });

  it('matches method and path; a literal segment beats a parameter', () => {
    const routes = [route('GET', '/api/items/{id}'), route('GET', '/api/items/info'), route('POST', '/api/items')];
    expect(handlers(matchRoutes('GET', clientUrl('/api/items/info')!, routes, []))).toEqual(['/api/items/info']);
    expect(handlers(matchRoutes('GET', clientUrl(`/api/items/${DYNAMIC}`)!, routes, []))).toEqual(['/api/items/{id}']);
    expect(matchRoutes('GET', clientUrl('/api/items')!, routes, []).routes).toEqual([]);
    expect(handlers(matchRoutes('POST', clientUrl('/api/items/')!, routes, []))).toEqual(['/api/items']);
    expect(matchRoutes('GET', clientUrl('/api/items/info')!, routes, []).strength).toBe('exact');
  });

  it('matches a URL on the project\'s own base against the end of a route, as a tail match', () => {
    const routes = [route('GET', '/api/auth/invite/message'), route(null, '/other')];
    const m = matchRoutes('GET', clientUrl(`${OWN}/auth/invite/message`)!, routes, []);
    expect(m.routes.length).toBe(1);
    expect(m.strength).toBe('tail');
    expect(matchRoutes('GET', clientUrl(`${OWN}/auth/banner`)!, routes, []).routes).toEqual([]);
    // A known absolute path must match the whole route.
    expect(matchRoutes('GET', clientUrl('/auth/invite/message')!, routes, []).routes).toEqual([]);
    expect(matchRoutes('GET', clientUrl('/auth/invite/message')!, [route('GET', '/auth/invite/message')], ['api']).routes.length).toBe(1);
  });

  it('rates another host and a dynamic segment standing for a literal one as weak', () => {
    const routes = [route('GET', '/api/status'), route('GET', '/api/search'), route('GET', '/api/report/{id}')];
    const dyn = matchRoutes('GET', clientUrl(`/api/${DYNAMIC}`)!, routes, []);
    expect(handlers(dyn).sort()).toEqual(['/api/search', '/api/status']);
    expect(dyn.strength).toBe('weak');
    expect(matchRoutes('GET', clientUrl('https://registry.example.com/api/status')!, routes, []).strength).toBe('weak');
    expect(matchRoutes('GET', clientUrl('/api/report/7')!, routes, []).strength).toBe('exact');
  });
});

describe('HTML contexts', () => {
  it('tells text, quoted and unquoted attributes, tags and raw text apart', () => {
    expect(contextAfter('<li>')).toEqual({ kind: 'text' });
    expect(contextAfter('<img alt="')).toEqual({ kind: 'attr', name: 'alt', quote: '"', valuePrefix: '' });
    expect(contextAfter("<a href='/items/")).toEqual({ kind: 'attr', name: 'href', quote: "'", valuePrefix: '/items/' });
    expect(contextAfter('<td class=')).toEqual({ kind: 'attr', name: 'class', quote: '', valuePrefix: '' });
    expect(contextAfter('<div ')).toEqual({ kind: 'tag' });
    expect(contextAfter('<script>var x = "')).toEqual({ kind: 'raw', tag: 'script' });
    expect(contextAfter('<script>x</script><p>')).toEqual({ kind: 'text' });
    expect(contextAfter('<!-- ')).toEqual({ kind: 'comment' });
    expect(contextAfter('<img alt="a" src="x"><b>')).toEqual({ kind: 'text' });
  });

  it('reads which characters a project escape function replaces', () => {
    const partial = escapeFromBody('escapeHtml', "return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');");
    expect([...(partial?.chars ?? [])].sort()).toEqual(['&', '<', '>']);
    const mapped = escapeFromBody('esc', "return s.replace(/[&<>\"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '\"': '&quot;', \"'\": '&#39;' })[c]);");
    expect([...(mapped?.chars ?? [])].sort()).toEqual(['"', '&', "'", '<', '>']);
    const dom = escapeFromBody('esc', 'const d = document.createElement("div"); d.textContent = s; return d.innerHTML;');
    expect([...(dom?.chars ?? [])].sort()).toEqual(['&', '<', '>']);
    expect(escapeFromBody('format', 'return s.trim();')).toBeUndefined();
    // Only a call that replaces every occurrence covers a character.
    expect(escapeFromBody('once', "return s.replace(/[<>]/, '');")).toBeUndefined();
    expect(escapeFromBody('first', "return s.replace('<', '&lt;');")).toBeUndefined();
    expect([...(escapeFromBody('all', "return s.replaceAll('<', '&lt;').replaceAll('>', '&gt;');")?.chars ?? [])].sort()).toEqual(['<', '>']);
  });

  it('an escape counts only in the contexts it covers', () => {
    const partial = escapeFromBody('escapeHtml', ".replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')")!;
    const full = escapeFromBody('escapeAttr', ".replace(/[&<>\"']/g, x)")!;
    expect(safeIn({ kind: 'text' }, partial)).toBe(true);
    expect(safeIn(contextAfter('<img alt="'), partial)).toBe(false);
    expect(safeIn(contextAfter('<img alt="'), full)).toBe(true);
    expect(safeIn(contextAfter("<img alt='"), knownEscape('encodeURIComponent'))).toBe(false);
    // No HTML escape stops javascript: in a URL attribute ...
    expect(safeIn(contextAfter('<a href="'), full)).toBe(false);
    // ... unless a fixed prefix pins the scheme: in the markup, or set by the backend.
    expect(safeIn(contextAfter('<a href="/items/'), full)).toBe(true);
    expect(safeIn(contextAfter('<img src="'), full, '/uploads/')).toBe(true);
    expect(safeIn(contextAfter('<img src="'), partial, '/uploads/')).toBe(false);
    expect(safeIn(contextAfter('<a href="'), knownEscape('encodeURIComponent'))).toBe(true);
    // Event handlers and script content are never made safe by HTML escaping.
    expect(safeIn(contextAfter('<button onclick="go(\''), full)).toBe(false);
    expect(safeIn(contextAfter('<script>let x = "'), full)).toBe(false);
    expect(safeIn({ kind: 'text' }, undefined)).toBe(false);
    expect(safeIn(contextAfter('<a href="'), knownEscape('DOMPurify.sanitize'))).toBe(true);
  });

  it('a project helper meets the per-file bar: < and > in content, all of < > " \' in an attribute', () => {
    const ltOnly = escapeFromBody('lt', ".replace(/&/g,'&amp;').replace(/</g,'&lt;')")!;
    const noApos = escapeFromBody('dq', ".replace(/[&<>\"]/g, x)")!;
    expect(safeIn({ kind: 'text' }, ltOnly)).toBe(false);
    expect(safeIn(contextAfter('<img alt="'), noApos)).toBe(false);
    // A library call is judged by what it is, not held to that bar.
    expect(safeIn(contextAfter('<img alt="'), knownEscape('encodeURIComponent'))).toBe(true);
  });

  it('an unquoted attribute needs whitespace, `=` and `` ` `` escaped, not only `< > & " \'`', () => {
    const entities = escapeFromBody('encodeEntities', ".replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/\"/g,'&quot;').replace(/'/g,'&#39;')")!;
    // A negated class is read from the compiled pattern: it covers quotes and whitespace.
    const encodeAll = escapeFromBody('encodeAll', ".replace(/[^\\w.-]/g, c => '&#' + c.charCodeAt(0) + ';')")!;
    expect([...encodeAll.chars].sort()).toEqual(expect.arrayContaining(['"', "'", '<', '>', ' ', '\t', '\n', '=', '`']));
    expect(encodeAll.urlSafe).toBe(false);
    expect(safeIn(contextAfter('<img src="/p.png" alt='), entities)).toBe(false);
    expect(safeIn(contextAfter('<img src="/p.png" alt="'), entities)).toBe(true);
    expect(safeIn(contextAfter('<img src="/p.png" alt='), encodeAll)).toBe(true);
    expect(safeIn(contextAfter('<img src="/p.png" alt='), knownEscape('encodeURIComponent'))).toBe(true);
    expect(safeIn(contextAfter('<img src="/p.png" alt='), knownEscape('_.escape'))).toBe(false);
  });

  it('pins a scheme only with a leading path, query, fragment or web scheme', () => {
    expect(pinsScheme('/uploads/')).toBe(true);
    expect(pinsScheme('https://cdn.example.com/')).toBe(true);
    expect(pinsScheme('images/')).toBe(true);
    expect(pinsScheme('')).toBe(false);
    expect(pinsScheme('java')).toBe(false);
    expect(pinsScheme(`${DYNAMIC}/x`)).toBe(false);
  });
});

describe('one escape bar for the per-file check and the route analysis', () => {
  /** Where the route analysis holds a project helper safe, in the terms of the per-file verdict. */
  const routeVerdict = (body: string): string => {
    const esc = escapeFromBody('h', body);
    // A helper whose replace calls cover nothing is no escape: the value is followed through it unescaped.
    if (!esc) return /\.replace(?:All)?\s*\(/.test(body) && !/DOMPurify/.test(body) ? 'none' : 'unknown';
    if (safeIn(contextAfter('<img src="/p.png" alt='), esc)) return 'unquoted';
    if (safeIn(contextAfter('<img alt="'), esc)) return 'attribute';
    if (safeIn({ kind: 'text' }, esc)) return 'content';
    return 'none';
  };
  const bodies = [
    // A negated class matches everything but `<`: it does not cover `<`.
    "return String(s).replace(/[^<]/g, '');",
    "return String(s).replace(/[^<>]/g, '');",
    "return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');",
    "return String(s).replace(/[&<>\"']/g, c => '&#' + c.charCodeAt(0) + ';');",
    "return String(s).replace(/[^\\w.-]/g, c => '&#' + c.charCodeAt(0) + ';');",
    "return String(s).replaceAll('<', '&lt;');",
    "return String(s).replace(/<script>/gi, '');",
    'const d = document.createElement("div"); d.textContent = s; return d.innerHTML;',
    'return DOMPurify.sanitize(s);',
    'return s.trim();',
  ];

  it('reads a regex by testing it, not its text', () => {
    expect(escapeFromBody('h', "return s.replace(/[^<]/g, '');")?.chars.has('<')).toBe(false);
    expect(escapeFromBody('h', "return s.replace(/[\\x3c]/g, '&lt;');")?.chars.has('<')).toBe(true);
  });

  it('judges every helper as the per-file check does', () => {
    for (const body of bodies) {
      const code = `function h(s) {\n  ${body}\n}`;
      expect([body, routeVerdict(body)]).toEqual([body, jsHelperHtmlEscape(code, 'h')]);
    }
  });

  it('never credits a project helper for a URL attribute, whatever it replaces', () => {
    const all = escapeFromBody('h', "return String(s).replace(/[^\\w]/g, c => '&#' + c.charCodeAt(0) + ';');")!;
    expect(all.urlSafe).toBe(false);
    expect(safeIn(contextAfter('<a href="'), all)).toBe(false);
    expect(safeIn(contextAfter('<a href="/items/'), all)).toBe(true);
  });
});
