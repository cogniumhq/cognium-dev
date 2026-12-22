/**
 * Escape helpers judged by where their result is written, `javascript:`
 * blocklists, and `href` on UI-library link components (JS/TS, CWE-79).
 *
 *   - Escaping through the DOM (`d.textContent = t; return d.innerHTML`)
 *     replaces `& < >` and no quote: it covers element content only, so
 *     `<img alt="${escapeHtml(v)}">` is XSS and `<h5>${escapeHtml(v)}</h5>` is
 *     not.
 *   - An unquoted attribute value ends at whitespace: entity-escaping
 *     `< > & " '` does not keep `x onerror=alert(1)` inside `alt=${encodeEntities(v)}`.
 *   - `t.indexOf('javascript:') === 0`, `startsWith`, `includes` are
 *     blocklists that `" javascript:…"` and `"java\tscript:…"` get past; a
 *     parsed-scheme allowlist, a `^https?://` pattern or a URL sanitiser hold.
 *   - reactstrap / react-bootstrap / MUI / Next.js link components render
 *     `href` on an `<a>`; a component counts only when imported from them.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';
import { jsHelperHtmlEscape, jsTextBeforeCall } from '../../src/analysis/js-html-escape-helper.js';
import { isJavascriptSchemeBlocklist } from '../../src/analysis/jsx-url-attribute-gate.js';
import { DYNAMIC } from '../../src/analysis/cross-service/paths.js';

type Flow = { source_line: number; sink_line: number; sink_type: string };
const xssSinks = (r: { taint: { flows?: Flow[] } }): number[] =>
  [...new Set((r.taint.flows ?? []).filter((f) => f.sink_type === 'xss').map((f) => f.sink_line))].sort((a, b) => a - b);
const lines = (...l: string[]): string => l.join('\n');

const DOM_ESCAPE = [
  'function escapeHtml(t) {',
  "  if (!t) return '';",
  "  const d = document.createElement('div');",
  '  d.textContent = t;',
  '  return d.innerHTML;',
  '}',
];

describe('what a same-file helper escapes', () => {
  it('a DOM text escape covers element content only', () => {
    const code = lines(
      ...DOM_ESCAPE,
      "function viaNode(s) { const p = document.createElement('p'); p.appendChild(document.createTextNode(s)); return p.innerHTML; }",
      "function strip(s) { const d = document.createElement('div'); d.innerHTML = s; return d.textContent; }",
      "function quoted(s) { const d = document.createElement('div'); d.textContent = s; return d.innerHTML.replace(/\"/g, '&quot;').replace(/'/g, '&#39;'); }",
    );
    expect(jsHelperHtmlEscape(code, 'escapeHtml')).toBe('content');
    expect(jsHelperHtmlEscape(code, 'viaNode')).toBe('content');
    // The DOM escapes `< >`; the replace calls add the quotes.
    expect(jsHelperHtmlEscape(code, 'quoted')).toBe('attribute');
    // Parsing markup and reading the text back is not an escape this rule judges.
    expect(jsHelperHtmlEscape(code, 'strip')).toBe('unknown');
  });

  it('an unquoted attribute needs whitespace, `=` and `` ` `` replaced too', () => {
    const code = lines(
      "function encodeEntities(s) { return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/\"/g, '&quot;').replace(/'/g, '&#39;'); }",
      "function encodeAll(s) { return String(s).replace(/[^\\w.-]/g, (c) => '&#' + c.charCodeAt(0) + ';'); }",
      "function spaces(s) { return String(s).replace(/[<>\"' ]/g, ''); }",
    );
    expect(jsHelperHtmlEscape(code, 'encodeEntities')).toBe('attribute');
    expect(jsHelperHtmlEscape(code, 'encodeAll')).toBe('unquoted');
    // A space but not a tab or a newline: still `attribute`.
    expect(jsHelperHtmlEscape(code, 'spaces')).toBe('attribute');
  });

  it('reads a template over several lines back to its backtick', () => {
    const src = [
      'function row(r) {',
      '  return `<li>',
      '    <img class="thumb"',
      "         src=\"${escapeHtml(r.picture || '/static/blank.svg')}\"",
      '         title="${escapeHtml(r.label)}">',
      '    <span>${escapeHtml(r.label)}</span>',
      '  </li>`;',
      '}',
    ];
    const at = (line: number, needle: string): string => jsTextBeforeCall(src, line, src[line - 1]!.indexOf(needle));
    expect(at(4, 'escapeHtml')).toMatch(/<img class="thumb"\n\s+src="$/);
    // The earlier substitution stands in as one placeholder character.
    expect(at(5, 'escapeHtml').replace(DYNAMIC, '#')).toMatch(/src="#"\n\s+title="$/);
    expect(at(6, 'escapeHtml')).toMatch(/<span>$/);
    // Not written into an HTML string: a JSX value or a plain argument.
    const jsx = '  return <a title={escapeHtml(t)} />;';
    expect(jsTextBeforeCall([jsx], 1, jsx.indexOf('escapeHtml'))).toBe('');
    const concat = "  el.innerHTML = '<a title=\"' + escapeHtml(t) + '\">';";
    expect(jsTextBeforeCall([concat], 1, concat.indexOf('escapeHtml'))).toBe("  el.innerHTML = '<a title=\"' + ");
  });
});

describe('DOM text escape: element content, not a quoted attribute', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('flags the attribute; keeps text, textContent and a constant clean', async () => {
    const code = lines(
      ...DOM_ESCAPE, // 1-6
      'export function show() {', // 7
      '  const params = new URLSearchParams(location.search);',
      "  const label = params.get('label');",
      "  document.getElementById('a').innerHTML = `<img src=\"/static/blank.svg\" alt=\"${escapeHtml(label)}\">`;", // 10
      "  document.getElementById('b').innerHTML = `<h5>${escapeHtml(label)}</h5>`;",
      "  document.getElementById('c').textContent = label;",
      "  document.getElementById('d').innerHTML = `<img alt=\"${escapeHtml('fixed')}\">`;",
      '}',
    );
    expect(xssSinks(await analyze(code, 'show.js', 'javascript'))).toEqual([10]);
  });

  it('response data mapped into an attribute is flagged; into element content it is not', async () => {
    const code = lines(
      ...DOM_ESCAPE, // 1-6
      "fetch('https://api.example.com/records')",
      '  .then(r => r.json())',
      '  .then(records => {',
      "    document.getElementById('e').innerHTML = records.map(r => `<img alt=\"${escapeHtml(r.label)}\">`).join('');", // 10
      "    document.getElementById('f').innerHTML = records.map(r => `<p>${escapeHtml(r.label)}</p>`).join('');",
      '  });',
    );
    expect(xssSinks(await analyze(code, 'records.js', 'javascript'))).toEqual([10]);
  });

  it('no flow: helpers that escape quotes inside quoted attributes', async () => {
    const code = lines(
      'function escapeHtml(s) {',
      "  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/\"/g, '&quot;').replace(/'/g, '&#39;');",
      '}',
      "const escapeAttr = (s) => String(s).replace(/[&<>\"']/g, (c) => '&#' + c.charCodeAt(0) + ';');",
      'export function show() {',
      "  const label = new URLSearchParams(location.search).get('label');",
      "  document.getElementById('a').innerHTML = `<img src=\"/static/blank.svg\" alt=\"${escapeHtml(label)}\">`;",
      "  document.getElementById('b').innerHTML = `<img src=\"/static/blank.svg\" alt=\"${escapeAttr(label)}\">`;",
      "  document.getElementById('c').innerHTML = '<span title=\"' + escapeHtml(label) + '\">x</span>';",
      '}',
    );
    expect(xssSinks(await analyze(code, 'quoted.js', 'javascript'))).toEqual([]);
  });

  it('a `& < >` helper named escapeHtml is not credited by name inside an attribute', async () => {
    const code = lines(
      "function escapeHtml(s) { return s.replace(/</g, '&lt;').replace(/>/g, '&gt;'); }",
      'export function tile() {',
      "  const label = new URLSearchParams(window.location.search).get('t');",
      "  document.getElementById('tile').innerHTML = `<img alt=\"${escapeHtml(label)}\" src=\"/static/t.png\">`;",
      "  document.getElementById('tile').innerHTML = `<h2>${escapeHtml(label)}</h2>`;",
      '}',
    );
    expect(xssSinks(await analyze(code, 'tile.js', 'javascript'))).toEqual([4]);
  });
});

describe('entity escaping in an unquoted attribute', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  const component = (helper: string, html: string): string => lines(
    "import React, { useEffect, useState } from 'react';", // 1
    "import axios from 'axios';",
    helper, // 3
    'export default function RecordView({ id }) {',
    "  const [note, setNote] = useState('');",
    "  const [pic, setPic] = useState('');",
    '  useEffect(() => {',
    '    axios.get(`/api/records/${id}`).then(response => {',
    '      setNote(response.data.note);', // 9
    '      setPic(response.data.pic);',
    '    });',
    '  }, [id]);',
    `  return <div dangerouslySetInnerHTML={{ __html: \`${html}\` }} />;`, // 13
    '}',
  );
  const ENTITIES = "function encodeEntities(s) { return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/\"/g, '&quot;').replace(/'/g, '&#39;'); }";

  it('`alt=${encodeEntities(note)}` of axios response data set into state is XSS', async () => {
    const r = await analyze(component(ENTITIES, '<img src="/static/r.png" alt=${encodeEntities(note)} />'), 'RecordView.jsx', 'javascript');
    expect(xssSinks(r)).toEqual([13]);
    const flow = (r.taint.flows ?? []).find((f) => f.sink_type === 'xss');
    expect(flow?.source_line).toBe(9);
  });

  it('an unescaped unquoted `src=${pic}` is XSS', async () => {
    expect(xssSinks(await analyze(component(ENTITIES, '<img src=${pic} alt="${encodeEntities(note)}" />'), 'RecordView.jsx', 'javascript'))).toEqual([13]);
  });

  it('no flow: the value quoted, or a helper that also encodes whitespace and `=`', async () => {
    expect(xssSinks(await analyze(component(ENTITIES, '<img src="/static/r.png" alt="${encodeEntities(note)}" />'), 'RecordView.jsx', 'javascript'))).toEqual([]);
    const encodeAll = "function encodeEntities(s) { return String(s).replace(/[^\\w.-]/g, (c) => '&#' + c.charCodeAt(0) + ';'); }";
    expect(xssSinks(await analyze(component(encodeAll, '<img src="/static/r.png" alt=${encodeEntities(note)} />'), 'RecordView.jsx', 'javascript'))).toEqual([]);
  });
});

describe('a `javascript:` blocklist is not a URL sanitiser', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('tells a text blocklist from an allowlist', () => {
    expect(isJavascriptSchemeBlocklist("if (t.toLowerCase().indexOf('javascript:', 0) === 0) {")).toBe(true);
    expect(isJavascriptSchemeBlocklist("return !u.trim().startsWith('javascript:');")).toBe(true);
    expect(isJavascriptSchemeBlocklist('if (/^\\s*javascript:/i.test(u)) return;')).toBe(true);
    expect(isJavascriptSchemeBlocklist("if (!['http:', 'https:'].includes(new URL(u).protocol)) return;")).toBe(false);
    expect(isJavascriptSchemeBlocklist("if (u.startsWith('javascript:') || !/^https?:\\/\\//.test(u)) return;")).toBe(false);
  });

  it('indexOf / startsWith / includes and a helper made of one: each flow is kept', async () => {
    const code = lines(
      "import React, { useEffect, useState } from 'react';", // 1
      "import axios from 'axios';",
      'function isSafeUrl(u) {',
      "  return !u.trim().toLowerCase().startsWith('javascript:');",
      '}',
      'export function Panel() {', // 6
      "  const [target, setTarget] = useState('#');",
      '  useEffect(() => {',
      "    axios.get('/api/records/1').then(res => {",
      '      const t = res.data.target;', // 10
      "      if (t.toLowerCase().indexOf('javascript:', 0) === 0) {",
      "        setTarget('#');",
      '      } else {',
      '        setTarget(t);',
      '      }',
      '    });',
      '  }, []);',
      '  return <a href={target}>open</a>;', // 18
      '}',
      'export function Starts() {', // 20
      "  const [target, setTarget] = useState('#');",
      '  useEffect(() => {',
      "    axios.get('/api/records/a').then(res => {",
      '      const t = res.data.target;', // 24
      "      setTarget(t.startsWith('javascript:') ? '#' : t);",
      '    });',
      '  }, []);',
      '  return <a href={target}>a</a>;', // 28
      '}',
      'export function Includes() {', // 30
      "  const [target, setTarget] = useState('#');",
      '  useEffect(() => {',
      "    axios.get('/api/records/b').then(res => {",
      '      const t = res.data.target;', // 34
      "      if (!t.includes('javascript:')) setTarget(t);",
      '    });',
      '  }, []);',
      '  return <a href={target}>b</a>;', // 38
      '}',
      'export function Named() {', // 40
      "  const [target, setTarget] = useState('#');",
      '  useEffect(() => {',
      "    axios.get('/api/records/c').then(res => {",
      '      const t = res.data.target;', // 44
      '      if (isSafeUrl(t)) setTarget(t);',
      '    });',
      '  }, []);',
      '  return <a href={target}>c</a>;', // 48
      '}',
    );
    expect(xssSinks(await analyze(code, 'Targets.jsx', 'javascript'))).toEqual([18, 28, 38, 48]);
  });

  it('no flow: a parsed-scheme allowlist, a ^https?:// pattern, a URL sanitiser', async () => {
    const code = lines(
      "import React, { useEffect, useState } from 'react';",
      "import axios from 'axios';",
      "import { sanitizeUrl } from '@braintree/sanitize-pic';",
      'export function Parsed() {',
      "  const [target, setTarget] = useState('#');",
      '  useEffect(() => {',
      "    axios.get('/api/records/1').then(res => {",
      '      const t = res.data.target;',
      '      let ok = false;',
      "      try { ok = ['http:', 'https:'].includes(new URL(t).protocol); } catch (e) { ok = false; }",
      "      setTarget(ok ? t : '#');",
      '    });',
      '  }, []);',
      '  return <a href={target}>open</a>;',
      '}',
      'export function Pattern() {',
      "  const [target, setTarget] = useState('#');",
      '  useEffect(() => {',
      "    axios.get('/api/records/d').then(res => {",
      '      const t = res.data.target;',
      '      if (/^https?:\\/\\//i.test(t)) setTarget(t);',
      '    });',
      '  }, []);',
      '  return <a href={target}>d</a>;',
      '}',
      'export function Sanitised() {',
      "  const [target, setTarget] = useState('#');",
      '  useEffect(() => {',
      "    axios.get('/api/records/e').then(res => setTarget(sanitizeUrl(res.data.target)));",
      '  }, []);',
      '  return <a href={target}>e</a>;',
      '}',
    );
    expect(xssSinks(await analyze(code, 'SafeTargets.jsx', 'javascript'))).toEqual([]);
  });

  it('a DOM `.href` write behind a blocklist is kept; behind an allowlist it is not', async () => {
    const code = lines(
      'function applyNext() {',
      '  const params = new URLSearchParams(location.search);',
      "  const next = params.get('next');",
      "  if (next.toLowerCase().indexOf('javascript:') !== 0) {",
      "    document.getElementById('next').href = next;", // 5
      '  }',
      '}',
      'function applyBack() {',
      '  const params = new URLSearchParams(location.search);',
      "  const back = params.get('back');",
      '  if (/^https?:\\/\\//.test(back)) {',
      "    document.getElementById('back').href = back;",
      '  }',
      '}',
    );
    expect(xssSinks(await analyze(code, 'nav.js', 'javascript'))).toEqual([5]);
  });
});

describe('href on UI-library link components', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  /** A component rendering `jsx` with `target` set from an axios response (source line 9). */
  const page = (imports: string[], jsx: string, extra: string[] = []): string => lines(
    "import React, { useEffect, useState } from 'react';", // 1
    "import axios from 'axios';", // 2
    ...imports.concat(Array(4 - imports.length).fill('')), // 3-6
    'export default function Landing() {', // 7
    "  const [target, setTarget] = useState('#');", // 8
    "  useEffect(() => { axios.get('/api/records/1').then(res => setTarget(res.data.target)); }, []);", // 9
    `  return ${jsx};`, // 10
    '}',
    ...extra,
  );

  it('reactstrap, react-bootstrap, MUI and Next.js link components', async () => {
    const cases: Array<[string[], string]> = [
      [["import { Button } from 'reactstrap';"], '<Button color="link" href={target}>open</Button>'],
      [["import { Button as RsButton } from 'reactstrap';"], '<RsButton tag="button" href={target}>open</RsButton>'],
      [["import * as RS from 'reactstrap';"], '<RS.NavLink href={target}>open</RS.NavLink>'],
      [["import Button from 'react-bootstrap/Button';"], '<Button variant="link" href={target}>open</Button>'],
      [["import { Nav } from 'react-bootstrap';"], '<Nav><Nav.Link href={target}>open</Nav.Link></Nav>'],
      [["import { Button, IconButton } from '@mui/material';"], '<IconButton href={target}>h</IconButton>'],
      [["import Button from '@mui/material/Button';"], '<Button component="button" href={target}>open</Button>'],
      [["import Link from '@mui/material/Link';"], '<Link href={target}>open</Link>'],
      [["import Link from 'next/link';"], '<Link href={target}>open</Link>'],
    ];
    for (const [imports, jsx] of cases) {
      expect(xssSinks(await analyze(page(imports, jsx), 'Landing.jsx', 'javascript')), jsx).toEqual([10]);
    }
  });

  it('a page-URL value in a Next.js Link href', async () => {
    const code = lines(
      "import Link from 'next/link';",
      'export default function Back() {',
      "  const next = new URLSearchParams(window.location.search).get('next');",
      '  return <Link href={next}>back</Link>;',
      '}',
    );
    expect(xssSinks(await analyze(code, 'Back.jsx', 'javascript'))).toEqual([4]);
  });

  it('no flow: a local Button, MUI Link rendered as a button, another element, a constant href', async () => {
    const cases: Array<[string[], string, string[]?]> = [
      // A local component of the same name, whatever it does with its props.
      [[], '<Button href={target}>open</Button>', ['function Button({ children }) { return <button>{children}</button>; }']],
      [["import { Button } from './ui/Button';"], '<Button href={target}>open</Button>'],
      [["import Link from '@mui/material/Link';"], '<Link component="button" href={target}>open</Link>'],
      [["import { Button } from 'reactstrap';"], '<Button tag="span" href={target}>open</Button>'],
      [["import Button from 'react-bootstrap/Button';"], '<Button as="button" href={target}>open</Button>'],
      [["import { Button } from 'reactstrap';"], '<Button href="/home" title={target}>home</Button>'],
    ];
    for (const [imports, jsx, extra] of cases) {
      expect(xssSinks(await analyze(page(imports, jsx, extra), 'Landing.jsx', 'javascript')), jsx).toEqual([]);
    }
  });
});
