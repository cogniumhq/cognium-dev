/**
 * React HTML and URL sinks.
 *
 *  - `dangerouslySetInnerHTML={{ __html: x }}`: the `__html` value is the
 *    sink argument and the sink sits on its line, so an object literal that
 *    spans lines still reaches it; the same prop written as an object key
 *    (`React.createElement('div', { dangerouslySetInnerHTML: … })`) is a sink
 *    too.
 *  - `href={x}` on `<a>` and `src={x}` on `<iframe>` / `<script>` are XSS
 *    sinks (`javascript:` URLs) only for browser or URL input the attacker
 *    writes whole (not the page's own URL or path, not the referrer), and not
 *    where that value is encoded or checked. With React 19 or later declared,
 *    an `href` flow is kept at a lower confidence and severity.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';
import { REACT_BLOCKS_JAVASCRIPT_URL_TAG, reactBlocksJavascriptUrls } from '../../src/analysis/jsx-url-attribute-gate.js';

type Flow = { source_line: number; sink_line: number; sink_type: string };
const xssSinkLines = (r: { taint: { flows?: Flow[] } }): number[] =>
  [...new Set((r.taint.flows ?? []).filter((f) => f.sink_type === 'xss').map((f) => f.sink_line))].sort((a, b) => a - b);

describe('React dangerouslySetInnerHTML', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('`__html` on a later line than the attribute name', async () => {
    const code = [
      "import React from 'react';",
      'export function Banner() {',
      '  const message = window.location.hash.substring(1);',
      '  return (',
      '    <div',
      '      className="banner"',
      '      dangerouslySetInnerHTML={{',
      '        __html: message,',
      '      }}',
      '    />',
      '  );',
      '}',
    ].join('\n');
    const r = await analyze(code, 'Banner.jsx', 'javascript');
    expect((r.taint.flows ?? []).filter((f) => f.sink_type === 'xss').map((f) => [f.source_line, f.sink_line]))
      .toEqual([[3, 8]]);
  });

  it('one-line attribute in a .tsx file', async () => {
    const code = [
      'export function Banner() {',
      "  const message = new URLSearchParams(window.location.search).get('msg');",
      '  return <div dangerouslySetInnerHTML={{ __html: message }} />;',
      '}',
    ].join('\n');
    expect(xssSinkLines(await analyze(code, 'Banner.tsx', 'typescript'))).toEqual([3]);
  });

  it('props object passed to React.createElement', async () => {
    const code = [
      "import React from 'react';",
      'export function Banner() {',
      "  const message = new URLSearchParams(window.location.search).get('msg');",
      "  return React.createElement('div', { dangerouslySetInnerHTML: { __html: message } });",
      '}',
    ].join('\n');
    const r = await analyze(code, 'banner.js', 'javascript');
    expect(xssSinkLines(r)).toEqual([4]);
    expect((r.taint.flows ?? []).some((f) => f.sink_type === 'external_taint_escape')).toBe(false);
  });

  it('no flow: sanitised value, literal markup, createElement with a literal', async () => {
    const code = [
      "import DOMPurify from 'dompurify';",
      'export function Safe() {',
      "  const message = new URLSearchParams(window.location.search).get('msg');",
      '  return <div dangerouslySetInnerHTML={{',
      '    __html: DOMPurify.sanitize(message),',
      '  }} />;',
      '}',
      'export function Static() {',
      "  return <div dangerouslySetInnerHTML={{ __html: '<b>hi</b>' }} />;",
      '}',
      'export function Element() {',
      "  return React.createElement('div', { dangerouslySetInnerHTML: { __html: '<hr>' } });",
      '}',
    ].join('\n');
    expect(xssSinkLines(await analyze(code, 'safe.jsx', 'javascript'))).toEqual([]);
  });
});

describe('React href / src URL attributes', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('browser and URL input reaching <a href>, <iframe src>, <script src>', async () => {
    const router = [
      "import { useSearchParams } from 'react-router-dom';",
      'export function Next() {',
      '  const [params] = useSearchParams();',
      "  const next = params.get('next');",
      '  return <a href={next}>continue</a>;',
      '}',
    ].join('\n');
    expect(xssSinkLines(await analyze(router, 'next.jsx', 'javascript'))).toEqual([5]);
    const code = [
      'export function Frame() {',
      '  const src = window.location.hash.slice(1);',
      '  return <iframe src={src} />;',
      '}',
      'export function Widget() {',
      "  const src = new URLSearchParams(window.location.search).get('widget');",
      '  return <script src={src} />;',
      '}',
    ].join('\n');
    expect(xssSinkLines(await analyze(code, 'links.jsx', 'javascript'))).toEqual([3, 7]);
  });

  it('a part cut out of the page URL or path is chosen by the attacker', async () => {
    const code = [
      'export function Continue() {',
      "  const next = window.location.href.split('next=')[1];",
      '  return <a href={next}>continue</a>;',
      '}',
      'export function Segment() {',
      '  const path = window.location.pathname;',
      "  const target = path.split('/')[2];",
      '  return <a href={target}>go</a>;',
      '}',
    ].join('\n');
    expect(xssSinkLines(await analyze(code, 'cut.jsx', 'javascript'))).toEqual([3, 8]);
  });

  it('no flow: the page URL or path read whole, the referrer', async () => {
    const code = [
      "import { usePathname } from 'next/navigation';",
      "import { useLocation } from 'react-router-dom';",
      'export function Self() {',
      '  const url = window.location.href;',
      '  return <a href={url}>this page</a>;',
      '}',
      'export function Tabs() {',
      '  const pathname = usePathname();',
      "  return <a href={pathname + '?tab=settings'}>settings</a>;",
      '}',
      'export function Doc() {',
      '  const u = document.URL;',
      '  return <iframe src={u} />;',
      '}',
      'export function Path() {',
      '  const p = location.pathname;',
      "  return <a href={`${p}#top`}>top</a>;",
      '}',
      'export function Router() {',
      '  const { pathname } = useLocation();',
      "  return <a href={pathname + '/edit'}>edit</a>;",
      '}',
      'export function Back() {',
      '  const r = document.referrer;',
      '  return <a href={r}>back</a>;',
      '}',
      'export function Str() {',
      '  const here = location.toString();',
      '  return <a href={here}>here</a>;',
      '}',
    ].join('\n');
    expect(xssSinkLines(await analyze(code, 'self-links.jsx', 'javascript'))).toEqual([]);
  });

  it('a URL check on another value does not cover the one in the attribute', async () => {
    const code = [
      'export function Next() {',
      "  const next = new URLSearchParams(location.search).get('next');",
      "  const secure = location.protocol === 'https:';",
      "  return <a href={next}>{secure ? 'continue' : 'continue (insecure)'}</a>;",
      '}',
      'export function Other() {',
      "  const params = new URLSearchParams(location.search);",
      "  const back = params.get('back');",
      "  const home = params.get('home');",
      '  if (!isSafeUrl(home)) return null;',
      '  return <a href={back}>back</a>;',
      '}',
    ].join('\n');
    expect(xssSinkLines(await analyze(code, 'other-check.jsx', 'javascript'))).toEqual([4, 11]);
  });

  it('URL input after a fixed scheme or path is not a `javascript:` URL; before one it is', async () => {
    const code = [
      'export function Links() {',
      "  const who = new URLSearchParams(location.search).get('to');",
      '  return (',
      '    <p>',
      "      <a href={'mailto:' + who}>mail</a>",
      '      <a href={`/users/${who}`}>user</a>',
      "      <a href={who + '?ref=mail'}>open</a>",
      '    </p>',
      '  );',
      '}',
    ].join('\n');
    expect(xssSinkLines(await analyze(code, 'scheme-links.jsx', 'javascript'))).toEqual([7]);
  });

  it('no flow: the check tests the value, a name bound from it, or the value before it was renamed', async () => {
    const code = [
      'export function Parsed() {',
      "  const next = new URLSearchParams(location.search).get('next');",
      '  const parsed = new URL(next, location.origin);',
      "  if (parsed.protocol !== 'https:') return null;",
      '  return <a href={next}>continue</a>;',
      '}',
      'export function Pattern() {',
      "  const next = new URLSearchParams(location.search).get('next');",
      '  if (!/^https?:\\/\\//.test(next)) return null;',
      '  return <a href={next}>continue</a>;',
      '}',
      'export function Prefix() {',
      "  const raw = new URLSearchParams(location.search).get('next');",
      "  if (!raw.startsWith('https://')) return null;",
      '  const next = raw.trim();',
      '  return <a href={next}>continue</a>;',
      '}',
      'export function Inline() {',
      "  const next = new URLSearchParams(location.search).get('next');",
      "  return <a href={isSafeUrl(next) ? next : '/'}>continue</a>;",
      '}',
    ].join('\n');
    expect(xssSinkLines(await analyze(code, 'own-check.jsx', 'javascript'))).toEqual([]);
  });

  it('no flow: props, state from a constant, quoted value, encoded or checked URL, other elements', async () => {
    const code = [
      "import { useState } from 'react';",
      'export function FromProps({ url }) {',
      '  return <a href={url}>x</a>;',
      '}',
      'export function FromState() {',
      "  const [url] = useState('https://example.com/docs');",
      '  return <a href={url}>docs</a>;',
      '}',
      'export function Quoted() {',
      '  return <a href="/home">home</a>;',
      '}',
      'export function Encoded() {',
      "  const next = new URLSearchParams(window.location.search).get('next');",
      '  return <a href={encodeURIComponent(next)}>continue</a>;',
      '}',
      'export function Checked() {',
      "  const next = new URLSearchParams(window.location.search).get('next');",
      '  if (!isSafeUrl(next)) return null;',
      '  return <a href={next}>continue</a>;',
      '}',
      'export function Protocol() {',
      '  const u = new URL(window.location.hash.slice(1), window.location.origin);',
      "  if (u.protocol !== 'https:') return null;",
      '  return <iframe src={u.href} />;',
      '}',
      'export function Image() {',
      "  const src = new URLSearchParams(window.location.search).get('img');",
      '  return <img src={src} />;',
      '}',
      'export function Api({ user }) {',
      '  return <a href={user.website}>site</a>;',
      '}',
    ].join('\n');
    expect(xssSinkLines(await analyze(code, 'safe-links.tsx', 'typescript'))).toEqual([]);
  });

  it('a real `src()` call is not a URL attribute sink', async () => {
    const code = [
      "const gulp = require('gulp');",
      'function build() {',
      "  const glob = new URLSearchParams(window.location.search).get('g');",
      '  return gulp.src(glob);',
      '}',
    ].join('\n');
    expect(xssSinkLines(await analyze(code, 'gulpfile.js', 'javascript'))).toEqual([]);
  });
});

describe('React 19 blocks `javascript:` URLs in `href`', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  const manifest = (react: string, reactDom?: string) => ({
    dependencyContext: {
      js: { packageJson: JSON.stringify({ dependencies: { react, ...(reactDom ? { 'react-dom': reactDom } : {}) } }) },
    },
  });
  const code = [
    'export function Next() {',
    "  const next = new URLSearchParams(location.search).get('next');",
    '  return <a href={next}>continue</a>;',
    '}',
    'export function Frame() {',
    '  const src = window.location.hash.slice(1);',
    '  return <iframe src={src} />;',
    '}',
    'export function Html() {',
    '  const html = window.location.hash.slice(1);',
    '  return <div dangerouslySetInnerHTML={{ __html: html }} />;',
    '}',
    'export function setLink(el) {',
    "  el.href = new URLSearchParams(location.search).get('to');",
    '}',
  ].join('\n');
  type TaggedFlow = { sink_line: number; sink_type: string; confidence: number; tags?: string[] };
  const byLine = (r: { taint: { flows?: TaggedFlow[] } }) =>
    new Map((r.taint.flows ?? []).filter((f) => f.sink_type === 'xss').map((f) => [f.sink_line, f]));

  it('an href flow is kept at half its confidence and tagged; src, dangerouslySetInnerHTML and DOM writes are not', async () => {
    const before = byLine(await analyze(code, 'links.jsx', 'javascript'));
    const after = byLine(await analyze(code, 'links.jsx', 'javascript', manifest('^19.1.0', '^19.1.0')));
    expect([...after.keys()].sort((a, b) => a - b)).toEqual([...before.keys()].sort((a, b) => a - b));
    expect(after.get(3)?.tags).toContain(REACT_BLOCKS_JAVASCRIPT_URL_TAG);
    expect(after.get(3)?.confidence).toBeCloseTo((before.get(3)?.confidence ?? 0) / 2);
    for (const line of [7, 11, 14]) {
      expect(before.has(line)).toBe(true);
      expect(after.get(line)?.tags ?? []).not.toContain(REACT_BLOCKS_JAVASCRIPT_URL_TAG);
      expect(after.get(line)?.confidence).toBe(before.get(line)?.confidence);
    }
  });

  it('no change: React 18, no manifest, a range that names no major', async () => {
    for (const opts of [manifest('^18.3.1', '^18.3.1'), {}, manifest('>=18')]) {
      const flows = byLine(await analyze(code, 'links.jsx', 'javascript', opts));
      expect(flows.get(3)?.tags ?? []).not.toContain(REACT_BLOCKS_JAVASCRIPT_URL_TAG);
    }
  });

  it('react-dom decides when declared; the lockfile wins over the range', () => {
    expect(reactBlocksJavascriptUrls(manifest('^19.0.0').dependencyContext)).toBe(true);
    expect(reactBlocksJavascriptUrls(manifest('^19.0.0', '^18.2.0').dependencyContext)).toBe(false);
    expect(reactBlocksJavascriptUrls({
      js: {
        packageJson: JSON.stringify({ dependencies: { 'react-dom': '*' } }),
        packageLock: JSON.stringify({ packages: { 'node_modules/react-dom': { version: '19.2.0' } } }),
      },
    })).toBe(true);
    expect(reactBlocksJavascriptUrls(undefined)).toBe(false);
  });
});
