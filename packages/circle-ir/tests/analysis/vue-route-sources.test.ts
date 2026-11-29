/**
 * Vue Router route fields as taint sources in script code.
 *
 * `useRoute()` gives the current route location: `query`, `hash` and
 * `params` come from the URL and reach every sink; `path` and `fullPath`
 * (which start with `/`) reach HTML sinks only; `name` and `meta` are the
 * app's own route records. React Navigation's `useRoute()` keeps its own
 * source (the screen's params object).
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';
import { gateVueRoutePathFlows } from '../../src/analysis/vue-route-sources.js';
import type { TaintFlowInfo, TaintSink } from '../../src/types/index.js';

type Flow = { source_line: number; sink_line: number; sink_type: string };
const flowsOf = (r: { taint: { flows?: Flow[] } }): Array<[number, number, string]> =>
  (r.taint.flows ?? []).map((f) => [f.source_line, f.sink_line, f.sink_type]);

describe('Vue Router route fields', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('query, params and hash reach HTML and redirect sinks; path and fullPath reach HTML sinks', async () => {
    const code = [
      "import { useRoute } from 'vue-router';",
      'export function render(el, link) {',
      '  const route = useRoute();',
      '  el.innerHTML = route.query.msg;',
      '  window.location.href = route.query.next;',
      '  el.innerHTML = route.params.slug;',
      '  el.innerHTML = route.fullPath;',
      '  el.innerHTML = route.path;',
      '}',
    ].join('\n');
    const flows = flowsOf(await analyze(code, 'render.js', 'javascript'));
    for (const line of [4, 6, 7, 8]) expect(flows).toContainEqual([line, line, 'xss']);
    expect(flows.some(([src, sink]) => src === 5 && sink === 5)).toBe(true);
  });

  it('no flow: path and fullPath into a URL or a redirect, name and meta anywhere', async () => {
    const code = [
      "import { useRoute } from 'vue-router';",
      'export function render(el, link) {',
      '  const route = useRoute();',
      '  link.href = route.fullPath;',
      '  window.location.href = route.path;',
      '  el.innerHTML = route.name;',
      '  el.innerHTML = route.meta.titleHtml;',
      '  const { meta } = useRoute();',
      '  el.innerHTML = meta.footerHtml;',
      '}',
    ].join('\n');
    expect(flowsOf(await analyze(code, 'safe-render.js', 'javascript'))).toEqual([]);
  });

  it('React Navigation `useRoute()` keeps its source; without that import the route object is not one', async () => {
    const native = [
      "import { useRoute } from '@react-navigation/native';",
      'export function Screen() {',
      '  const route = useRoute();',
      '  return <div dangerouslySetInnerHTML={{ __html: route.params.html }} />;',
      '}',
    ].join('\n');
    const nativeSources = (await analyze(native, 'Screen.jsx', 'javascript')).taint.sources;
    expect(nativeSources.some((s) => s.type === 'navigation_param' && s.line === 3)).toBe(true);
    const other = native.replace('@react-navigation/native', 'vue-router');
    const otherSources = (await analyze(other, 'Screen.jsx', 'javascript')).taint.sources;
    expect(otherSources.some((s) => s.type === 'navigation_param')).toBe(false);
    expect(otherSources.some((s) => s.line === 4 && s.type === 'http_path')).toBe(true);
  });

  it('a destructured `path` / `fullPath` local reaches HTML sinks only', () => {
    const code = [
      "import { useRoute } from 'vue-router';",
      'export function render(el, link) {',
      '  const { fullPath: here } = useRoute();',
      '  const next = here.slice(1);',
      '  link.href = next;',
      '  el.innerHTML = next;',
      '  window.location.assign(next);',
      '}',
    ].join('\n');
    const flow = (sink: number, type: TaintFlowInfo['sink_type']): TaintFlowInfo => ({
      source_line: 4, sink_line: sink, source_type: 'http_path', sink_type: type, path: [], confidence: 0.9, sanitized: false,
    });
    const sinks: TaintSink[] = [];
    const taint = { sinks, flows: [flow(5, 'xss'), flow(6, 'xss'), flow(7, 'open_redirect')] };
    gateVueRoutePathFlows(taint, code);
    expect(taint.flows.map((f) => f.sink_line)).toEqual([6]);
  });
});
