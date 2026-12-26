import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

/** A route name is one the application declares: going there does not leave the site. */
describe('navigation to a named route', () => {
  beforeAll(async () => { await initAnalyzer(); });

  const leaves = async (call: string): Promise<boolean> => {
    const code = `const q = new URLSearchParams(location.search).get("next");\n${call}\n`;
    const ir = await analyze(code, 'src/nav.js', 'javascript');
    return ir.taint.sinks.some((s) => s.type === 'open_redirect');
  };

  it.each([
    'router.push({ name: "Search", query: { q } });',
    'router.replace({name: "Chat", params: {id: q}});',
    'router\n  .push({\n    name: "Search",\n    query: { q },\n  });',
    'const to = { name: "Search", query: { q } };\nrouter.push(to);',
    'router.push({\n  // the results\n  name: "Search",\n  "query": { path: q },\n});',
  ])('stays on the site: %s', async (call) => {
    expect(await leaves(call)).toBe(false);
  });

  it.each([
    'router.push(q);',
    'router.push({ path: q });',
    'router.push({ name: "Search", path: q });',
    'router.push({ pathname: q });',
    'router.push({ ...extra, name: "Search" });',
    'const key = "path";\nrouter.push({ name: "Search", [key]: q });',
    'router.push({ name: "Search", ["path"]: q });',
    'router.push({ name: "Search", get path() { return q; } });',
    'router.push({ name: "Search", // where to\n  path: q });',
    'router.push({ name: "Search", href: q });',
    'router.push({ params: { name: "Search" }, path: q });',
    'const to = { name: "Search" };\nto.path = q;\nrouter.push(to);',
  ])('stays reported: %s', async (call) => {
    expect(await leaves(call)).toBe(true);
  });
});
