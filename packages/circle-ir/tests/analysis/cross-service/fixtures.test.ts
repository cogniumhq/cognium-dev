/**
 * Two-sided repos (a backend and a front end, or a backend and its
 * templates): taint follows the HTTP route between them, and only to sinks
 * the escapes on the way do not cover.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { initAnalyzer, analyzeProject } from '../../../src/analyzer.js';
import type { ProjectAnalysis, SupportedLanguage } from '../../../src/types/index.js';

const here = fileURLToPath(new URL('.', import.meta.url));
const root = join(here, '..', '..', 'fixtures', 'cross-service');

const LANG: Record<string, SupportedLanguage> = {
  '.java': 'java', '.ts': 'typescript', '.tsx': 'typescript', '.js': 'javascript', '.jsx': 'javascript',
  '.go': 'go', '.py': 'python', '.html': 'html',
};

function load(name: string): Array<{ code: string; filePath: string; language: SupportedLanguage }> {
  const out: Array<{ code: string; filePath: string; language: SupportedLanguage }> = [];
  const walk = (d: string): void => {
    for (const n of readdirSync(d).sort()) {
      const p = join(d, n);
      if (statSync(p).isDirectory()) { walk(p); continue; }
      const ext = n.slice(n.lastIndexOf('.'));
      if (LANG[ext]) out.push({ code: readFileSync(p, 'utf8'), filePath: p, language: LANG[ext] });
    }
  };
  walk(join(root, name));
  return out;
}

const rel = (name: string, f: string): string => relative(join(root, name), f);

/** `source file:line -> sink file:line` of the cross-service paths. */
function paths(name: string, p: ProjectAnalysis): string[] {
  return p.taint_paths
    .filter(t => t.tags?.includes('cross-service'))
    .map(t => `${rel(name, t.source.file)}:${t.source.line} -> ${rel(name, t.sink.file)}:${t.sink.line}`)
    .sort();
}

/** `file:line` of every XSS taint flow reported in a file (per-file or mirrored). */
function xssFlowLines(name: string, p: ProjectAnalysis, file: string): number[] {
  const fa = p.files.find(f => rel(name, f.file) === file);
  return [...new Set((fa?.analysis.taint.flows ?? []).filter(f => f.sink_type === 'xss').map(f => f.sink_line))].sort((a, b) => a - b);
}

const cache = new Map<string, ProjectAnalysis>();
async function scan(name: string): Promise<ProjectAnalysis> {
  const hit = cache.get(name);
  if (hit) return hit;
  const p = await analyzeProject(load(name));
  cache.set(name, p);
  return p;
}

describe('cross-service taint on two-sided fixtures', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('Spring REST + JPA → static page: escapes count only where they cover the context', async () => {
    const p = await scan('spring-static');
    expect(paths('spring-static', p)).toEqual([
      // caption: escapeHtml() covers & < > but not " in alt="...", reported on
      // the attribute's line in the template helper (the innerHTML write at 37 is a hop).
      'src/main/java/com/example/gallery/ItemController.java:36 -> src/main/resources/static/index.html:30',
      // website: full escaping does not stop a javascript: URL in href.
      'src/main/java/com/example/gallery/ItemController.java:37 -> src/main/resources/static/index.html:41',
    ]);
    // titles (text context, escaped), owner (set to a constant), image URL (fixed
    // "/uploads/" prefix, quotes escaped) and the constant /info route are
    // decided clean by their route. /api/banner (line 53) is a path no backend
    // route serves: data from an unknown remote stays untrusted, so the per-file
    // response-data flow there is kept.
    expect(xssFlowLines('spring-static', p, 'src/main/resources/static/index.html')).toEqual([30, 41, 53]);
    const page = p.files.find(f => f.file.endsWith('static/index.html'));
    expect(page?.analysis.taint.flows?.find(f => f.sink_line === 53)?.source_type).toBe('http_response');
    const path = p.taint_paths.find(t => t.sink.line === 30 && t.tags?.includes('cross-service'));
    expect(path?.hops.map(h => `${rel('spring-static', h.file).split('/').pop()}:${h.line}`)).toEqual(expect.arrayContaining([
      'ItemController.java:36', 'ItemController.java:41', 'ItemController.java:45', 'index.html:34', 'index.html:37', 'index.html:30',
    ]));
    expect(path?.source.type).toBe('http_param');
  });

  it('Spring REST → static page: a DOM text escape covers element content, not a quoted attribute', async () => {
    const name = 'spring-dom-escape';
    const p = await scan(name);
    const controller = 'src/main/java/com/example/records/EntryController.java';
    const page = 'src/main/resources/static/index.html';
    expect(paths(name, p)).toEqual([
      // label (@RequestParam, line 28) in alt="..." in tile() and title="..." in row().
      `${controller}:28 -> ${page}:26`,
      `${controller}:28 -> ${page}:35`,
      // picture ("/media/" + the upload's file name, line 31): the fixed path
      // stops a javascript: URL but not a `"` breakout of src="...".
      `${controller}:31 -> ${page}:26`,
      `${controller}:31 -> ${page}:34`,
    ]);
    // <h5>/<span> text (escaped), data-origin (a constant), chip() (an escape that
    // covers quotes) and the textContent write stay clean; the innerHTML writes
    // (50-52) are decided by the route.
    expect(xssFlowLines(name, p, page)).toEqual([26, 34, 35]);
    const path = p.taint_paths.find(t => t.sink.line === 35 && t.tags?.includes('cross-service'));
    expect(path?.source).toMatchObject({ line: 28, type: 'http_param' });
    expect(path?.hops.map(h => `${rel(name, h.file).split('/').pop()}:${h.line}`)).toEqual(expect.arrayContaining([
      'EntryController.java:28', 'EntryController.java:33', 'EntryController.java:24', 'index.html:46', 'index.html:51', 'index.html:31', 'index.html:35',
    ]));
    expect(path?.hops.at(-1)?.variable).toBe('escapeHtml() does not cover quoted title attribute');
  });

  it('Spring REST → static page: fetched rows passed through page functions reach each attribute', async () => {
    const name = 'spring-page-helpers';
    const p = await scan(name);
    const controller = 'src/main/java/com/example/exhibits/ExhibitController.java';
    const page = 'src/main/resources/static/index.html';
    // The page's URL is built on its own path (a tail match, 0.6). The rows go
    // refresh() → render() → rows.map(x => card(x)) / entry(x); escapeText() is a
    // DOM text escape, which covers no quote.
    expect(paths(name, p)).toEqual([
      // caption (line 28) in alt="..." of card(), maker (29) in title="..." of entry().
      `${controller}:28 -> ${page}:24`,
      `${controller}:29 -> ${page}:30`,
      // The upload's file name (34) in src="...".
      `${controller}:34 -> ${page}:24`,
    ]);
    const tails = p.taint_paths.filter(t => t.tags?.includes('cross-service')).map(t => t.confidence);
    expect(tails).toEqual([0.6, 0.6, 0.6]);
    // render() sets text and writes innerHTML but returns nothing: it is followed, not taken for an escape.
    const path = p.taint_paths.find(t => t.sink.line === 30 && t.tags?.includes('cross-service'));
    expect(path?.hops.map(h => `${rel(name, h.file).split('/').pop()}:${h.line}`)).toEqual(expect.arrayContaining([
      'ExhibitController.java:29', 'ExhibitController.java:33', 'index.html:41', 'index.html:42', 'index.html:33', 'index.html:36',
      'index.html:29', 'index.html:30',
    ]));
    // The figcaption and link text are escaped for element content.
    expect(paths(name, p).some(x => x.endsWith(`${page}:25`) || x.endsWith(`${page}:31`))).toBe(false);
  });

  it('NestJS → Angular: a handler returning @Query() text reaches bypassSecurityTrustHtml', async () => {
    const p = await scan('nest-angular');
    expect(paths('nest-angular', p)).toEqual([
      'backend/src/auth/auth.controller.ts:6 -> frontend/src/app/auth/invite.component.ts:30',
    ]);
    // The constant /terms route and the numeric /invite/count route decide their
    // calls' responses: the per-file flows from the subscribe callbacks go.
    // The unrouted /auth/banner call keeps its per-file flow.
    expect(xssFlowLines('nest-angular', p, 'frontend/src/app/auth/invite.component.ts')).toEqual([30, 39]);
    const component = p.files.find(f => f.file.endsWith('invite.component.ts'));
    const at30 = component?.analysis.taint.flows?.find(f => f.sink_line === 30);
    expect(at30?.source_file).toMatch(/auth\.controller\.ts$/);
  });

  it('NestJS with a global prefix and URI versioning → Angular in an Nx app: an exact link', async () => {
    const name = 'nest-versioned-angular';
    const p = await scan(name);
    const component = 'apps/portal/src/app/features/accounts/welcome/welcome.component.ts';
    // `${environment.apiUrl}/accounts/welcome/text` with apiUrl `http://localhost:3000/api/v1`
    // (src/app/environments/environment.ts) is GET /api/v1/accounts/welcome/text: the
    // const prefix `api`, default version `1`, controller `accounts`.
    expect(paths(name, p)).toEqual([`apps/api/src/app/accounts/accounts.controller.ts:6 -> ${component}:20`]);
    expect(p.taint_paths.find(t => t.tags?.includes('cross-service'))?.confidence).toBe(0.8);
    // The exact link decides both calls: the constant /notice route drops its per-file flow.
    const flows = p.files.find(f => f.file.endsWith('welcome.component.ts'))?.analysis.taint.flows ?? [];
    expect(flows.some(f => f.sink_line === 20 && f.source_file === undefined)).toBe(false);
    expect(flows.some(f => f.source_line === 22 && f.sink_line === 23)).toBe(false);
  });

  it('gorilla/mux + Mongo → React: a decoded, inserted struct reaches dangerouslySetInnerHTML', async () => {
    const p = await scan('mux-react');
    expect(paths('mux-react', p)).toEqual(['backend/main.go:37 -> frontend/src/Pages.jsx:22']);
    // notice (constant route), views (an int field), drafts (no route) stay clean.
    expect(xssFlowLines('mux-react', p, 'frontend/src/Pages.jsx')).toEqual([22]);
  });

  it('Spring MVC + Thymeleaf: th:utext and [(...)] of a saved, request-bound entity', async () => {
    const p = await scan('thymeleaf');
    expect(paths('thymeleaf', p)).toEqual([
      'src/main/java/com/example/shop/ProductController.java:40 -> src/main/resources/templates/fragments/card.html:6',
      'src/main/java/com/example/shop/ProductController.java:40 -> src/main/resources/templates/products/list.html:11',
      'src/main/java/com/example/shop/ProductController.java:40 -> src/main/resources/templates/products/show.html:8',
    ]);
    // th:text, [[...]], a field without a setter (sku) and an entity only a
    // seeder writes (announcement) stay clean.
    expect(xssFlowLines('thymeleaf', p, 'src/main/resources/templates/products/list.html')).toEqual([11]);
    expect(xssFlowLines('thymeleaf', p, 'src/main/resources/templates/fragments/footer.html')).toEqual([]);
  });

  it('Express router mounted under /api → fetch', async () => {
    const p = await scan('express-fetch');
    expect(paths('express-fetch', p)).toEqual(['server/routes/greet.js:6 -> public/app.js:7']);
    // `data.length` (8) and the constant /version route (15) are decided clean by
    // their route. /api/news (21) is served by no backend route, so the per-file
    // response-data flow there is kept: data from an unknown remote is untrusted.
    expect(xssFlowLines('express-fetch', p, 'public/app.js')).toEqual([7, 21]);
  });

  it('Flask → fetch', async () => {
    const p = await scan('flask-fetch');
    expect(paths('flask-fetch', p)).toEqual(['app.py:8 -> static/profile.js:4']);
    // The constant `name` field (5) and the constant /api/health route (11) are
    // decided clean by their route; the per-file response-data flows there go.
    expect(xssFlowLines('flask-fetch', p, 'static/profile.js')).toEqual([4]);
  });

  it('can be turned off', async () => {
    const p = await analyzeProject(load('flask-fetch'), { disabledPasses: ['cross-service-taint'] });
    expect(paths('flask-fetch', p)).toEqual([]);
  });
});
