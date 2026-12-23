/**
 * cognium-dev#1637 — environment values configure a server; they are not
 * page content. Two shapes reached an XSS sink across files:
 *  - a value carried in one field of an options object (`createStore({ …,
 *    adminCode: process.env.X })`) tainted the call's whole result, which was
 *    later rendered through escaped helpers;
 *  - a value carried in an object-literal argument (`buildServer(store, {
 *    zone })`) was credited to the callee's other parameters.
 * The paths that really carry the value must stay.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyzeProject } from '../../src/analyzer.js';
import type { SupportedLanguage } from '../../src/types/index.js';

const STORE = `import { readFileSync } from 'node:fs';

export function createStore(opts) {
  const rows = JSON.parse(readFileSync(opts.file, 'utf8'));
  return {
    find(id) { return rows.find((r) => r.id === id); },
    isAdmin(code) { return code === opts.adminCode; },
  };
}
`;
const FMT = `const ENT = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
export const escapeHtml = (v) => String(v ?? '').replace(/[&<>"']/g, (c) => ENT[c]);
export function fmtDate(iso, zone) {
  return new Intl.DateTimeFormat('en-GB', { timeZone: zone }).format(new Date(iso));
}
export function layout(title, body) {
  return \`<!doctype html><title>\${escapeHtml(title)}</title><body>\${body}</body>\`;
}
`;
const WEB = (render: string) => `import express from 'express';
import { escapeHtml, fmtDate, layout } from './fmt.js';

export function buildServer(store, { zone = 'UTC' } = {}) {
  const app = express();
  app.get('/rows/:id', (req, res) => {
    const row = store.find(req.params.id);
    let cells = '';
    for (const t of row.times) cells += '<td>' + escapeHtml(fmtDate(t, zone)) + '</td>';
    ${render}
  });
  return app;
}
`;
const MAIN = (storeArgs: string) => `import { createStore } from './store.js';
import { buildServer } from './web.js';

const zone = process.env.APP_ZONE ?? 'UTC';
const store = createStore(${storeArgs});

buildServer(store, { zone }).listen(8080);
`;

async function paths(main: string, web: string) {
  const files: Array<{ code: string; filePath: string; language: SupportedLanguage }> = [
    { code: main, filePath: 'src/main.js', language: 'javascript' },
    { code: STORE, filePath: 'src/store.js', language: 'javascript' },
    { code: web, filePath: 'src/web.js', language: 'javascript' },
    { code: FMT, filePath: 'src/fmt.js', language: 'javascript' },
  ];
  const r = await analyzeProject(files);
  return r.taint_paths.map((p) => `${p.source.file}:${p.source.line}:${p.source.type}->${p.sink.file}:${p.sink.line}:${p.sink.type}`);
}

describe('#1637 env values reaching a rendered page', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('no XSS path from an options-object env field or from an escaped option', async () => {
    const got = await paths(
      MAIN(`{ file: './db.json', adminCode: process.env.ADMIN_CODE }`),
      WEB('res.send(layout(row.title, `<table><tr>${cells}</tr></table>`));'),
    );
    expect(got.filter((p) => p.startsWith('src/main.js'))).toEqual([]);
  });

  it('keeps the env field that the callee uses at its sink', async () => {
    const got = await paths(
      MAIN(`{ file: process.env.DB_FILE, adminCode: 'x' }`),
      WEB('res.send(layout(row.title, `<table><tr>${cells}</tr></table>`));'),
    );
    expect(got).toContain('src/main.js:5:env_input->src/store.js:4:path_traversal');
    expect(got.some((p) => p.startsWith('src/main.js') && p.endsWith(':xss'))).toBe(false);
  });

  it('keeps an option rendered unescaped through a destructured parameter', async () => {
    const got = await paths(
      MAIN(`{ file: './db.json', adminCode: process.env.ADMIN_CODE }`),
      WEB('res.send(`<p>${zone}</p>${row.title}`);'),
    );
    expect(got).toContain('src/main.js:4:env_input->src/web.js:10:xss');
    expect(got.some((p) => p.startsWith('src/main.js:5:'))).toBe(false);
  });
});
