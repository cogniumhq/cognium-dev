import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

async function openRedirects(body: string, language: 'javascript' | 'typescript'): Promise<number> {
  const code = `const app = require("express")();\napp.get("/r", (req, res) => {\n${body}\n});\n`;
  const r = await analyze(code, language === 'javascript' ? 'app.js' : 'app.ts', language);
  return (r.taint.flows ?? []).filter((f) => f.sink_type === 'open_redirect' && !f.sanitized).length;
}

describe.each(['javascript', 'typescript'] as const)('issue #1926: a redirect that goes on below (%s)', (language) => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it.each([
    ['after a fixed redirect', '  res.redirect("/a/"); res\n  .redirect(req.query.next);'],
    ['with a call between', '  res.redirect("/a/"); res\n  .status(302)\n  .redirect(req.query.next);'],
    ['with an optional call', '  res.redirect("/a/"); res\n  ?.redirect(req.query.next);'],
    ['with the dot on the row above', '  res.redirect("/a/"); res.\n  redirect(req.query.next);'],
    ['with the optional dot on the row above', '  res.redirect("/a/"); res?.\n  redirect(req.query.next);'],
    ['with a comment between', '  res.redirect("/a/"); res // and\n  // then\n\n  .redirect(req.query.next);'],
    ['with a comment below the dot', '  res.redirect("/a/"); res.\n  // then\n  redirect(req.query.next);'],
    ['after an argument list on rows of its own', '  res.redirect("/a/"); res.status(\n    302\n  ).redirect(req.query.next);'],
    ['in a handler on the first row', '  app.get("/x", (req, res) => { res.redirect("/a/"); res.\n  redirect(req.query.next); });'],
    ['alone', '  res\n    .status(302)\n    .redirect(req.query.next);'],
    ['to another host', '  res\n    .status(302)\n    .redirect("//" + req.query.next);'],
    ['in a statement of its own', '  res.redirect("/a/" + req.query.n);\n  res.redirect(req.query.next);'],
  ])('is reported: %s', async (_name, body) => {
    expect(await openRedirects(body, language)).toBeGreaterThan(0);
  });

  it.each([
    ['a path of this site', '  res\n    .redirect("/a/" + req.query.next);'],
    ['a path of this site after a call', '  res\n    .status(302)\n    .redirect("/a/" + req.query.next);'],
    ['a path of this site, the dot on the row above', '  res.\n    status(302).\n    redirect("/a/" + req.query.next);'],
    ['a path of this site after an argument list on rows of its own', '  res.status(\n    302\n  ).redirect("/a/" + req.query.next);'],
    ['a path of this site before a call', '  res.redirect("/a/" + req.query.next)\n    .end();'],
  ])('is quiet: %s', async (_name, body) => {
    expect(await openRedirects(body, language)).toBe(0);
  });

  it('reports only the raw one of two statements', async () => {
    const body = '  if (req.query.id) { res.redirect("/item/" + req.query.id); return; }\n  res.redirect(req.query.next);';
    expect(await openRedirects(body, language)).toBe(1);
  });
});
