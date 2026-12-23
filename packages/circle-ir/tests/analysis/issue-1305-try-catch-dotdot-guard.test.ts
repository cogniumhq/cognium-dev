/**
 * cognium-dev#1305 — the two JS/TS false positives left after #1685:
 * a one-line `try { … } catch (e) { … }` tainted the catch binding, and a
 * `..`-only guard before `path.join` was not credited.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

const sinkLines = async (code: string, sinkType: string, lang: 'javascript' | 'typescript' = 'javascript') => {
  const r = await analyze(code, lang === 'typescript' ? 'app.ts' : 'app.js', lang);
  return [...new Set((r.taint.flows ?? []).filter((f) => f.sink_type === sinkType).map((f) => f.sink_line))].sort((a, b) => a - b);
};

describe('#1305 one-line try/catch', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  const tryCatch = `
import express from 'express';
const app = express();
app.post('/a', (req, res) => {
  let x;
  try { x = JSON.parse(req.body.y); } catch (e) { console.log(e.message); }
  res.end();
});
app.post('/b', async (req, res) => {
  try { await work(req.body.task); } catch (e) { console.error('failed:', e); }
  res.end();
});
app.post('/c', (req, res) => {
  try {
    JSON.parse(req.body.y);
  } catch (e) {
    console.log(e.message);
  }
  res.end();
});
app.post('/d', (req, res) => {
  try { console.log(req.body.y); } catch (e) { res.end(); }
});
app.post('/e', (req, res) => {
  try { JSON.parse(req.body.y); } catch (e) { console.log('bad', req.body.y); }
  res.end();
});
async function work(t) { if (!t) throw new Error('no task'); }
`;

  for (const lang of ['javascript', 'typescript'] as const) {
    it(`${lang}: the catch binding is not tainted by the try body on its line`, async () => {
      // /a, /b, /c: no flow; /d logs the request value in the try body; /e in the catch body
      expect(await sinkLines(tryCatch, 'log_injection', lang)).toEqual([22, 25]);
    });
  }
});

describe('#1305 `..`-only guard before path.join', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  const header = `import express from 'express';
import path from 'node:path';
import fs from 'node:fs';
const ROOT = '/srv/files';
const app = express();
`;
  const pt = (body: string, lang: 'javascript' | 'typescript' = 'javascript') =>
    sinkLines(header + body, 'path_traversal', lang);

  for (const lang of ['javascript', 'typescript'] as const) {
    it(`${lang}: a rejecting \`..\` check credits path.join(ROOT, name)`, async () => {
      expect(await pt(`app.get('/f', (req, res) => {
  const name = String(req.query.name);
  if (name.includes('..')) return res.status(400).end();
  res.sendFile(path.join(ROOT, name));
});
`, lang)).toEqual([]);
    });
  }

  it('a block guard that returns, a bound join result and a segment test are credited', async () => {
    expect(await pt(`app.get('/a', (req, res) => {
  const name = req.query.name;
  if (name.includes('..')) {
    res.status(400).end();
    return;
  }
  const full = path.join(ROOT, 'pub', name);
  fs.createReadStream(full).pipe(res);
});
app.get('/b', (req, res) => {
  const name = String(req.query.name);
  if (name.split(/[\\\\/]/).includes('..')) throw new Error('bad name');
  res.sendFile(path.join(ROOT, name));
});
`)).toEqual([]);
  });

  it('still reports with no guard', async () => {
    expect(await pt(`app.get('/f', (req, res) => {
  const name = String(req.query.name);
  res.sendFile(path.join(ROOT, name));
});
`)).toEqual([8]);
  });

  it('still reports when the guard does not exit', async () => {
    expect(await pt(`app.get('/f', (req, res) => {
  const name = String(req.query.name);
  if (name.includes('..')) console.warn('odd name');
  res.sendFile(path.join(ROOT, name));
});
`)).toEqual([9]);
  });

  it('still reports when a different variable is joined', async () => {
    expect(await pt(`app.get('/f', (req, res) => {
  const name = String(req.query.name);
  const other = String(req.query.other);
  if (name.includes('..')) return res.status(400).end();
  res.sendFile(path.join(ROOT, other));
});
`)).toEqual([10]);
  });

  it('is not credited for path.resolve, a direct sink, or join with the name first', async () => {
    // an absolute name has no `..` and escapes all three
    expect(await pt(`app.get('/r', (req, res) => {
  const name = String(req.query.name);
  if (name.includes('..')) return res.status(400).end();
  res.sendFile(path.resolve(ROOT, name));
});
app.get('/s', (req, res) => {
  const name = String(req.query.name);
  if (name.includes('..')) return res.status(400).end();
  fs.createReadStream(name).pipe(res);
});
app.get('/j', (req, res) => {
  const name = String(req.query.name);
  if (name.includes('..')) return res.status(400).end();
  res.sendFile(path.join(name, 'index.html'));
});
`)).toEqual([9, 14, 19]);
  });

  it('is not credited for a negated check, a decoded value or a POSIX-only split', async () => {
    expect(await pt(`app.get('/n', (req, res) => {
  const name = String(req.query.name);
  if (!name.includes('..')) {
    return res.sendFile(path.join(ROOT, name));
  }
  res.status(400).end();
});
app.get('/d', (req, res) => {
  const name = String(req.query.name);
  if (name.includes('..')) return res.status(400).end();
  res.sendFile(path.join(ROOT, decodeURIComponent(name)));
});
app.get('/p', (req, res) => {
  const name = String(req.query.name);
  if (name.split('/').includes('..')) return res.status(400).end();
  res.sendFile(path.join(ROOT, name));
});
`)).toEqual([9, 16, 21]);
  });
});
