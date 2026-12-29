/**
 * cognium-dev#1994 — `drive.files.list` and similar googleapis HTTP clients are not
 * local path operations; java.nio.file.Files sinks must not match JS `.files` receivers.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

beforeAll(async () => {
  await initAnalyzer();
});

const DRIVE_HANDLER = `import express from 'express';
import { google } from 'googleapis';
const app = express();
const drive = google.drive('v3');
app.get('/search', async (req, res) => {
  const q = String(req.query.q);
  const out = await drive.files.list({ q: \`fullText contains '\${q}'\`, pageSize: 10 });
  res.json(out.data);
});
`;

const LOCAL_READ = `import express from 'express';
import fs from 'node:fs';
const app = express();
app.get('/read', (req, res) => {
  const p = String(req.query.p);
  res.end(fs.readFileSync(p, 'utf8'));
});
`;

describe('#1994 googleapis drive client', () => {
  it('does not report path_traversal on drive.files.list', async () => {
    const r = await analyze(DRIVE_HANDLER, 'drive.ts', 'typescript');
    const pathFlows = (r.taint.flows ?? []).filter((f) => f.sink_type === 'path_traversal');
    const sqlFlows = (r.taint.flows ?? []).filter((f) => f.sink_type === 'sql_injection');
    expect(pathFlows).toHaveLength(0);
    expect(sqlFlows).toHaveLength(0);
  });

  it('still reports path_traversal for local fs.readFileSync', async () => {
    const r = await analyze(LOCAL_READ, 'read.ts', 'typescript');
    const pathFlows = (r.taint.flows ?? []).filter((f) => f.sink_type === 'path_traversal');
    expect(pathFlows.length).toBeGreaterThan(0);
  });
});