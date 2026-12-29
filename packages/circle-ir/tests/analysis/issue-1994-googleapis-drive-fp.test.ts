/**
 * cognium-dev#1994 — `drive.files.list` and similar googleapis HTTP clients are not
 * local path operations; java.nio.file.Files sinks must not match JS `.files` receivers.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

beforeAll(async () => {
  await initAnalyzer();
});

const DRIVE_AND_LOCAL = `import express from 'express';
import fs from 'node:fs';
import { google } from 'googleapis';
const app = express();
const drive = google.drive('v3');
app.get('/search', async (req, res) => {
  const q = String(req.query.q);
  const out = await drive.files.list({ q: \`fullText contains '\${q}'\`, pageSize: 10 });
  res.json(out.data);
});
app.get('/read', (req, res) => {
  const p = String(req.query.p);
  res.end(fs.readFileSync(p, 'utf8'));
});
`;

describe('#1994 googleapis drive client', () => {
  it('reports local fs but not drive.files.list in the same file', async () => {
    const r = await analyze(DRIVE_AND_LOCAL, 'drive.ts', 'typescript');
    const pathFlows = (r.taint.flows ?? []).filter((f) => f.sink_type === 'path_traversal');
    const sqlFlows = (r.taint.flows ?? []).filter((f) => f.sink_type === 'sql_injection');
    expect(sqlFlows).toHaveLength(0);
    expect(pathFlows.filter((f) => f.sink_line === 8)).toHaveLength(0);
    expect(pathFlows.filter((f) => f.sink_line === 13).length).toBeGreaterThan(0);
  });
});