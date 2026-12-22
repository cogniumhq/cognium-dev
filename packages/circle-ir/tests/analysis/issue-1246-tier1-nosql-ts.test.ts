/**
 * cognium-dev #1246 — Tier-1 TypeScript nosql (CWE-943) true positive from
 * typescript-vuln-demo (`src/tier1_nosql.ts`, `src/flow/tier1/nosql/v01_baseline_tp.ts`).
 * Gates-nightly reported this cell as fires→FN on 4.20.0; guard regression here.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer, generateFindings } from '../../src/index.js';

const hasNosqlFlow = (r: Awaited<ReturnType<typeof analyze>>) =>
  (r.taint.flows ?? []).some(f => f.sink_type === 'nosql_injection');

const hasFlowBackedNosqlFinding = (
  r: Awaited<ReturnType<typeof analyze>>,
  code: string,
  file: string,
) =>
  generateFindings(
    r.taint.sources,
    r.taint.sinks,
    r.dfg,
    file,
    code,
    'typescript',
    r.taint.sanitizers,
    r.types,
    r.taint.flows,
  ).some(f => f.type === 'nosql_injection' && f.verification.flow_backed === true);

const tier1Tp = `import express, { Request, Response } from 'express';
import { MongoClient } from 'mongodb';
const app = express();
const db = new MongoClient('mongodb://localhost').db('app');
app.post('/login', express.json(), (req: Request, res: Response) => {
  const user = req.body.user;
  db.collection('users').findOne({ user, active: true }).then((u) => res.json(u));
});
export default app;
`;

const v01BaselineTp = `import express, { Request, Response } from 'express';
import { MongoClient } from 'mongodb';
const app = express();
const db = new MongoClient('mongodb://localhost').db('app');
app.post('/login', express.json(), (req: Request, res: Response) => {
  db.collection('users').findOne({ user: req.body.user, active: true });
});
export default app;
`;

describe('#1246 tier-1 TypeScript nosql (typescript-vuln-demo parity)', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('tier1_nosql.ts: http_body → findOne value-bound filter keeps nosql flow', async () => {
    const r = await analyze(tier1Tp, 'tier1_nosql.ts', 'typescript');
    expect(hasNosqlFlow(r)).toBe(true);
    expect(hasFlowBackedNosqlFinding(r, tier1Tp, 'tier1_nosql.ts')).toBe(true);
  });

  it('v01_baseline_tp.ts: inline req.body.user in filter object keeps nosql flow', async () => {
    const r = await analyze(v01BaselineTp, 'v01_baseline_tp.ts', 'typescript');
    expect(hasNosqlFlow(r)).toBe(true);
    expect(hasFlowBackedNosqlFinding(r, v01BaselineTp, 'v01_baseline_tp.ts')).toBe(true);
  });
});