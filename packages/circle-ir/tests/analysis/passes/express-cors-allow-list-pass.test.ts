
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const hits = (r: Awaited<ReturnType<typeof analyze>>) =>
  (r.findings ?? []).filter((f) => f.rule_id === 'express-cors-allow-list');
const on = { expressCorsAllowList: true };
const head = "const cors = require('cors');\n";

describe('ExpressCorsAllowListPass (CWE-942, opt-in)', () => {
  it('emits nothing when the option is omitted', async () => {
    const r = await analyze(head + 'app.use(cors());\n', 'a.js', 'javascript');
    expect(hits(r)).toHaveLength(0);
  });

  it('respects disabledPasses when the option is on', async () => {
    const r = await analyze(head + 'app.use(cors());\n', 'a.js', 'javascript', {
      expressCorsAllowList: true,
      disabledPasses: ['express-cors-allow-list'],
    });
    expect(hits(r)).toHaveLength(0);
  });

  it('reports cors() with no options', async () => {
    const r = await analyze(head + 'app.use(cors());\n', 'a.js', 'javascript', on);
    expect(hits(r).map((f) => f.line)).toEqual([2]);
  });

  it('reports cors({})', async () => {
    const r = await analyze(head + 'app.use(cors({}));\n', 'a.js', 'javascript', on);
    expect(hits(r)).toHaveLength(1);
  });

  it('reports origin: true', async () => {
    const r = await analyze(head + 'app.use(cors({ origin: true }));\n', 'a.js', 'javascript', on);
    expect(hits(r)).toHaveLength(1);
  });

  it("reports origin: '*'", async () => {
    const r = await analyze(head + "app.use(cors({ origin: '*' }));\n", 'a.js', 'javascript', on);
    expect(hits(r)).toHaveLength(1);
  });

  it('quiet for an explicit origin allow-list', async () => {
    const code = head + "app.use(cors({ origin: ['https://app.example'] }));\napp.use(cors({ origin: 'https://app.example' }));\n";
    const r = await analyze(code, 'a.js', 'javascript', on);
    expect(hits(r)).toHaveLength(0);
  });

  it('quiet for origin: false and a function origin', async () => {
    const code = head + 'app.use(cors({ origin: false }));\napp.use(cors({ origin: function (o, cb) { cb(null, true); } }));\n';
    const r = await analyze(code, 'a.js', 'javascript', on);
    expect(hits(r)).toHaveLength(0);
  });

  it('quiet when the file does not load the cors package', async () => {
    const r = await analyze('app.use(cors());\n', 'a.js', 'javascript', on);
    expect(hits(r)).toHaveLength(0);
  });

  it('quiet when the origin cannot be read', async () => {
    const cases = [
      head + 'app.use(cors({ origin, credentials: true }));\n',
      head + 'app.use(cors({ ...corsOptions }));\n',
      head + 'app.use(cors({ "origin": ["https://a"] }));\n',
    ];
    for (const code of cases) {
      const r = await analyze(code, 'a.js', 'javascript', on);
      expect(hits(r)).toHaveLength(0);
    }
  });

  it('ignores cors() in comments and strings', async () => {
    const cases = [
      head + "// app.use(cors());\napp.use(cors({ origin: 'https://app.example' }));\n",
      head + '/* old: cors() */\n',
      head + 'console.log("call cors() first");\n',
    ];
    for (const code of cases) {
      const r = await analyze(code, 'a.js', 'javascript', on);
      expect(hits(r)).toHaveLength(0);
    }
  });

  it('reports a TypeScript import of cors with no options', async () => {
    const r = await analyze("import cors from 'cors';\napp.use(cors());\n", 'a.ts', 'typescript', on);
    expect(hits(r).map((f) => f.line)).toEqual([2]);
  });
});
