/** JavaScript: values that cross a line break or an object field, and checks and settings that hold. */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, analyzeProject, initAnalyzer } from '../../src/index.js';

beforeAll(async () => { await initAnalyzer(); });

const flows = async (code: string): Promise<string[]> =>
  ((await analyze(code, 'routes/a.js', 'javascript')).taint.flows ?? []).map(f => f.sink_type as string);

describe('a value that starts on the line below its name', () => {
  const project = async (text: string): Promise<boolean> => {
    const r = await analyzeProject([
      { filePath: 'src/db.js', language: 'javascript', code: `const { Pool } = require("pg");
const pool = new Pool();
function search(q) {
  const sql =
    ${text};
  return pool.query(sql);
}
module.exports = { search };
` },
      { filePath: 'src/routes.js', language: 'javascript', code: `const express = require("express");
const db = require("./db");
const router = express.Router();
router.get("/s", async (req, res) => {
  const q = req.query.q;
  res.json(await db.search(q));
});
module.exports = router;
` },
    ], {});
    return (r.taint_paths ?? []).some(p => p.sink.type === 'sql_injection' && p.sink.line === 6);
  };
  it('is followed to the query', async () => {
    expect(await project(`"SELECT * FROM t WHERE name LIKE '%" + q + "%'"`)).toBe(true);
    expect(await project(`"SELECT * FROM t WHERE name IS NOT NULL"`)).toBe(false);
  });
});

describe('a request value set as a field of the query object', () => {
  const route = (body: string): string => `const express = require("express");
const { MongoClient } = require("mongodb");
const client = new MongoClient("mongodb://127.0.0.1");
const router = express.Router();
router.get("/m", async (req, res) => {
  const col = client.db().collection("meta");
  const query = {};
  ${body}
  const docs = await col.find(query).toArray();
  res.json({ docs });
});
module.exports = router;
`;
  it.each([
    ['as it came', 'query.origin = req.query.origin;', true],
    ['behind a test that it is there', 'if (req.query.origin) query.origin = req.query.origin;', true],
    ['through a local', 'const origin = req.query.origin;\n  if (origin) query.origin = origin;', true],
    ['as a text', 'query.origin = String(req.query.origin);', false],
    ['after a test of its type', 'if (typeof req.query.origin === "string") query.origin = req.query.origin;', false],
    ['through a local of a tested type', 'const origin = req.query.origin;\n  if (typeof origin === "string") query.origin = origin;', false],
    ['into another object', 'const page = {};\n  page.origin = req.query.origin;', false],
  ])('%s', async (_name, body, reported) => {
    expect((await flows(route(body))).includes('nosql_injection')).toBe(reported);
  });
});

describe('a file name that has to be one of the values of an object', () => {
  const route = (list: string, more = ''): string => `const express = require("express");
const path = require("path");
const fs = require("fs");
const DOCS = { first: "a.md", second: "b.md" };
const router = express.Router();
${more}
router.get("/d/:file", (req, res) => {
  const file = req.params.file;
  if (!${list}.includes(file)) {
    return res.status(404).end();
  }
  fs.readFile(path.join(__dirname, "docs", file), "utf8", (err, text) => res.end());
});
module.exports = router;
`;
  it('is a name the program knows', async () => {
    expect(await flows(route('Object.values(DOCS)'))).not.toContain('path_traversal');
    expect(await flows(route('Object.values(DOCS)', 'router.post("/d", (req, res) => { DOCS[req.body.id] = req.body.file; res.end(); });'))).toContain('path_traversal');
    expect(await flows(route('Object.values(req.query)'))).toContain('path_traversal');
  });
});

describe('the answer of a request is no part of its address', () => {
  const route = (bind: string, url: string, more = ''): string => `const express = require("express");
${bind}
const router = express.Router();
${more}
router.get("/t", async (req, res) => {
  const text = await fetch(${url}, { method: "PUT" }).then(r => r.text());
  res.type("text").send(text);
});
module.exports = router;
`;
  it('when a setting of the program names the host', async () => {
    expect(await flows(route('const config = require("../config");', 'config.apiUrl + "/token"'))).not.toContain('ssrf');
    expect(await flows(route('import config from "../config.js";', 'config.apiUrl + "/token"'))).not.toContain('ssrf');
    expect(await flows(route('const config = require("../config");', 'config.apiUrl + "/token"', 'config.apiUrl = pick();'))).toContain('ssrf');
    expect(await flows(route('const config = require("../config");', 'req.query.url'))).toContain('ssrf');
  });
});

describe('the secret of a session', () => {
  const rules = async (value: string, file = 'config.js'): Promise<string[]> =>
    ((await analyze(`module.exports = {\n  secret: ${value},\n};\n`, file, 'javascript')).findings ?? []).map(f => f.rule_id);
  it('with a value from the code in place of the setting', async () => {
    expect(await rules('process.env.SESSION_SECRET || "shop-dev-secret"')).toContain('hardcoded-credential');
    expect(await rules('process.env.JWT_SECRET ?? "shop-dev-secret"')).toContain('hardcoded-credential');
    expect(await rules('process.env.SESSION_SECRET || crypto.randomBytes(32)')).not.toContain('hardcoded-credential');
    expect(await rules('process.env.SESSION_NAME || "shop-dev-secret"')).not.toContain('hardcoded-credential');
    expect(await rules('process.env.SESSION_SECRET || "shop-dev-secret"', 'test/config.js')).not.toContain('hardcoded-credential');
  });
});
