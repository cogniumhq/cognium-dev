/**
 * A class method named `eval` is not the global `eval`.
 *
 * Tree-walking evaluators commonly name their dispatch method `eval`
 * (`this.eval(node)`, `evaluator.eval(expr)`). The classless JS/TS `eval`
 * code_injection sink matched those calls by name, so any tainted value that
 * reached such a method was reported as CWE-94. The global `eval(x)` and
 * `window.eval(x)` stay sinks, and so does `obj.eval(x)` on a receiver with no
 * evidence of a user class.
 *
 * The same fixture also holds a `String.raw` regex source built from request
 * data and a real SQL string concatenation, so one file shows the three
 * shapes together: only the true positives fire.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

async function flows(code: string, file = 'src/evaluator.ts'): Promise<string[]> {
  const ir = await analyze(code, file, 'typescript');
  const hits = ir.taint.flows
    .filter(f => f.sink_type === 'code_injection' || f.sink_type === 'sql_injection')
    .map(f => `${f.sink_type}@${f.sink_line}`);
  return [...new Set(hits)].sort();
}

const EVALUATOR = `import express from 'express';
const app = express();

export class Evaluator {
  constructor(private readonly env: Map<string, string>) {}
  eval(name: string): string | null {
    return this.env.get(name) ?? null;
  }
  assign(name: string, value: string): void {
    const v = this.eval(value);
    if (v) this.env.set(name, v);
  }
}
`;

describe('a class method named eval is not code injection', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('this.eval(...) inside the class that declares eval', async () => {
    const code = `${EVALUATOR}
app.get('/assign', (req, res) => {
  new Evaluator(new Map()).assign('k', String(req.query.v));
  res.send('ok');
});
`;
    expect(await flows(code)).toEqual([]);
  });

  it('an instance built with new, and a typed parameter, of that class', async () => {
    const code = `${EVALUATOR}
function lookup(ev: Evaluator, name: string): string | null {
  return ev.eval(name);
}
app.get('/lookup', (req, res) => {
  const evaluator = new Evaluator(new Map());
  res.json({ a: evaluator.eval(String(req.query.name)), b: lookup(evaluator, String(req.query.other)) });
});
`;
    expect(await flows(code)).toEqual([]);
  });

  it('a String.raw regex source built from request data is not SQL', async () => {
    const code = `import express from 'express';
const app = express();
app.get('/match', (req, res) => {
  const word = String(req.query.word);
  const re = new RegExp(String.raw\`\\\\b\${word}\\\\b\`, 'g');
  res.json({ hit: re.test('abc') });
});
`;
    expect(await flows(code)).toEqual([]);
  });

  it('the global eval, window.eval and SQL concatenation still fire in the same file', async () => {
    const code = `${EVALUATOR}
import mysql from 'mysql';
const db = mysql.createConnection({});
app.get('/calc', (req, res) => {
  const userInput = String(req.query.expr);
  res.send(String(eval(userInput)));
});
app.get('/calc2', (req, res) => {
  const userInput = String(req.query.expr);
  res.send(String(window.eval(userInput)));
});
app.delete('/x', (req, res) => {
  const sql = "DELETE FROM items WHERE id = '" + req.query.id + "'";
  db.query(sql);
  res.send('ok');
});
`;
    const lines = code.split('\n');
    const at = (needle: string): number => lines.findIndex(l => l.includes(needle)) + 1;
    expect(await flows(code)).toEqual([
      `code_injection@${at('String(eval(userInput))')}`,
      `code_injection@${at('window.eval(userInput)')}`,
      `sql_injection@${at('db.query(sql)')}`,
    ].sort());
  });

  it('eval on a receiver with no class evidence keeps the sink', async () => {
    const code = `${EVALUATOR}
declare const engine: any;
app.get('/run', (req, res) => {
  res.send(String(engine.eval(String(req.query.script))));
});
`;
    const lines = code.split('\n');
    const line = lines.findIndex(l => l.includes('engine.eval(')) + 1;
    expect(await flows(code)).toEqual([`code_injection@${line}`]);
  });
});
