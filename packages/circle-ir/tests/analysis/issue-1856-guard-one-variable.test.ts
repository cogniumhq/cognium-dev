/**
 * cognium-dev#1856 — a JS/TS reject guard cleans only the value it tests and
 * plain aliases of it. `if (!/^[a-z]+$/.test(n)) return …` above a sink that
 * also reads an unchecked `m` must not hide the flow of `m`; the flow of `n`
 * stays clean. Handlers that check every value they use stay clean.
 */

import { describe, it, beforeAll, expect } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';
import { jsCodeLines, jsGuardCoveredLines, jsReadsName, jsWithoutFunctions } from '../../src/analysis/js-guard-lines.js';

const HEAD = `const express = require('express');
const db = require('./db');
const { exec } = require('child_process');
const validator = require('validator');
const z = require('zod');
const ALLOWED_TOOLS = new Set(['ls', 'pwd']);
const ALLOWED_COMMANDS = ['ls', 'pwd'];
const app = express();
`;

/** An express handler reading `n` and `m` from the query, with `body` below. */
const handler = (body: string): string => `${HEAD}app.get('/x', (req, res) => {
  const n = req.query.n;
  const m = req.query.m;
${body}
});
`;

type Result = Awaited<ReturnType<typeof analyze>>;
const flowsOf = (r: Result, type: string) => (r.taint.flows ?? []).filter(f => f.sink_type === type);
const sourceVars = (r: Result, type: string) => flowsOf(r, type).map(f => f.path[0]?.variable);

const SQL_GUARD = "  if (!/^[a-z]+$/.test(n)) return res.status(400).end();";

describe('cognium-dev #1856 a guard on one value hides no other', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  describe('reported: an unchecked value beside the checked one', () => {
    const cases: Array<[string, string, string]> = [
      ['the issue: only m reaches the query', 'sql_injection',
        `${SQL_GUARD}\n  db.query("SELECT * FROM t WHERE n = '" + m + "'");`],
      ['n and m both reach the query', 'sql_injection',
        `${SQL_GUARD}\n  db.query("SELECT * FROM t WHERE n = '" + n + "' AND m = '" + m + "'");`],
      ['xss: n and m in one response', 'xss',
        `${SQL_GUARD}\n  res.send('<p>' + n + m + '</p>');`],
      ['command: regex guard, m beside n', 'command_injection',
        `${SQL_GUARD}\n  exec('ls ' + n + ' ' + m);`],
      ['command: Set allowlist, m beside n', 'command_injection',
        "  if (!ALLOWED_TOOLS.has(n)) return res.status(400).end();\n  exec(n + ' ' + m);"],
      ['command: array allowlist includes, m beside n', 'command_injection',
        "  if (!ALLOWED_COMMANDS.includes(n)) return res.status(400).end();\n  exec(n + ' ' + m);"],
      ['command: indexOf allowlist, m beside n', 'command_injection',
        "  if (ALLOWED_COMMANDS.indexOf(n) < 0) return res.status(400).end();\n  exec(n + ' ' + m);"],
      ['literal-array includes guard, m in the query', 'sql_injection',
        "  if (!['a', 'b'].includes(n)) return res.status(400).end();\n  db.query(\"SELECT * FROM t WHERE n = '\" + m + \"'\");"],
      ['throw instead of return', 'sql_injection',
        "  if (!/^[a-z]+$/.test(n)) throw new Error('bad');\n  db.query(\"SELECT * FROM t WHERE n = '\" + m + \"'\");"],
      ['block-form guard', 'sql_injection',
        "  if (!/^[a-z]+$/.test(n)) {\n    res.status(400).end();\n    return;\n  }\n  db.query(\"SELECT * FROM t WHERE n = '\" + m + \"'\");"],
      ['request read inline beside n', 'sql_injection',
        `${SQL_GUARD}\n  db.query("SELECT * FROM t WHERE n = '" + n + "' AND m = '" + req.query.m + "'");`],
      ['n reassigned from m after the guard', 'sql_injection',
        `${SQL_GUARD}\n  let k = n;\n  k = m;\n  db.query("SELECT * FROM t WHERE n = '" + k + "'");`],
      ['a value made of n and m', 'sql_injection',
        `${SQL_GUARD}\n  const q = n + m;\n  db.query("SELECT * FROM t WHERE n = '" + q + "'");`],
      ['m added to a guarded value', 'sql_injection',
        `${SQL_GUARD}\n  let q = n;\n  q += m;\n  db.query("SELECT * FROM t WHERE n = '" + q + "'");`],
      ['zod guard on n, m in the query', 'sql_injection',
        "  const p = z.string().regex(/^[a-z]+$/).safeParse(n);\n  if (!p.success) return res.status(400).end();\n  db.query(\"SELECT * FROM t WHERE n = '\" + p.data + \"' AND m = '\" + m + \"'\");"],
      ['guard on a property, sink on another property', 'sql_injection',
        "  if (!/^[a-z]+$/.test(req.query.n)) return res.status(400).end();\n  db.query(\"SELECT * FROM t WHERE m = '\" + req.query.m + \"'\");"],
    ];
    for (const [name, type, body] of cases) {
      it(name, async () => {
        const r = await analyze(handler(body), 'h.js', 'javascript');
        expect(flowsOf(r, type).length).toBeGreaterThan(0);
        // The flow of the checked `n` alone stays clean; `q = n + m` carries both.
        if (!body.includes('q = n + m')) expect(sourceVars(r, type)).not.toContain('n');
      });
    }

    it('destructured n and m', async () => {
      const code = `${HEAD}app.get('/x', (req, res) => {
  const { n, m } = req.query;
  if (!/^[a-z]+$/.test(n)) return res.status(400).end();
  db.query("SELECT * FROM t WHERE n = '" + n + "' AND m = '" + m + "'");
});
`;
      const r = await analyze(code, 'h.js', 'javascript');
      // One source line defines both names; the flow stays whichever it lists.
      expect(flowsOf(r, 'sql_injection').length).toBeGreaterThan(0);
    });

    it('a guard in one handler does not clean the same name in another', async () => {
      const code = `${HEAD}app.get('/a', (req, res) => {
  const n = req.query.n;
  if (!/^[a-z]+$/.test(n)) return res.status(400).end();
  db.query("SELECT * FROM t WHERE n = '" + n + "'");
});
app.get('/b', (req, res) => {
  const n = req.query.n;
  db.query("SELECT * FROM t WHERE n = '" + n + "'");
});
`;
      const r = await analyze(code, 'h.js', 'javascript');
      expect([...new Set(flowsOf(r, 'sql_injection').map(f => f.sink_line))]).toEqual([16]);
    });
  });

  describe('reported: a sink call over several lines, and values the guard no longer holds', () => {
    const cases: Array<[string, string, string]> = [
      ['m on the line after the call, n on the last', 'sql_injection',
        `${SQL_GUARD}\n  db.query(\n    "SELECT * FROM t WHERE a = '" + m + "'" +\n    " ORDER BY " + n\n  );`],
      ['n on the line after the call, m on the last', 'sql_injection',
        `${SQL_GUARD}\n  db.query(\n    "SELECT * FROM t ORDER BY " + n +\n    " WHERE a = '" + m + "'"\n  );`],
      ['a multi-line template, m before n', 'sql_injection',
        `${SQL_GUARD}\n  db.query(\`\n    SELECT * FROM t\n    WHERE a = '\${m}'\n    ORDER BY \${n}\`);`],
      ['a multi-line template, n before m', 'sql_injection',
        `${SQL_GUARD}\n  db.query(\`SELECT * FROM t\n    ORDER BY \${n}\n    WHERE a = '\${m}'\`);`],
      ['a multi-line template in a response', 'xss',
        `${SQL_GUARD}\n  res.send(\`<ul class="\${n}">\n    <li>\${m}</li>\n  </ul>\`);`],
      ['n replaced in an if without braces', 'sql_injection',
        `  let k = req.query.k;\n  if (!/^[a-z]+$/.test(k)) return res.status(400).end();\n  if (req.query.z) k = req.query.z;\n  db.query('SELECT * FROM t ORDER BY ' + k);`],
      ['n replaced in an if block', 'sql_injection',
        `  let k = req.query.k;\n  if (!/^[a-z]+$/.test(k)) return res.status(400).end();\n  if (req.query.z) { k = req.query.z; }\n  db.query('SELECT * FROM t ORDER BY ' + k);`],
      ['n replaced by object destructuring', 'sql_injection',
        `  let k = req.query.k;\n  if (!/^[a-z]+$/.test(k)) return res.status(400).end();\n  ({ k } = req.body);\n  db.query('SELECT * FROM t ORDER BY ' + k);`],
      ['n replaced by array destructuring', 'sql_injection',
        `  let k = req.query.k;\n  if (!/^[a-z]+$/.test(k)) return res.status(400).end();\n  [k] = req.body.list;\n  db.query('SELECT * FROM t ORDER BY ' + k);`],
      ['n decoded after a check that lets % through', 'sql_injection',
        `  let k = req.query.k;\n  if (!/^[a-z%0-9]+$/.test(k)) return res.status(400).end();\n  k = decodeURIComponent(k);\n  db.query("SELECT * FROM t WHERE a = '" + k + "'");`],
      ...[String.raw`[!-~]`, String.raw`[ -z]`, String.raw`[#-&a-z]`, String.raw`[\x20-\x7e]`, String.raw`[\w\x25]`,
        String.raw`(?:[a-z]|\u0025)`, String.raw`[a-z\D]`, String.raw`[^']`].map((cls): [string, string, string] => [
        `n decoded after a check whose ${cls} may let % through`, 'sql_injection',
        `  let k = req.query.k;\n  if (!/^${cls}+$/.test(k)) return res.status(400).end();\n  k = decodeURIComponent(k);\n  db.query("SELECT * FROM t WHERE a = '" + k + "'");`]),
      ['an alias of n made before the guard, then extended', 'sql_injection',
        `  let v = n;\n  v = v + req.query.raw;\n${SQL_GUARD}\n  db.query("SELECT * FROM t WHERE a = '" + v + "'");`],
      ['a value built over two lines before the call', 'sql_injection',
        `${SQL_GUARD}\n  const sql = "SELECT * FROM t ORDER BY " + n +\n    " WHERE a = '" + m + "'";\n  db.query(sql);`],
      ['m read from a header with req.get', 'sql_injection',
        `  const h = req.get('x-m');\n${SQL_GUARD}\n  db.query("SELECT * FROM t ORDER BY " + n + " WHERE a = '" + h + "'");`],
      ['a callback parameter that shadows n', 'sql_injection',
        `${SQL_GUARD}\n  [n, m].forEach((n) => db.query('SELECT * FROM t ORDER BY ' + n));`],
    ];
    for (const [name, type, body] of cases) {
      it(name, async () => {
        const r = await analyze(handler(body), 'h.js', 'javascript');
        expect(flowsOf(r, type).length).toBeGreaterThan(0);
      });
    }

    it('a local constant named like a request value of another handler stays clean', async () => {
      const code = `${HEAD}app.get('/a', (req, res) => { const limit = req.query.limit; res.json({ limit }); });
app.get('/b', (req, res) => {
  const n = req.query.n;
  const limit = 10;
${SQL_GUARD}
  db.query('SELECT * FROM t ORDER BY ' + n + ' LIMIT ' + limit);
});
`;
      const r = await analyze(code, 'h.js', 'javascript');
      expect(flowsOf(r, 'sql_injection')).toHaveLength(0);
    });

    it('a call over several lines with every value checked stays clean', async () => {
      const body = `${SQL_GUARD}\n  if (!/^[0-9]+$/.test(m)) return res.status(400).end();\n  db.query(\n    "SELECT * FROM t WHERE a = " + m +\n    " ORDER BY " + n\n  );`;
      const r = await analyze(handler(body), 'h.js', 'javascript');
      expect(flowsOf(r, 'sql_injection')).toHaveLength(0);
    });
  });

  describe('the body of a callback is not part of the call', () => {
    const quiet: Array<[string, string, string]> = [
      ['a call over two lines with a callback', 'sql_injection',
        `${SQL_GUARD}\n  db.query("SELECT * FROM t ORDER BY " + n +\n    " LIMIT 5", (err, rows) => {\n    res.json(rows);\n  });`],
      ['a callback body that compares with m', 'sql_injection',
        `${SQL_GUARD}\n  db.query("SELECT * FROM t ORDER BY " + n, (err, rows) => {\n    res.json(rows.filter((r) => r.a === m));\n  });`],
      ['a callback body that reads req.query.page', 'sql_injection',
        `${SQL_GUARD}\n  db.query("SELECT * FROM t ORDER BY " + n, (err, rows) => {\n    if (err) return res.status(500).end();\n    res.json({ rows, page: req.query.page });\n  });`],
      ['a callback body that reads req.user', 'sql_injection',
        `${SQL_GUARD}\n  db.query("SELECT * FROM t ORDER BY " + n, (err, rows) => {\n    res.render('list', { rows, user: req.user });\n  });`],
      ['exec with a callback body that uses m.length', 'command_injection',
        `${SQL_GUARD}\n  exec('wc -l ' + n + '.txt', (err, out) => {\n    res.type('text').send(out + m.length);\n  });`],
      ['a function expression as the callback', 'sql_injection',
        `${SQL_GUARD}\n  db.query("SELECT * FROM t ORDER BY " + n, function (err, rows) {\n    res.json({ rows, m });\n  });`],
      ['a callback chained after the call', 'sql_injection',
        `${SQL_GUARD}\n  db.query("SELECT * FROM t ORDER BY " + n).then((rows) => {\n    res.json({ rows, m });\n  });`],
      ['a method of an options object', 'sql_injection',
        `${SQL_GUARD}\n  db.query({ sql: "SELECT * FROM t ORDER BY " + n, done() {\n    res.json({ m });\n  } });`],
      ['an arrow set as a property of an options object', 'sql_injection',
        `${SQL_GUARD}\n  db.query({ sql: "SELECT * FROM t ORDER BY " + n, cb: (e, rows) => {\n    res.json({ rows, m });\n  } });`],
      ['an async arrow as the callback', 'sql_injection',
        `${SQL_GUARD}\n  db.query("SELECT * FROM t ORDER BY " + n, async (err, rows) => {\n    res.json({ rows, m });\n  });`],
      ['cognium-dev#1877: a callback wrapped in another call', 'sql_injection',
        `${SQL_GUARD}\n  db.query("SELECT * FROM t ORDER BY " + n, wrap((err, rows) => {\n    res.json({ rows, m });\n  }));`],
      ['the callback of a call inside a promise', 'sql_injection',
        `${SQL_GUARD}\n  await new Promise((resolve) => db.query("SELECT * FROM t ORDER BY " + n, (e, rows) => {\n    resolve(rows + m);\n  }));`],
    ];
    for (const [name, type, body] of quiet) {
      it(`quiet: ${name}`, async () => {
        const r = await analyze(handler(body), 'h.js', 'javascript');
        expect(flowsOf(r, type)).toHaveLength(0);
      });
    }

    it('reported: m in an argument beside the callback', async () => {
      const body = `${SQL_GUARD}\n  db.query("SELECT * FROM t ORDER BY " + n +\n    " WHERE a = '" + m + "'", (err, rows) => {\n    res.json(rows);\n  });`;
      const r = await analyze(handler(body), 'h.js', 'javascript');
      expect(flowsOf(r, 'sql_injection').length).toBeGreaterThan(0);
    });

    const reported: Array<[string, string]> = [
      ['a function passed to a call inside an argument, over several lines',
        `${SQL_GUARD}\n  db.query(\n    "SELECT * FROM t ORDER BY " + n + " WHERE a IN (" +\n    ids.map((i) => {\n      return "'" + i + m + "'";\n    }).join() + ")"\n  );`],
      ['a function expression passed to a call inside an argument',
        `${SQL_GUARD}\n  db.query("SELECT * FROM t WHERE a IN (" +\n    ids.map(function (i) { return "'" + i + m + "'"; }).join() + ") ORDER BY " + n);`],
      ['an arrow with an expression body inside an argument',
        `${SQL_GUARD}\n  db.query("SELECT * FROM t ORDER BY " + n + " WHERE a IN (" +\n    ids.map((i) => "'" + i + m + "'").join() + ")");`],
      ['a function passed to a call inside an argument, opened on the call line',
        `${SQL_GUARD}\n  db.query("SELECT * FROM t ORDER BY " + n + ids.map((i) => {\n    return i + m;\n  }).join());`],
      ['an arrow invoked at once as the argument',
        `${SQL_GUARD}\n  db.query((() => {\n    return "SELECT * FROM t ORDER BY " + n + " WHERE a = '" + m + "'";\n  })());`],
      ['a function invoked at once inside the argument',
        `${SQL_GUARD}\n  db.query("SELECT * FROM t ORDER BY " + n + (function () {\n    return " WHERE a = '" + m + "'";\n  })());`],
      ['a function invoked at once in an options object',
        `${SQL_GUARD}\n  db.query({ text: (() => {\n    return "SELECT * FROM t ORDER BY " + n + m;\n  })() });`],
      ['an async function passed to a call inside an argument',
        `${SQL_GUARD}\n  db.query("SELECT * FROM t ORDER BY " + n + (await Promise.all(ids.map(async (i) => {\n    return i + m;\n  }))).join());`],
      ['the second of two calls, with a function inside its argument',
        `${SQL_GUARD}\n  db.query("SELECT 1", () => res.end()) || db.query("SELECT * FROM t ORDER BY " + n + ids.map((i) => {\n    return m;\n  }).join());`],
      ['m in the arguments of a call inside a promise',
        `${SQL_GUARD}\n  await new Promise((resolve) => db.query("SELECT * FROM t ORDER BY " + n +\n    m, (e, rows) => resolve(rows)));`],
    ];
    for (const [name, body] of reported) {
      it(`reported: ${name}`, async () => {
        const r = await analyze(handler(`  const ids = [1, 2];\n${body}`), 'h.js', 'javascript');
        expect(flowsOf(r, 'sql_injection').length).toBeGreaterThan(0);
      });
    }

    it('reported: a sink inside a callback written on the call line', async () => {
      const body = `${SQL_GUARD}\n  db.query("SELECT * FROM t ORDER BY " + n, () => res.send('<p>' + m + '</p>'));`;
      const r = await analyze(handler(body), 'h.js', 'javascript');
      expect(flowsOf(r, 'xss').length).toBeGreaterThan(0);
    });
  });

  describe('one set of unchecked values for every guard, and members named like keywords', () => {
    const ALLOW = "  if (!ALLOWED_TOOLS.has(n)) return res.status(400).end();";
    const commandCases: Array<[string, string, boolean]> = [
      ['a header read with req.get beside a command allowlist', `  const h = req.get('x-m');\n${ALLOW}\n  exec(n + ' ' + h);`, true],
      ['a header read with req.header beside a command allowlist', `  const h = req.header('x-m');\n${ALLOW}\n  exec(n + ' ' + h);`, true],
      ['a header read with req.header beside a pattern check', `  const h = req.header('x-m');\n${SQL_GUARD}\n  exec(n + ' ' + h);`, true],
      ['a constant beside a command allowlist', `  const h = '-l';\n${ALLOW}\n  exec(n + ' ' + h);`, false],
    ];
    // A handler that reads only `n` from the query: the header is its one other value.
    const onlyN = (body: string): string => `${HEAD}app.get('/x', (req, res) => {\n  const n = req.query.n;\n${body}\n  res.end();\n});\n`;
    for (const [name, body, reported] of commandCases) {
      it(`${reported ? 'reported' : 'quiet'}: ${name}`, async () => {
        const r = await analyze(onlyN(body), 'h.js', 'javascript');
        if (reported) expect(flowsOf(r, 'command_injection').length).toBeGreaterThan(0);
        else expect(flowsOf(r, 'command_injection')).toHaveLength(0);
      });
    }

    // #1881: the header read is typed, or not the first declarator of its line.
    const declared: Array<[string, string, boolean]> = [
      ['a typed header', "const n = req.query.n as string;\n  const h: string = req.get('x-m');", true],
      ['a typed header with a comma in its type', "const n = req.query.n as string;\n  const h: Record<string, string> = req.get('x-m');", true],
      ['a header with a function type before it', "const n = req.query.n as string;\n  const f: (a: string) => string = String, h = req.get('x-m');", true],
      ['the second declarator', "const n = req.query.n, h = req.get('x-m');", true],
      ['the second declarator, typed', "const n: string = req.query.n, h: string = req.get('x-m');", true],
      ['the third declarator, after one without a value', "let n = req.query.n, k, h = req.header('x-m');", true],
      ['a declarator after strings with a comma and a bracket', "const n = req.query.n, sep = ', (', h = req.get('x-m');", true],
      ['a declarator after a call with several arguments', "const n = pick(req.query.n, 1), h = req.get('x-m');", true],
      ['a declarator on a line of its own', "const n = req.query.n,\n    h: string = req.get('x-m');", true],
      ['a constant beside a header that is not in the command', "const n = req.query.n, h = '-l', o = req.get('x-m');\n  log(o);", false],
      ['a constant with the read in a string', "const n = req.query.n, h = '-l', o = \"req.get('x-m')\";", false],
    ];
    for (const [name, lines, reported] of declared) {
      it(`${reported ? 'reported' : 'quiet'}: ${name} beside a command allowlist (#1881)`, async () => {
        const code = `${HEAD}app.get('/x', (req, res) => {\n  ${lines}\n${ALLOW}\n  exec(n + ' ' + h);\n  res.end();\n});\n`;
        const r = await analyze(code, 'h.ts', 'typescript');
        if (reported) expect(flowsOf(r, 'command_injection').length).toBeGreaterThan(0);
        else expect(flowsOf(r, 'command_injection')).toHaveLength(0);
      });
    }

    const quiet: Array<[string, string]> = [
      ['a .catch after .then that reads req.url', `${SQL_GUARD}\n  db.query("SELECT * FROM t ORDER BY " + n).then((rows) => {\n    res.json(rows);\n  }).catch((err) => {\n    logger.error(req.url, err);\n    res.status(500).end();\n  });`],
      ['a .catch that reads m', `${SQL_GUARD}\n  db.query("SELECT * FROM t ORDER BY " + n).catch((err) => {\n    res.json({ m });\n  });`],
      ['a .finally that reads req.query.page', `${SQL_GUARD}\n  db.query("SELECT * FROM t ORDER BY " + n).finally(() => {\n    res.json({ page: req.query.page });\n  });`],
      ['a callback whose first line makes a call of its own', `${SQL_GUARD}\n  db.query("SELECT * FROM t ORDER BY " + n, (e, rows) => { audit(rows);\n    res.json({ rows, m });\n  });`],
    ];
    for (const [name, body] of quiet) {
      it(`quiet: ${name}`, async () => {
        const r = await analyze(handler(body), 'h.js', 'javascript');
        expect(flowsOf(r, 'sql_injection')).toHaveLength(0);
      });
    }

    it('reported: m on the second line of an awaited call in a try block', async () => {
      const body = `${SQL_GUARD}\n  try {\n    const rows = await db.query("SELECT * FROM t ORDER BY " + n +\n      " AND a = '" + m + "'");\n    res.json(rows);\n  } catch (err) {\n    res.end();\n  }`;
      const r = await analyze(handler(body), 'h.js', 'javascript');
      expect(flowsOf(r, 'sql_injection').length).toBeGreaterThan(0);
    });

    it('quiet: a TypeScript callback with type parameters and a trailing comma', async () => {
      const code = handler(`${SQL_GUARD}\n  conn.query("SELECT * FROM t ORDER BY " + n, <T,>(err: Error, rows: T[]) => {\n    res.json({ rows, m });\n  });`);
      const r = await analyze(code, 'h.ts', 'typescript');
      expect(flowsOf(r, 'sql_injection')).toHaveLength(0);
    });
  });

  describe('TypeScript: type arguments, return types and optional calls', () => {
    const TS_HEAD = `${HEAD}app.get('/x', async (req: Request, res: Response): Promise<void> => {
  const n = req.query.n as string;
  const m = req.query.m as string;
  const ids: number[] = [1, 2];
${SQL_GUARD}
`;
    const ts = (body: string): string => `${TS_HEAD}${body}\n});\n`;
    const quiet: Array<[string, string]> = [
      ['a call with type arguments', `  conn.query<RowDataPacket[]>("SELECT * FROM t ORDER BY " + n, (err, rows) => {\n    res.json({ rows, m });\n  });`],
      ['a call with type arguments over two lines', `  conn.query<RowDataPacket[]>("SELECT * FROM t ORDER BY " + n +\n    " LIMIT 5", (err, rows) => {\n    res.json({ rows, page: req.query.page });\n  });`],
      ['nested type arguments', `  db.query<Map<string, { a: number[] }>>("SELECT * FROM t ORDER BY " + n, (err, rows) => {\n    res.json({ rows, m });\n  });`],
      ['a tuple type argument', `  db.query<[Row, Field[]]>("SELECT * FROM t ORDER BY " + n, (err, rows) => {\n    res.json({ rows, m });\n  });`],
      ['a callback with a return type', `  db.query("SELECT * FROM t ORDER BY " + n, (err: Error | null, rows: any[]): void => {\n    res.json({ rows, m });\n  });`],
      ['an async callback with a return type', `  db.query("SELECT * FROM t ORDER BY " + n, async (err: Error | null, rows: Row[]): Promise<void> => {\n    res.json({ rows, m });\n  });`],
      ['a generic callback', `  db.query("SELECT * FROM t ORDER BY " + n, <T>(err: Error | null, rows: T[]): void => {\n    res.json({ rows, m });\n  });`],
      ['a function expression with a return type', `  db.query("SELECT * FROM t ORDER BY " + n, function (err: Error | null, rows: Row[]): void {\n    res.json({ rows, m });\n  });`],
      ['a method with a return type in an options object', `  db.query({ sql: "SELECT * FROM t ORDER BY " + n, done(): void {\n    res.json({ m });\n  } });`],
      ['optional chaining', `  db?.query?.("SELECT * FROM t ORDER BY " + n, (err, rows) => {\n    res.json({ rows, m });\n  });`],
      ['a non-null assertion', `  db!.query("SELECT * FROM t ORDER BY " + n, (err, rows) => {\n    res.json({ rows, m });\n  });`],
      ['typed callbacks inside a promise', `  await new Promise((resolve: (v: unknown) => void): void => db.query<Map<string, { a: number[] }>>("SELECT * FROM t ORDER BY " + n, (e: Error | null, r: Row[]): void => {\n    resolve(r + m);\n  }));`],
    ];
    for (const [name, body] of quiet) {
      it(`quiet: ${name}`, async () => {
        const r = await analyze(ts(body), 'h.ts', 'typescript');
        expect(flowsOf(r, 'sql_injection')).toHaveLength(0);
      });
    }

    const reported: Array<[string, string]> = [
      ['a typed function inside an argument of a call with type arguments', `  db.query<Row[]>("SELECT * FROM t ORDER BY " + n + ids.map((i: number): string => {\n    return i + m;\n  }).join());`],
      ['m beside a typed callback', `  db.query<Row[]>("SELECT * FROM t ORDER BY " + n +\n    " WHERE a = '" + m + "'", (err: Error | null, rows: Row[]): void => {\n    res.json(rows);\n  });`],
      ['m after a callback, with optional chaining', `  db?.query?.("SELECT * FROM t ORDER BY " + n, (err, rows) => {\n    res.json(rows);\n  }, "x" + m);`],
    ];
    for (const [name, body] of reported) {
      it(`reported: ${name}`, async () => {
        const r = await analyze(ts(body), 'h.ts', 'typescript');
        expect(flowsOf(r, 'sql_injection').length).toBeGreaterThan(0);
      });
    }

    it('a comparison before a group is no call with type arguments', () => {
      const strip = (text: string): string => jsWithoutFunctions(text, text.indexOf('\n'));
      const typeArgs = strip('x = a<b>(n, () => {\n  m;\n})');
      const compare = strip('x = a < b > (n, () => {\n  m;\n})');
      expect(typeArgs).not.toMatch(/\bm\b/);
      expect(compare).toMatch(/\bm\b/);
    });
  });

  describe('clean: every value the sink reads is checked', () => {
    const cases: Array<[string, string, string]> = [
      ...[String.raw`[a-z]`, String.raw`[A-Za-z0-9_-]`, String.raw`\w`].map((cls): [string, string, string] => [
        `n decoded after a check whose ${cls} cannot let % through`, 'sql_injection',
        `  let k = req.query.k;\n  if (!/^${cls}+$/.test(k)) return res.status(400).end();\n  k = decodeURIComponent(k);\n  db.query("SELECT * FROM t WHERE a = '" + k + "'");`]),
      ['regex guard, n in the query', 'sql_injection',
        `${SQL_GUARD}\n  db.query("SELECT * FROM t WHERE n = '" + n + "'");`],
      ['regex guard, n in the response', 'xss', `${SQL_GUARD}\n  res.send('<p>' + n + '</p>');`],
      ['regex guard, n in the command', 'command_injection', `${SQL_GUARD}\n  exec('ls ' + n);`],
      ['two regex guards, n and m in the query', 'sql_injection',
        `${SQL_GUARD}\n  if (!/^[0-9]+$/.test(m)) return res.status(400).end();\n  db.query("SELECT * FROM t WHERE n = '" + n + "' AND m = " + m);`],
      ['regex guard on n, literal includes on m', 'sql_injection',
        `${SQL_GUARD}\n  if (!['asc', 'desc'].includes(m)) return res.status(400).end();\n  db.query("SELECT * FROM t WHERE n = '" + n + "' ORDER BY x " + m);`],
      ['a plain alias of n', 'sql_injection',
        `${SQL_GUARD}\n  const q = n;\n  db.query("SELECT * FROM t WHERE n = '" + q + "'");`],
      ['a value made of n and literals', 'sql_injection',
        `${SQL_GUARD}\n  const q = "'" + n + "'";\n  db.query('SELECT * FROM t WHERE n = ' + q);`],
      ['n in a template', 'sql_injection',
        `${SQL_GUARD}\n  db.query(\`SELECT * FROM t WHERE n = '\${n}'\`);`],
      ['throw form', 'sql_injection',
        "  if (!/^[a-z]+$/.test(n)) throw new Error('bad');\n  db.query(\"SELECT * FROM t WHERE n = '\" + n + \"'\");"],
      ['block form', 'sql_injection',
        "  if (!/^[a-z]+$/.test(n)) {\n    res.status(400).end();\n    return;\n  }\n  db.query(\"SELECT * FROM t WHERE n = '\" + n + \"'\");"],
      ['zod safeParse, parsed data', 'sql_injection',
        "  const p = z.string().regex(/^[a-z]+$/).safeParse(n);\n  if (!p.success) return res.status(400).end();\n  db.query(\"SELECT * FROM t WHERE n = '\" + p.data + \"'\");"],
      ['literal includes, n in the response', 'xss',
        "  if (!['a', 'b'].includes(n)) return res.status(400).end();\n  res.send('<p>' + n + '</p>');"],
      ['command: Set allowlist', 'command_injection',
        "  if (!ALLOWED_TOOLS.has(n)) return res.status(400).end();\n  exec(n);"],
      ['command: array allowlist includes', 'command_injection',
        "  if (!ALLOWED_COMMANDS.includes(n)) return res.status(400).end();\n  exec(n);"],
      ['command: indexOf allowlist', 'command_injection',
        "  if (ALLOWED_COMMANDS.indexOf(n) === -1) return res.status(400).end();\n  exec(n);"],
      ['command: two Set allowlists', 'command_injection',
        "  if (!ALLOWED_TOOLS.has(n)) return res.status(400).end();\n  if (!ALLOWED_TOOLS.has(m)) return res.status(400).end();\n  exec(n + ' ' + m);"],
      ['the name m only inside a string', 'sql_injection',
        `${SQL_GUARD}\n  db.query("SELECT * FROM t WHERE m = '" + n + "'");`],
      ['the name m only in a comment', 'sql_injection',
        `${SQL_GUARD}\n  db.query("SELECT * FROM t WHERE n = '" + n + "'"); // m is not used here`],
      ['m only as a property name', 'sql_injection',
        `${SQL_GUARD}\n  const cfg = { table: 't' };\n  db.query('SELECT * FROM ' + cfg.m + " WHERE n = '" + n + "'");`],
      ['m converted with parseInt', 'sql_injection',
        `${SQL_GUARD}\n  const id = parseInt(m, 10);\n  db.query("SELECT * FROM t WHERE n = '" + n + "' AND id = " + id);`],
      ['m converted with Number', 'sql_injection',
        `${SQL_GUARD}\n  const id = Number(m);\n  db.query("SELECT * FROM t WHERE n = '" + n + "' AND id = " + id);`],
      ['m escaped for SQL', 'sql_injection',
        `${SQL_GUARD}\n  db.query("SELECT * FROM t WHERE n = '" + n + "' AND m = " + db.escape(m));`],
      ['m escaped for HTML', 'xss', `${SQL_GUARD}\n  res.send(n + validator.escape(m));`],
      ['m converted to a number in a response', 'xss', `${SQL_GUARD}\n  res.send(n + Number(m));`],
      ['m bound as a query parameter', 'sql_injection',
        `${SQL_GUARD}\n  db.query("SELECT * FROM t WHERE n = '" + n + "' AND m = ?", [m]);`],
      ['multi-line template with n only', 'sql_injection',
        `${SQL_GUARD}\n  db.query(\`SELECT * FROM t\n    WHERE n = '\${n}'\`);`],
      ['aliases of two checked values', 'sql_injection',
        `${SQL_GUARD}\n  if (!/^[0-9]+$/.test(m)) return res.status(400).end();\n  const a = n;\n  const b = m;\n  db.query("SELECT * FROM t WHERE n = '" + a + "' AND m = " + b);`],
      ['a guarded value grown with literals', 'sql_injection',
        `${SQL_GUARD}\n  let q = "'" + n;\n  q += "'";\n  db.query('SELECT * FROM t WHERE n = ' + q);`],
      ['guard and sink inside a nested block', 'sql_injection',
        `  if (n) {\n    if (!/^[a-z]+$/.test(n)) return res.status(400).end();\n    db.query("SELECT * FROM t WHERE n = '" + n + "'");\n  }`],
      ['command: Set allowlist on n, m converted with parseInt', 'command_injection',
        "  if (!ALLOWED_TOOLS.has(n)) return res.status(400).end();\n  exec(n + ' -n ' + parseInt(m, 10));"],
      ['m set to a constant after the guard', 'sql_injection',
        `${SQL_GUARD}\n  let k = m;\n  k = 'fixed';\n  db.query("SELECT * FROM t WHERE n = '" + n + "' AND k = '" + k + "'");`],
    ];
    for (const [name, type, body] of cases) {
      it(name, async () => {
        const r = await analyze(handler(body), 'h.js', 'javascript');
        expect(flowsOf(r, type)).toHaveLength(0);
      });
    }

    it('destructured n and m, both checked', async () => {
      const code = `${HEAD}app.get('/x', (req, res) => {
  const { n, m } = req.query;
  if (!/^[a-z]+$/.test(n)) return res.status(400).end();
  if (!/^[0-9]+$/.test(m)) return res.status(400).end();
  db.query("SELECT * FROM t WHERE n = '" + n + "' AND m = " + m);
});
`;
      const r = await analyze(code, 'h.js', 'javascript');
      expect(flowsOf(r, 'sql_injection')).toHaveLength(0);
    });
  });

  describe('jsReadsName and jsGuardCoveredLines', () => {
    it('a read is a whole name outside strings, property names and object keys', () => {
      const [line] = jsCodeLines([`f("n = " + a.n + { n: 1 }.x) // n`]);
      expect(jsReadsName(line!, 'n')).toBe(false);
      expect(jsReadsName('f(a ? n : b)', 'n')).toBe(true);
      expect(jsReadsName('f(...n)', 'n')).toBe(true);
    });

    it('covers a line that reads only guarded names, in the guard block', () => {
      const lines = [
        'function h(n, m) {',
        '  if (!/^[a-z]+$/.test(n)) return;',
        '  run(n);',
        '  run(n, m);',
        '}',
        'run(n);',
      ];
      const taint = { tainted: new Set(['n', 'm']), readsSource: () => false };
      const { covered, guarded } = jsGuardCoveredLines(lines, [{ startLine: 1, endLine: 1, names: ['n'] }], taint);
      expect([...covered]).toEqual([3]);
      expect(guarded.has(6)).toBe(false);
    });
  });
});
