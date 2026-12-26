import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

/** Answers of an Express handler that a browser never reads as a page of the visitor's making. */
describe('answers sent as JSON and answers with known words', () => {
  beforeAll(async () => { await initAnalyzer(); });

  const reported = async (body: string, top = ''): Promise<boolean> => {
    const code = `const express = require('express');\nconst app = express();\n${top}app.post('/s', (req, res) => {\n${body}\n});\n`;
    return ((await analyze(code, 'app.js', 'javascript')).taint.flows ?? []).some((f) => f.sink_type === 'xss');
  };
  const u = 'const u = req.query.u;\n';
  const n = 'const name = req.query.name;\nif (!known.includes(name)) return res.end();\n';
  const each = 'for (const key in req.body.settings) {\n';

  it.each([
    ['an object', `${u}res.send({ next: u });`],
    ['an object after a status', `${u}res.status(400).send({ message: 'no', next: u });`],
    ['a list', `${u}res.send([u]);`],
    ['an object beside other headers and maps', `${u}res.send({ next: u });`, "const seen = new Map();\nseen.set(k, v);\napp.use((req, res, next) => { res.set('X-A', id); res.set({ 'Cache-Control': age }); res.type('json'); next(); });\n"],
    ['a key compared with fixed names', `${each}if (key === 'from' || key === 'until') {\nres.status(400).send(\`"\${key}" must be a number\`);\n}\n}`],
    ['a key compared in a later branch', `${each}if (key === 'to') {\nseen = true;\n} else if (key === 'from' || key === 'until') {\nres.status(400).send(\`"\${key}" must be a number\`);\n}\n}`],
    ['the type of a value', `${each}if (key === 'from') {\nres.send(\`"\${key}" is \${typeof req.body.settings[key]}\`);\n}\n}`],
    ['a key looked up in a fixed list', `const known = ['a', 'b'];\n${each}if (!known.includes(key)) {\ncontinue\n}\nres.send(\`"\${key}" is wrong\`);\n}`],
    ['a value on a list written above', `${n}res.send('<b>' + name);`, "const known = ['a', 'b'];\n"],
    ['a value in a set written above', `${n.replace('includes', 'has')}res.send('<b>' + name);`, "const known = new Set(['a', 'b']);\n"],
  ])('accepts %s', async (_what, body, top) => {
    expect(await reported(body, top)).toBe(false);
  });

  it.each([
    ['text', `${u}res.send('Hello ' + u);`],
    ['an object sent as a page', `${u}res.type('html');\nres.send({ next: u });`],
    ['an object made into text', `${u}res.send([u].join(''));`],
    ['a member of an object', `${u}res.send({ a: u }.a);`],
    ['a response another function has set up', `${u}asPage(res);\nres.send({ next: u });`],
    ['any key', `${each}res.send(\`"\${key}" is wrong\`);\n}`],
    ['a key compared, below the block', `${each}if (key === 'from') {\nseen = true;\n}\nres.send(\`"\${key}" is wrong\`);\n}`],
    ['a key that is not one of the names', `${each}if (key !== 'from') {\nres.send(\`"\${key}" is wrong\`);\n}\n}`],
    ['a key or something else', `${each}if (key === 'from' || strict) {\nres.send(\`"\${key}" is wrong\`);\n}\n}`],
    ['the other branch', `${each}if (key === 'from') {\nseen = true;\n} else {\nres.send(\`"\${key}" is wrong\`);\n}\n}`],
    ['the value of a known key', `${each}if (key === 'from') {\nres.send(\`"\${key}" is \${req.body.settings[key]}\`);\n}\n}`],
    ['a key set again', `let key = req.query.k;\nif (key === 'from') {\nkey = req.query.other;\nres.send(\`"\${key}" is wrong\`);\n}`],
    ['a list sent as a page in one chain', `${u}res.status(200).type('html').send([u]);`],
    ['a list sent as a page with its type', `${u}res.contentType('html').send([u]);`],
    ['an object where every answer is a page', `${u}res.send({ next: u });`, "app.use((req, res, next) => { res.type('html'); next(); });\n"],
    ['an object where a type held in a name is set', `${u}res.send({ next: u });`, "const T = 'text/' + kind;\napp.use((req, res, next) => { res.type(T); next(); });\n"],
    ['an object where a header held in a name is set', `${u}res.send({ next: u });`, "app.use((req, res, next) => { res.setHeader('content-type', PAGE); next(); });\n"],
    ['an object where headers with a call in them are set', `${u}res.send({ next: u });`, "app.use((req, res, next) => { res.set({ 'X-A': f(1), 'Content-Type': 'text/html' }); next(); });\n"],
    ['an object where all headers come from a name', `${u}res.send({ next: u });`, "app.use((req, res, next) => { res.set(HEADERS); next(); });\n"],
    ['what a store holds under a known key', `${u}if (u === 'bio') {\nres.send('<p>' + store.get(u) + '</p>');\n}`, "const store = require('./store');\n"],
    ['what an imported store holds under a listed key', `${n}res.send('<p>' + store.notes[name]);`, "import store from './store';\nconst known = ['a', 'b'];\n"],
    ['the name of a file somebody put there', `${n}res.send('<b>' + name);`, "const known = require('fs').readdirSync('/up');\n"],
    ['a name on a list of another module', `${n}res.send('<b>' + name);`, "const known = require('./known');\n"],
    ['a name on a list filled from a folder', `${n}res.send('<b>' + name);`, "const known = ['a'];\nknown.push(...require('fs').readdirSync('/up'));\n"],
  ])('keeps %s', async (_what, body, top) => {
    expect(await reported(body, top)).toBe(true);
  });
});
