/**
 * cognium-dev#1766: a JS/TS `+=` or `push` that read a name with no
 * definition in the data-flow graph was linked to every use on its line.
 * #1763 links an update only to its own uses, with a fallback to the whole
 * line for names the graph does not model. The fallback fired for any name
 * with no definition: a global, an undeclared constant, a called function.
 * It now fires only for a name the same line binds: a destructuring
 * pattern's name, or a callback parameter.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

type Form = 'push' | 'plus';
const FORMS: Form[] = ['push', 'plus'];

const route = (form: Form, body: string): string => {
  const init = form === 'push' ? 'const parts = [];' : "let parts = '';";
  const read = form === 'push' ? "parts.join('')" : 'parts';
  const code = body.replace(/ADD\(((?:[^()]|\((?:[^()]|\([^()]*\))*\))*)\)/g, (_m, v: string) =>
    (form === 'push' ? `parts.push(${v})` : `parts += ${v}`));
  return `const express = require('express');
const app = express();
app.get('/x', (req, res) => {
  ${init}
${code}
  res.send(${read});
});
`;
};

const reports = async (code: string, sinkType = 'xss', file = 'x.js') =>
  ((await analyze(code, file, 'javascript')).taint.flows ?? []).some((f) => f.sink_type === sinkType);

describe('#1766 the line fallback is only for names the line binds', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  describe('stays clean', () => {
    const shapes: Array<[string, string]> = [
      ['a translated message after a test of the request', "  if (!req.query.name) ADD(t('name required'));"],
      ['a global message table after the test', '  if (!req.query.name) ADD(MESSAGES.nameRequired);'],
      ['an undeclared constant after the test', '  if (!req.query.name) ADD(VERSION);'],
      ['a new Date after the test', '  if (!req.query.name) ADD(new Date().toISOString());'],
      ['an undeclared constant in a loop whose header reads the request', "  for (const k of Object.keys(req.query)) { ADD(COL + ' = ?'); }"],
    ];
    for (const form of FORMS) {
      for (const [label, body] of shapes) {
        it(`${form}: ${label}`, async () => {
          expect(await reports(route(form, body))).toBe(false);
        });
      }
    }
  });

  describe('keeps reporting', () => {
    const shapes: Array<[string, string]> = [
      ['a destructured [k, v] loop variable', '  for (const [k, v] of Object.entries(req.query)) ADD(v);'],
      ['a destructured { name } loop variable', '  for (const { name } of req.body.items) ADD(name);'],
      ['a destructured declaration on the same line', '  const { a } = req.query; ADD(a);'],
      ['a request value beside a translated message', "  if (!req.query.name) ADD(t('bad: ') + req.query.name);"],
    ];
    for (const form of FORMS) {
      for (const [label, body] of shapes) {
        it(`${form}: ${label}`, async () => {
          expect(await reports(route(form, body))).toBe(true);
        });
      }
    }

    it('plus: a destructured callback parameter on the same line', async () => {
      const code = `const express = require('express');
const app = express();
app.get('/x', (req, res) => {
  let h = '';
  req.body.items.forEach(({ name }) => { h += name; res.send(h); });
});
`;
      expect(await reports(code)).toBe(true);
    });

    it('plus: a callback parameter added on the line after the source call', async () => {
      const code = `const fs = require('fs');
const { exec } = require('child_process');
function run() {
  let cmd = 'cat ';
  fs.readFile('/etc/app.conf', 'utf8', (err, data) => {
    cmd += data;
    exec(cmd);
  });
}
`;
      expect(await reports(code, 'command_injection')).toBe(true);
    });

    it('browser: location read in the update itself', async () => {
      const code = `function show() {
  const parts = ['<p>'];
  parts.push(location.hash.slice(1));
  document.getElementById('out').innerHTML = parts.join('');
}
`;
      expect(await reports(code)).toBe(true);
    });

    it('browser: location read in the update after a test of it', async () => {
      const code = `function show() {
  let h = '';
  if (location.search) h += decodeURIComponent(location.search.slice(1));
  document.body.innerHTML = h;
}
`;
      expect(await reports(code)).toBe(true);
    });
  });
});
