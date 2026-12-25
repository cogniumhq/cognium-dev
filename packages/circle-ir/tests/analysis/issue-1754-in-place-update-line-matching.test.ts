/**
 * cognium-dev#1754: JS/TS `+=` and `push` / `unshift` matched sanitizers and
 * sources by line, not by the value the update adds.
 *
 * - The graph linked every use on an update's line to it, so the test of
 *   `if (!req.query.name) errors.push('…')` fed `errors`.
 * - Every def on a source line was seeded, so a constant pushed in a loop
 *   whose header reads the request was tainted.
 * - A sanitizer was credited to the update when it sat on the update's line,
 *   wherever on the line it was, and not when the update's value went on to
 *   the next lines.
 *
 * Each shape runs in both forms. `ADD(v)` becomes `parts.push(v)` or
 * `parts += v`.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

type Form = 'push' | 'plus';
const FORMS: Form[] = ['push', 'plus'];

const route = (form: Form, body: string, sink = 'res.send(READ);'): string => {
  const init = form === 'push' ? 'const parts = [];' : "let parts = '';";
  const read = form === 'push' ? "parts.join('')" : 'parts';
  const add = (v: string) => (form === 'push' ? `parts.push(${v})` : `parts += ${v}`);
  const code = body.replace(/ADD\(((?:[^()]|\((?:[^()]|\([^()]*\))*\))*)\)/g, (_m, v: string) => add(v));
  return `const express = require('express');
const escapeHtml = require('escape-html');
const db = require('./db');
const app = express();
app.get('/r', (req, res) => {
  ${init}
${code}
  ${sink.replace('READ', read)}
});
`;
};

const flows = async (code: string, sinkType: string) =>
  ((await analyze(code, 'r.js', 'javascript')).taint.flows ?? []).filter((f) => f.sink_type === sinkType);

const reports = async (code: string, sinkType = 'xss') => (await flows(code, sinkType)).length > 0;

describe('#1754 in-place updates are judged by the value they add', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  describe('1: an escaped value on the lines after the update', () => {
    for (const form of FORMS) {
      it(`${form}: is clean`, async () => {
        const body = form === 'push'
          ? `  for (const p of String(req.query.q).split(',')) {
    parts.push(
      escapeHtml(p)
    );
  }`
          : `  for (const p of String(req.query.q).split(',')) {
    parts +=
      escapeHtml(p);
  }`;
        expect(await reports(route(form, body))).toBe(false);
      });

      it(`${form}: a raw value in the same place still reports`, async () => {
        const body = form === 'push'
          ? `  for (const p of String(req.query.q).split(',')) {
    parts.push(
      p
    );
  }`
          : `  for (const p of String(req.query.q).split(',')) {
    parts +=
      p;
  }`;
        expect(await reports(route(form, body))).toBe(true);
      });
    }

    it('a raw value beside the escaped one on the next lines still reports', async () => {
      const body = `  for (const p of String(req.query.q).split(',')) {
    parts.push(
      escapeHtml(p),
      p
    );
  }`;
      expect(await reports(route('push', body))).toBe(true);
    });
  });

  describe('2: a constant added on the same line as a test of the request', () => {
    for (const form of FORMS) {
      it(`${form}: is clean`, async () => {
        expect(await reports(route(form, "  if (!req.query.name) ADD('name required');"))).toBe(false);
      });

      it(`${form}: a request value added in the same shape still reports`, async () => {
        expect(await reports(route(form, "  if (!req.query.name) ADD('name required: ' + req.query.alt);"))).toBe(true);
      });
    }
  });

  describe('3: a constant added in a loop whose header reads the request', () => {
    const sink = "db.query('SELECT * FROM t WHERE ' + READ);";
    for (const form of FORMS) {
      it(`${form}: is clean`, async () => {
        const code = route(form, "  for (const k of Object.keys(req.query)) { ADD('col = ?'); }", sink);
        expect(await reports(code, 'sql_injection')).toBe(false);
      });

      it(`${form}: the loop variable added in the same shape still reports`, async () => {
        const code = route(form, "  for (const k of Object.keys(req.query)) { ADD(k + ' = ?'); }", sink);
        expect(await reports(code, 'sql_injection')).toBe(true);
      });

      it(`${form}: the request read in the update itself still reports`, async () => {
        const code = route(form, "  for (const k of Object.keys(req.query)) { ADD(req.query[k]); }", sink);
        expect(await reports(code, 'sql_injection')).toBe(true);
      });
    }
  });

  describe('4: encodeURIComponent into res.redirect', () => {
    const sink = "res.redirect('/go?to=' + READ);";
    for (const form of FORMS) {
      it(`${form}: is clean for crlf`, async () => {
        const code = route(form, '  ADD(encodeURIComponent(String(req.query.next)));', sink);
        expect(await reports(code, 'crlf')).toBe(false);
      });
    }

    it('an encoded local is clean for crlf, as the inline call already was', async () => {
      const code = `const express = require('express');
const app = express();
app.get('/r', (req, res) => {
  const to = encodeURIComponent(String(req.query.next));
  res.redirect('/go?to=' + to);
});
`;
      expect(await reports(code, 'crlf')).toBe(false);
    });

    it('a local that is not encoded still reports crlf', async () => {
      const code = `const express = require('express');
const app = express();
app.get('/r', (req, res) => {
  const to = String(req.query.next);
  res.redirect('/go?to=' + to);
});
`;
      expect(await reports(code, 'crlf')).toBe(true);
    });
  });

  describe('5: one escaped and one raw addition on the same line', () => {
    for (const form of FORMS) {
      it(`${form}: reports in a one-line loop`, async () => {
        const body = "  for (const p of String(req.query.q).split(',')) { ADD(escapeHtml(p)); ADD(p); }";
        expect(await reports(route(form, body))).toBe(true);
      });

      it(`${form}: reports on a body line`, async () => {
        const body = `  for (const p of String(req.query.q).split(',')) {
    ADD(escapeHtml(p)); ADD(p);
  }`;
        expect(await reports(route(form, body))).toBe(true);
      });

      it(`${form}: two escaped additions stay clean`, async () => {
        const body = "  for (const p of String(req.query.q).split(',')) { ADD(escapeHtml(p)); ADD(escapeHtml(p + '!')); }";
        expect(await reports(route(form, body))).toBe(false);
      });
    }
  });

  describe('6: an unused escaped copy beside a raw addition', () => {
    for (const form of FORMS) {
      it(`${form}: reports on a body line`, async () => {
        const body = `  for (const p of String(req.query.q).split(',')) {
    const s = escapeHtml(p); ADD(p);
  }`;
        expect(await reports(route(form, body))).toBe(true);
      });

      it(`${form}: reports in a one-line loop`, async () => {
        const body = "  for (const p of String(req.query.q).split(',')) { const s = escapeHtml(p); ADD(p); }";
        expect(await reports(route(form, body))).toBe(true);
      });

      it(`${form}: adding the escaped copy stays clean`, async () => {
        const body = `  for (const p of String(req.query.q).split(',')) {
    const s = escapeHtml(p); ADD(s);
  }`;
        expect(await reports(route(form, body))).toBe(false);
      });
    }
  });

  describe('7: a conditional with one raw branch', () => {
    for (const form of FORMS) {
      it(`${form}: reports on a body line`, async () => {
        const body = `  for (const p of String(req.query.q).split(',')) {
    ADD(p === 'a' ? escapeHtml(p) : p);
  }`;
        expect(await reports(route(form, body))).toBe(true);
      });

      it(`${form}: reports in a one-line loop`, async () => {
        const body = "  for (const p of String(req.query.q).split(',')) ADD(p === 'a' ? escapeHtml(p) : p);";
        expect(await reports(route(form, body))).toBe(true);
      });

      it(`${form}: a raw value read only by the test stays clean`, async () => {
        const body = "  for (const p of String(req.query.q).split(',')) ADD(p === 'a' ? escapeHtml(p) : 'x');";
        expect(await reports(route(form, body))).toBe(false);
      });
    }
  });

  describe('names the source line binds without a seeded def', () => {
    for (const form of FORMS) {
      it(`${form}: a destructured [k, v] loop variable on the next line reports`, async () => {
        const body = `  for (const [k, v] of Object.entries(req.query)) {
    ADD(k + '=' + v);
  }`;
        expect(await reports(route(form, body))).toBe(true);
      });

      it(`${form}: a destructured [k, v] loop variable in a one-line loop reports`, async () => {
        const body = "  for (const [k, v] of Object.entries(req.query)) ADD(k + '=' + v);";
        expect(await reports(route(form, body))).toBe(true);
      });

      it(`${form}: a destructured { name } loop variable reports`, async () => {
        expect(await reports(route(form, '  for (const { name } of req.body.items) ADD(name);'))).toBe(true);
      });

      it(`${form}: a for-in key reports`, async () => {
        expect(await reports(route(form, '  for (const k in req.query) ADD(k);'))).toBe(true);
      });
    }

    // The callback shapes are `+=` only: the graph makes no def for `push` on
    // an array declared outside the callback (it has no reaching def in the
    // callback's own scope), on main as well.
    for (const [label, opener] of [
      ['an arrow callback', "fs.readFile('/etc/app.conf', 'utf8', (err, data) => {"],
      ['a function callback', "fs.readFile('/etc/app.conf', 'utf8', function (err, data) {"],
    ] as const) {
      it(`plus: ${label} parameter added on the next line reaches exec`, async () => {
        const code = `const fs = require('fs');
const { exec } = require('child_process');
function run() {
  let cmd = 'cat ';
  ${opener}
    cmd += data;
    exec(cmd);
  });
}
`;
        expect(await reports(code, 'command_injection')).toBe(true);
      });
    }

    it('plus: a callback parameter inside an Express handler reaches res.send', async () => {
      const code = `const express = require('express');
const fs = require('fs');
const app = express();
app.get('/f', (req, res) => {
  let html = '<pre>';
  fs.readFile('/var/data/notes.txt', 'utf8', (err, data) => {
    html += data;
    res.send(html);
  });
});
`;
      expect(await reports(code)).toBe(true);
    });
  });

  describe('a conditional after a raw value in the same update', () => {
    it('push: a raw argument before a conditional argument reports', async () => {
      const body = "  ADD(req.query.q, req.query.b ? escapeHtml(req.query.b) : '');";
      expect(await reports(route('push', body))).toBe(true);
    });

    it('push: the same in a one-line loop reports', async () => {
      const body = "  for (const p of String(req.query.q).split(',')) ADD('<td>' + p + '</td>', p ? escapeHtml(p) : '');";
      expect(await reports(route('push', body))).toBe(true);
    });

    it('plus: a raw value before a parenthesised conditional reports', async () => {
      const body = "  ADD(req.query.q + (req.query.b ? escapeHtml(req.query.b) : ''));";
      expect(await reports(route('plus', body))).toBe(true);
    });

    it('plus: the same in a one-line loop reports', async () => {
      const body = "  for (const p of String(req.query.q).split(',')) ADD(p + (p ? escapeHtml(p) : ''));";
      expect(await reports(route('plus', body))).toBe(true);
    });

    for (const form of FORMS) {
      it(`${form}: a conditional whose test reads the request and whose values are clean stays clean`, async () => {
        expect(await reports(route(form, "  ADD(req.query.raw ? escapeHtml(req.query.q) : '');"))).toBe(false);
      });
    }
  });
});
