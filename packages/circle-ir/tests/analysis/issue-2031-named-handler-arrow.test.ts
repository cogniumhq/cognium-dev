/**
 * cognium-dev#2031 — a named expression-bodied handler passed to app.get must
 * still treat its first parameter as the Express request.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

const vulnerable = `const express = require('express');
const { exec } = require('child_process');
const app = express();
const h = (q, r) => exec('ls ' + q.query.dir);
app.get('/', h);
`;

async function commandInjectionLines(code: string) {
  const r = await analyze(code, 'app.js', 'javascript');
  return [...new Set((r.taint.flows ?? []).filter((f) => f.sink_type === 'command_injection').map((f) => f.sink_line))].sort(
    (a, b) => a - b,
  );
}

describe('issue #2031 named expression-bodied Express handler', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('reports command_injection for q.query.dir inside const h = (q, r) => …', async () => {
    expect(await commandInjectionLines(vulnerable)).toEqual([4]);
  });

  it('reports when the arrow body continues on the next line', async () => {
    const code = `const express = require('express');
const { exec } = require('child_process');
const app = express();
const h = (q, r) =>
  exec('ls ' + q.query.dir);
app.get('/', h);
`;
    expect(await commandInjectionLines(code)).toEqual([5]);
  });

  it('reports when the handler is export const', async () => {
    const code = `const express = require('express');
const { exec } = require('child_process');
const app = express();
export const h = (q, r) => exec('ls ' + q.query.dir);
app.get('/', h);
`;
    expect(await commandInjectionLines(code)).toEqual([4]);
  });

  it('reports when the named handler uses a multi-line block body', async () => {
    const code = `const express = require('express');
const { exec } = require('child_process');
const app = express();
const h = (q, r) => {
  exec('ls ' + q.query.dir);
};
app.get('/', h);
`;
    expect(await commandInjectionLines(code)).toEqual([5]);
  });

  it('reports async function and export async function handlers', async () => {
    const asyncFn = `const express = require('express');
const { exec } = require('child_process');
const app = express();
async function h(q, r) {
  exec('ls ' + q.query.dir);
}
app.get('/', h);
`;
    expect(await commandInjectionLines(asyncFn)).toEqual([5]);

    const exportAsync = `const express = require('express');
const { exec } = require('child_process');
const app = express();
export async function h(q, r) {
  exec('ls ' + q.query.dir);
}
app.get('/', h);
`;
    expect(await commandInjectionLines(exportAsync)).toEqual([5]);
  });

  it('reports handlers with a leading comment or a nested function declaration', async () => {
    const commented = `const express = require('express');
const { exec } = require('child_process');
const app = express();
/* list */ function h(q, r) {
  exec('ls ' + q.query.dir);
}
app.get('/', h);
`;
    expect(await commandInjectionLines(commented)).toEqual([5]);

    const nested = `const express = require('express');
const { exec } = require('child_process');
const app = express();
function reg() {
  function h(q, r) {
    exec('ls ' + q.query.dir);
  }
  app.get('/', h);
}
reg();
`;
    expect(await commandInjectionLines(nested)).toEqual([6]);
  });

  it('does not extend a semicolon-less expression body into a later function', async () => {
    const code = `const express = require('express');
const { exec } = require('child_process');
const app = express();
const h = (q, r) => r.send('x')
function other(q) {
  exec('ls ' + q.query.dir);
}
app.get('/', h);
`;
    expect(await commandInjectionLines(code)).toEqual([]);
  });

  it('does not extend expression body when a blank line separates a later function', async () => {
    const code = `const express = require('express');
const { exec } = require('child_process');
const app = express();
const h = (q, r) => r.send('x')

function other(q) {
  exec('ls ' + q.query.dir);
}
app.get('/', h);
`;
    expect(await commandInjectionLines(code)).toEqual([]);
  });

  it('reports when /* appears inside a string before the named handler', async () => {
    const code = `const express = require('express');
const { exec } = require('child_process');
const app = express();
const g = 'a;/*';
const h = (q, r) => { exec('ls ' + q.query.d); };
app.get('/', h);
`;
    expect(await commandInjectionLines(code)).toEqual([5]);
  });

  it('reports when /* appears inside a template literal before the named handler', async () => {
    const code = `const express = require('express');
const { exec } = require('child_process');
const app = express();
const t = \`/* /index.html 200\`;
const h = (q, r) => { exec('ls ' + q.query.d); };
app.get('/', h);
`;
    expect(await commandInjectionLines(code)).toEqual([5]);
  });

  it('stays fast when many comment lines precede named handlers', async () => {
    const comments = Array.from({ length: 2000 }, () => '// license').join('\n');
    const handlers = Array.from({ length: 20 }, (_, i) => {
      return `const h${i} = (q, r) => r.send(String(q.query.x));
app.get('/${i}', h${i});`;
    }).join('\n');
    const code = `const express = require('express');
const app = express();
${comments}
${handlers}
`;
    const t0 = performance.now();
    await analyze(code, 'app.js', 'javascript');
    const ms = performance.now() - t0;
    expect(ms).toBeLessThan(3000);
  }, 30_000);
});