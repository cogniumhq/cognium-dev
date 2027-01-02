/**
 * cognium-dev#2054 — sanitizer prefilter must not drop raw operands when quotes
 * in templates or attributes sit between escaped and raw values.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

beforeAll(async () => {
  await initAnalyzer();
});

async function xssFlowCount(code: string): Promise<number> {
  const result = await analyze(code, 'xss.js', 'javascript');
  return (result.taint?.flows ?? []).filter((f) => f.sink_type === 'xss').length;
}

describe('#2054 sanitizer prefilter with quoted operands', () => {
  it('keeps XSS when escaped HTML sits beside a raw template-literal segment', async () => {
    const code = `import express from 'express';
const app = express();
app.get('/', (req, res) => {
  const a = req.query.a;
  const b = req.query.b;
  res.send('<p>' + escapeHtml(a) + '</p>' + \`it's \${b} isn't\`);
});`;
    expect(await xssFlowCount(code)).toBeGreaterThan(0);
  });

  it('keeps XSS when a raw value fills a quoted attribute beside escaped HTML', async () => {
    const code = `import express from 'express';
const app = express();
app.get('/', (req, res) => {
  const a = req.query.a;
  const b = req.query.b;
  res.send(\`<p title="\${b}">\${escapeHtml(a)}</p>\`);
});`;
    expect(await xssFlowCount(code)).toBeGreaterThan(0);
  });

  it('keeps XSS on a two-row sink with a quoted attribute on the second row', async () => {
    const code = `import express from 'express';
const app = express();
app.get('/', (req, res) => {
  const a = req.query.a;
  const b = req.query.b;
  res.send('<b>' + Number(b) +
 \`<p title='\${a}'></p>\`);
});`;
    expect(await xssFlowCount(code)).toBeGreaterThan(0);
  });

  it('keeps XSS when strip-quotes leaves a raw query param in the sink', async () => {
    const code = `import express from 'express';
const app = express();
app.get('/', (req, res) => {
  const a = req.query.a;
  const b = req.query.b;
  res.send(escapeHtml(a).replace(/"/g, '') + b + 'x');
});`;
    expect(await xssFlowCount(code)).toBeGreaterThan(0);
  });
});