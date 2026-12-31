/** Nested conditionals and callbacks are read once per level, not twice. */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const DEPTH = 26;

describe('deeply nested code', () => {
  it('conditional expressions', async () => {
    const chain = Array.from({ length: DEPTH }, (_, i) => `k === ${i} ? "v${i}" : `).join('');
    const r = await analyze(`function label(k) { return ${chain}"other"; }\n`, 'a.js', 'javascript');
    expect(r.meta.language).toBe('javascript');
  }, 20_000);

  it('callbacks, with the finding inside them', async () => {
    const open = Array.from({ length: DEPTH }, (_, i) => `step${i}(() => {`).join('\n');
    const code = `const { exec } = require('child_process');\nmodule.exports = (req, res) => {\n${open}\nexec('ls ' + req.query.dir);\n${'});\n'.repeat(DEPTH)}};\n`;
    const r = await analyze(code, 'b.js', 'javascript');
    expect(r.taint.sinks.some(s => s.type === 'command_injection')).toBe(true);
  }, 20_000);
});
