/**
 * cognium-dev#2031 — looking up named Express handlers must not rescan the
 * file's declarations for every handler name, so the scan time of a file with
 * many named handlers grows about linearly with the file.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

function namedHandlers(n: number, braces: boolean): string {
  const lines = ["import express from 'express';", 'const app = express();'];
  for (let i = 0; i < n; i++) {
    lines.push(braces
      ? `const h${i} = (q, r) => { exec('ls ' + q.query.d); };`
      : `const h${i} = (q, r) => exec('ls ' + q.query.d);`);
  }
  for (let i = 0; i < n; i++) lines.push(`app.get('/r${i}', h${i});`);
  return lines.join('\n') + '\n';
}

/** Median processor time, which a busy machine disturbs less than wall time. */
async function medianCpuMs(code: string, runs: number): Promise<number> {
  const times: number[] = [];
  for (let r = 0; r < runs; r++) {
    const start = process.cpuUsage();
    await analyze(code, 'large.js', 'javascript');
    const { user, system } = process.cpuUsage(start);
    times.push((user + system) / 1000);
  }
  times.sort((a, b) => a - b);
  return times[Math.floor(times.length / 2)]!;
}

describe('issue #2031 named handler scan scaling', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  for (const braces of [false, true]) {
    it(`doubles processor time at most ~2.8x when the file doubles (1000 vs 500 named handlers, ${braces ? 'braced' : 'braceless'})`, async () => {
      await analyze(namedHandlers(100, braces), 'warm.js', 'javascript');
      const t500 = await medianCpuMs(namedHandlers(500, braces), 3);
      const t1000 = await medianCpuMs(namedHandlers(1000, braces), 3);
      expect(t1000 / t500).toBeLessThan(2.8);
    }, 180_000);
  }

  it('still reports the flow of a braceless named handler', async () => {
    const code = "import express from 'express';\nconst app = express();\nconst h = (q, r) => exec('ls ' + q.query.dir);\napp.get('/', h);\n";
    const r = await analyze(code, 'a.js', 'javascript');
    const flows = (r.taint?.flows ?? []).map((f) => f.sink_type ?? f.type);
    expect(flows.some((t) => String(t).includes('command_injection'))).toBe(true);
  });

  // The scoped alias lookup reads `name.member` accesses from the text. It must
  // find the same reads as the `\bname\.member\b` pattern, also when the alias
  // is part of a longer member chain or sits beside `$`.
  const aliasReads: Array<[string, string]> = [
    ['a member chain', "exec('ls ' + opts.q.query.d)"],
    ['this', "exec('ls ' + this.q.body)"],
    ['$ before the alias', "exec('ls ' + a$q.query)"],
    ['$ after the member', "exec('ls ' + q.query$x)"],
    ['a plain read', "exec('ls ' + q.query.d)"],
  ];
  for (const braces of [false, true]) {
    it.each(aliasReads)(`reports a request read through a named handler alias: %s (${braces ? 'braced' : 'braceless'})`, async (_name, stmt) => {
      const body = braces ? `{ ${stmt}; }` : `${stmt}`;
      const code = `import express from 'express';\nconst app = express();\nconst h = (q, r) => ${body};\napp.get('/', h);\n`;
      const r = await analyze(code, 'a.js', 'javascript');
      const flows = (r.taint?.flows ?? []).map((f) => f.sink_type ?? f.type);
      expect(flows.some((t) => String(t).includes('command_injection'))).toBe(true);
    });
  }

  it('reports the alias read in a member chain when two handlers share the alias name', async () => {
    const code = [
      "import express from 'express';",
      'const app = express();',
      "const h1 = (q, r) => exec('ls ' + opts.q.query.d);",
      "const h2 = (q, r) => exec('ls ' + q.query.d);",
      "app.get('/1', h1);",
      "app.get('/2', h2);",
      '',
    ].join('\n');
    const r = await analyze(code, 'b.js', 'javascript');
    const lines = (r.taint?.flows ?? [])
      .filter((f) => String(f.sink_type ?? f.type).includes('command_injection'))
      .map((f) => f.sink_line)
      .sort();
    expect(lines).toEqual([3, 4]);
  });

  // The alias read into a variable before the sink is found by the assignment
  // scan of the language sources pass, which uses the same scoped alias index.
  const aliasAssignments: Array<[string, string, string]> = [
    ['named arrow with braces', "const h = (q, r) => { const d = q.query.d; exec('ls ' + d); };\napp.get('/', h);", 'command_injection'],
    ['named function', "function h(q, r) { const d = q.body.d; exec('ls ' + d); }\napp.get('/', h);", 'command_injection'],
    ['named braceless arrow', "const h = (q, r) => { return exec('ls ' + q.query.d); };\napp.get('/', h);", 'command_injection'],
    ['member chain', "const h = (q, r) => { const d = opts.q.query.d; exec('ls ' + d); };\napp.get('/', h);", 'command_injection'],
    ['template literal', "const h = (q, r) => { const d = `${q.query.d}`; r.send(d); };\napp.get('/', h);", 'external_taint_escape'],
    ['inline handler', "app.get('/i', (q, r) => { const d = q.query.d; exec('ls ' + d); });", 'command_injection'],
  ];
  it.each(aliasAssignments)('reports an alias read through a variable: %s', async (_name, decl, sink) => {
    const code = `import express from 'express';\nconst app = express();\n${decl}\n`;
    const r = await analyze(code, 'a.js', 'javascript');
    const flows = (r.taint?.flows ?? []).map((f) => String(f.sink_type ?? f.type));
    expect(flows).toContain(sink);
  });
});
