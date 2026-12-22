/**
 * #1660 — `graph_path_exists` is true only for a real data path, and
 * `taint.flows` does not cross two functions that merely share a local name.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';
import { generateFindings } from '../../src/analysis/findings.js';

const findingsFor = async (code: string, file: string, lang: string) => {
  const ir = await analyze(code, file, lang);
  const t = ir.taint ?? ({} as NonNullable<typeof ir.taint>);
  return {
    ir,
    flows: t.flows ?? [],
    findings: generateFindings(
      t.sources ?? [], t.sinks ?? [], ir.dfg, file, code, lang,
      t.sanitizers ?? [], ir.types ?? [], t.flows ?? [],
    ),
  };
};

const E1 = `import * as fs from 'node:fs';
import * as path from 'node:path';

export function loadAll(dir: string): string[] {
  return fs.readdirSync(dir).map((e) => fs.readFileSync(path.join(dir, e), 'utf8'));
}
export function loadDefault(root: string): string {
  return fs.readFileSync(path.join(root, 'templates', 'default.html'), 'utf8');
}
`;

const E3 = `import { Hono } from 'hono';
import { Pool } from 'pg';
const pool = new Pool();
const app = new Hono();
function parseHours(raw: string | undefined): number {
  if (!raw || !/^[0-9]{1,3}$/.test(raw)) return 24;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 1 || n > 720) return 24;
  return n;
}
app.get('/stats', async (c) => {
  const hours = parseHours(c.req.query('hours'));
  const table = c.env.TABLE;
  const rows = await pool.query(\`SELECT * FROM \${table} WHERE ts > now() - INTERVAL '\${hours}' HOUR\`);
});
`;

const TWO_P = `import * as fs from 'node:fs';
import * as path from 'node:path';

export function loadTemplate(root: string): string {
  const p = path.join(root, 'templates', 'default.html');
  return fs.readFileSync(p, 'utf8');
}

export function loadConfig(): string {
  const p = process.env.CONFIG_PATH || '/etc/app/config.json';
  return fs.readFileSync(p, 'utf8');
}
`;

const REAL = `import * as fs from 'node:fs';
export function load(req: { query: { f: string } }): string {
  const p = req.query.f;
  return fs.readFileSync(p, 'utf8');
}
`;

const TWO_QUERY_P = `import * as fs from 'node:fs';
export function loadUser(req: { query: { file: string } }): string {
  const p = req.query.file;
  return fs.readFileSync(p, 'utf8');
}
export function loadSafe(): string {
  const p = '/etc/app/config.json';
  return fs.readFileSync(p, 'utf8');
}
`;

const CS = `using System.Diagnostics;
public class C {
  public void Exec2(string cmd) {
    Process.Start(cmd);
  }
  public void Exec3(string cmd) {
    Process.Start(cmd);
  }
}
`;

describe('#1660 graph_path_exists and cross-function flows', () => {
  beforeAll(async () => { await initAnalyzer(); });

  it('E1 residual pairings have no real data path', async () => {
    const { flows, findings } = await findingsFor(E1, 'e1.ts', 'typescript');
    expect(flows.filter(f => f.sink_type === 'path_traversal')).toHaveLength(0);
    // The residual was a file_input source on the sink line claiming a path.
    const filePairings = findings.filter(
      f => f.type === 'path_traversal' && f.source.type === 'file_input',
    );
    for (const f of filePairings) {
      expect(f.verification.graph_path_exists).toBe(false);
      expect(f.verification.path_kind).toBe('proximity');
    }
  });

  it('E3 residual pairing has no real data path, or is not emitted', async () => {
    const { flows, findings } = await findingsFor(E3, 'e3.ts', 'typescript');
    expect(flows.filter(f => f.sink_type === 'sql_injection')).toHaveLength(0);
    const sql = findings.filter(f => f.type === 'sql_injection');
    for (const f of sql) {
      expect(f.verification.graph_path_exists).toBe(false);
    }
  });

  it('two functions sharing local p do not form a cross-function flow', async () => {
    const { flows, findings } = await findingsFor(TWO_P, 'two-p.ts', 'typescript');
    expect(flows.some(f => f.source_line === 6 && f.sink_line === 11)).toBe(false);
    expect(flows.some(f => f.source_line === 11 && f.sink_line === 6)).toBe(false);
    const sink6 = findings.find(f => f.type === 'path_traversal' && f.sink.line === 6);
    if (sink6) {
      expect(sink6.source.line).not.toBe(11);
      if (sink6.source.type === 'file_input') {
        expect(sink6.verification.graph_path_exists).toBe(false);
      }
    }
    const sink11 = findings.find(f => f.type === 'path_traversal' && f.sink.line === 11);
    expect(sink11).toBeDefined();
    expect(sink11!.source.line).not.toBe(6);
    const cross = findings.filter(
      f => f.type === 'path_traversal' && (
        (f.sink.line === 6 && f.source.line === 11) ||
        (f.sink.line === 11 && f.source.line === 6)
      ),
    );
    for (const f of cross) {
      expect(f.verification.graph_path_exists).toBe(false);
    }
  });

  it('a real same-function flow still flows and reports a graph path', async () => {
    const { flows, findings } = await findingsFor(REAL, 'real.ts', 'typescript');
    expect(flows.some(f => f.source_line === 3 && f.sink_line === 4 && f.sink_type === 'path_traversal')).toBe(true);
    const hit = findings.find(f => f.type === 'path_traversal' && f.sink.line === 4);
    expect(hit).toBeDefined();
    expect(hit!.verification.graph_path_exists).toBe(true);
    expect(['flow', 'dfg_chain']).toContain(hit!.verification.path_kind);
  });

  it('req.query.file in one function does not flow into another function local p', async () => {
    const { flows } = await findingsFor(TWO_QUERY_P, 'two-query-p.ts', 'typescript');
    expect(flows.some(f => f.sink_line === 4 && f.sink_type === 'path_traversal')).toBe(true);
    expect(flows.some(f => f.source_line === 3 && f.sink_line === 8)).toBe(false);
  });

  it('C# sibling actions sharing cmd do not pair across the function boundary', async () => {
    const { findings } = await findingsFor(CS, 'C.cs', 'csharp');
    const exec2 = findings.find(f => f.type === 'command_injection' && f.sink.line === 4);
    if (exec2) {
      expect(exec2.source.line).not.toBe(6);
    }
  });
});
