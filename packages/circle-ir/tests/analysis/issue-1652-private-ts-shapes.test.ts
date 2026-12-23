/**
 * cognium-dev#1652 — the two "private TypeScript service" shapes from the
 * issue, rebuilt as synthetic fixtures:
 *
 *  - CWE-918: an HTTP client factory `createClient(config)` that fetches
 *    `${base}/fixed/path` from a deploy-configured base URL and decodes a
 *    streamed body (`buffer += decoder.decode(...)`). At most the
 *    environment-base-URL finding decided in #1138 (medium), on the `fetch`
 *    line; never on a blank line or on the decode line.
 *  - CWE-89: a label builder `describeCheck(c)` in a file with no SQL, whose
 *    only URL input is schema-validated. No `sql_injection`.
 *
 * Pattern 5 (finding on a function head, parameter or blank line): a
 * cross-file path mirrored onto the sink file listed the other file's hops in
 * `flow.path` with only a line number, which read against the sink file is
 * some unrelated line (a blank line, a closing brace, a decode statement).
 * Those steps now name their file.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze, analyzeForAPI, analyzeProject } from '../../src/analyzer.js';
import { generateFindings } from '../../src/analysis/findings.js';

const CLIENT_CONFIG_PARAM = `export interface ClientConfig {
  baseUrl?: string;
}

export function createClient(config: ClientConfig) {
  const base = config.baseUrl ?? 'https://api.example.com';

  return {
    async list(): Promise<string[]> {
      const r = await fetch(\`\${base}/fixed/path\`);
      const reader = r.body!.getReader();
      const decoder = new TextDecoder();
      let buffer = '';

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;

        buffer += decoder.decode(value, { stream: true });
      }
      return buffer.split('\\n');
    },

    async get() {
      const r = await fetch(\`\${config.baseUrl}/items/fixed\`, { method: 'GET' });
      return r.json();
    },
  };
}
`;

// Same file reads the deploy setting as the default.
const CLIENT_ENV_DEFAULT = `const DEFAULT_BASE = 'https://api.example.com';

export function createClient(config: { baseUrl?: string } = {}) {
  const base = config.baseUrl ?? process.env.API_BASE_URL ?? DEFAULT_BASE;

  async function stream(path: string, onChunk: (s: string) => void) {

    const res = await fetch(\`\${base}\${path}\`, { headers: { accept: 'text/event-stream' } });
    const reader = res.body!.getReader();
    const decoder = new TextDecoder();
    let buffer = '';

    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let idx: number;
      while ((idx = buffer.indexOf('\\n')) >= 0) {
        onChunk(buffer.slice(0, idx));
        buffer = buffer.slice(idx + 1);
      }
    }
  }

  return {
    events: (cb: (s: string) => void) => stream('/v1/events', cb),
    health: async () => (await fetch(\`\${base}/health\`)).ok,
  };
}
`;

// The deploy setting is read in another file and handed to the factory.
const MAIN = `import { createClient } from './client';

const api = createClient({ baseUrl: process.env.API_BASE_URL });

export async function run() {
  return api.list();
}
`;

const CONFIG = `export const settings = {
  apiBaseUrl: process.env.API_BASE_URL || 'https://api.example.com',
};
`;

const CLIENT_SETTINGS_DEFAULT = `import { settings } from './config';

export function createClient(config = { baseUrl: settings.apiBaseUrl }) {
  const base = config.baseUrl;
  return {
    async list() {
      const r = await fetch(base + '/fixed/path');

      const decoder = new TextDecoder();
      let buffer = '';
      const reader = r.body!.getReader();
      let chunk = await reader.read();
      while (!chunk.done) {
        buffer += decoder.decode(chunk.value, { stream: true });
        chunk = await reader.read();
      }
      return buffer;
    },
  };
}
`;

const CLIENT_CLASS = `type Opts = {
  baseUrl?: string;
  token?: string;
};

export class ApiClient {
  private readonly base: string;

  constructor(private readonly opts: Opts = {}) {
    this.base = opts.baseUrl ?? process.env.API_BASE_URL ?? 'https://api.example.com';
  }

  async *stream(): AsyncGenerator<string> {
    const res = await fetch(
      \`\${this.base}/v1/stream\`,
      {
        headers: { authorization: \`Bearer \${this.opts.token ?? ''}\` },
      },
    );

    const reader = res.body!.getReader();
    const decoder = new TextDecoder('utf-8');
    let buffer = '';

    while (true) {
      const { done, value } = await reader.read();

      if (done) return;

      buffer += decoder.decode(value, { stream: true });

      const parts = buffer.split('\\n\\n');
      buffer = parts.pop() ?? '';
      for (const p of parts) yield p;
    }
  }
}
`;

const CHECKS = `import { z } from 'zod';

const TargetSchema = z.object({
  url: z.string().url(),
  name: z.string().min(1),
});

export interface Check {
  name: string;
  kind: 'http' | 'tcp';
  target: string;
}

export function parseTarget(input: unknown) {
  return TargetSchema.parse(input);
}

export function describeCheck(c: Check): string {
  return \`\${c.name} (\${c.kind}) on \${c.target}\`;
}

export function describeAll(checks: Check[]): string[] {

  return checks.map((c) => describeCheck(c));
}
`;

const CHECKS_ROUTE = `import express from 'express';
import { z } from 'zod';

const Body = z.object({ url: z.string().url(), name: z.string(), kind: z.enum(['http', 'tcp']) });

export interface Check { name: string; kind: string; target: string; }

export function describeCheck(c: Check): string {
  return \`\${c.name} (\${c.kind}) on \${c.target}\`;
}

const app = express();
app.post('/checks', (req, res) => {
  const parsed = Body.parse(req.body);
  const check: Check = { name: parsed.name, kind: parsed.kind, target: parsed.url };
  const label = describeCheck(check);

  res.json({ label });
});
`;

const SINGLE_FILE: Record<string, string> = {
  'client-config-param.ts': CLIENT_CONFIG_PARAM,
  'client-env-default.ts': CLIENT_ENV_DEFAULT,
  'client-settings-default.ts': CLIENT_SETTINGS_DEFAULT,
  'client-class.ts': CLIENT_CLASS,
  'checks.ts': CHECKS,
  'checks-route.ts': CHECKS_ROUTE,
};

/** 1-based line numbers of the lines that are blank or hold `decoder.decode`. */
function forbiddenLines(code: string): Set<number> {
  const out = new Set<number>();
  code.split('\n').forEach((l, i) => {
    if (l.trim() === '' || l.includes('decoder.decode')) out.add(i + 1);
  });
  return out;
}

/** 1-based line numbers of the lines that call `fetch(`. */
function fetchLines(code: string): Set<number> {
  const out = new Set<number>();
  code.split('\n').forEach((l, i) => {
    if (/\bfetch\(/.test(l)) out.add(i + 1);
  });
  return out;
}

async function findingsFor(file: string, code: string) {
  const r = await analyze(code, file, 'typescript');
  const gf = generateFindings(
    r.taint.sources,
    r.taint.sinks,
    r.dfg,
    file,
    code,
    'typescript',
    r.taint.sanitizers ?? [],
    r.types ?? [],
    r.taint.flows ?? [],
  );
  return { r, gf };
}

describe('#1652 private TypeScript service shapes', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  describe('CWE-918 deploy-configured client', () => {
    for (const file of ['client-config-param.ts', 'client-env-default.ts', 'client-settings-default.ts', 'client-class.ts']) {
      const code = SINGLE_FILE[file];

      it(`${file}: ssrf only on fetch lines, never on a blank or decode line`, async () => {
        const { r, gf } = await findingsFor(file, code);
        const bad = forbiddenLines(code);
        const fetches = fetchLines(code);

        for (const s of r.taint.sinks) expect(bad.has(s.line), `sink on line ${s.line}`).toBe(false);
        for (const f of r.taint.flows ?? []) {
          expect(bad.has(f.sink_line), `flow sink on line ${f.sink_line}`).toBe(false);
          expect(bad.has(f.source_line), `flow source on line ${f.source_line}`).toBe(false);
        }
        for (const f of gf) {
          expect(bad.has(f.sink.line), `finding on line ${f.sink.line}`).toBe(false);
          if (f.type === 'ssrf') expect(fetches.has(f.sink.line)).toBe(true);
          // A deploy setting is the #1138 case: at most medium.
          if (f.source.type === 'env_input') expect(['medium', 'low', 'info']).toContain(f.severity);
        }
        for (const p of r.findings ?? []) {
          if (p.cwe === 'CWE-918') expect(fetches.has(p.line)).toBe(true);
        }
        const api = await analyzeForAPI(code, file, 'typescript');
        for (const v of api.analysis.vulnerabilities) {
          expect(bad.has(v.sink.line), `api finding on line ${v.sink.line}`).toBe(false);
          if (v.type === 'ssrf') expect(fetches.has(v.sink.line)).toBe(true);
        }
      });
    }

    it('env default in the same file: env_input → ssrf is medium on the fetch lines', async () => {
      const code = CLIENT_ENV_DEFAULT;
      const { gf } = await findingsFor('client-env-default.ts', code);
      const env = gf.filter((f) => f.type === 'ssrf' && f.source.type === 'env_input');
      expect(env.map((f) => f.sink.line).sort((a, b) => a - b)).toEqual([...fetchLines(code)]);
      for (const f of env) expect(f.severity).toBe('medium');
    });
  });

  describe('CWE-89 label builder', () => {
    for (const file of ['checks.ts', 'checks-route.ts']) {
      it(`${file}: describeCheck is not sql_injection`, async () => {
        const code = SINGLE_FILE[file];
        const { r, gf } = await findingsFor(file, code);
        expect(r.taint.sinks.filter((s) => s.type === 'sql_injection')).toEqual([]);
        expect((r.taint.flows ?? []).filter((f) => f.sink_type === 'sql_injection')).toEqual([]);
        expect(gf.filter((f) => f.type === 'sql_injection')).toEqual([]);
        expect((r.findings ?? []).filter((f) => f.cwe === 'CWE-89')).toEqual([]);
        const api = await analyzeForAPI(code, file, 'typescript');
        expect(api.analysis.vulnerabilities.filter((v) => v.type === 'sql_injection')).toEqual([]);
      });
    }
  });

  describe('project scan (analyzeProject, as the CLI runs it)', () => {
    const files = {
      'main.ts': MAIN,
      'client.ts': CLIENT_CONFIG_PARAM,
      'client-env-default.ts': CLIENT_ENV_DEFAULT,
      'config.ts': CONFIG,
      'client-settings-default.ts': CLIENT_SETTINGS_DEFAULT,
      'client-class.ts': CLIENT_CLASS,
      'checks.ts': CHECKS,
      'checks-route.ts': CHECKS_ROUTE,
    } as Record<string, string>;

    async function scan() {
      return analyzeProject(
        Object.entries(files).map(([filePath, code]) => ({ code, filePath, language: 'typescript' as const })),
      );
    }

    it('reports nothing on a blank, decode, head or parameter line, and no sql_injection', async () => {
      const proj = await scan();
      for (const { file, analysis } of proj.files) {
        const code = files[file];
        const bad = forbiddenLines(code);
        for (const f of analysis.taint.flows ?? []) {
          expect(f.sink_type).not.toBe('sql_injection');
          expect(bad.has(f.sink_line), `${file}: flow sink on line ${f.sink_line}`).toBe(false);
          if (f.sink_type === 'ssrf') expect(fetchLines(code).has(f.sink_line)).toBe(true);
          const srcCode = files[f.source_file ?? file];
          expect(forbiddenLines(srcCode).has(f.source_line), `${file}: flow source on line ${f.source_line}`).toBe(false);
        }
        for (const p of analysis.findings ?? []) {
          expect(p.cwe).not.toBe('CWE-89');
          expect(bad.has(p.line) && p.cwe === 'CWE-918').toBe(false);
        }
      }
      for (const tp of proj.taint_paths) {
        expect(tp.sink.type).not.toBe('sql_injection');
        if (tp.sink.type === 'ssrf') expect(fetchLines(files[tp.sink.file]).has(tp.sink.line)).toBe(true);
      }
    });

    it('cross-file env base URL: the mirrored flow names the file of every step outside the sink file', async () => {
      const proj = await scan();
      const client = proj.files.find((f) => f.file === 'client.ts')!;
      const mirrored = (client.analysis.taint.flows ?? []).filter((f) => f.source_file === 'main.ts');
      expect(mirrored.map((f) => f.sink_line).sort((a, b) => a - b)).toEqual([...fetchLines(CLIENT_CONFIG_PARAM)]);
      for (const f of mirrored) {
        expect(f.source_type).toBe('env_input');
        expect(f.sink_type).toBe('ssrf');
        expect(f.source_line).toBe(3);
        // Line 3 of client.ts is a closing brace: the source step must say it
        // is in main.ts, where line 3 reads the deploy setting.
        expect(CLIENT_CONFIG_PARAM.split('\n')[2]).not.toContain('process.env');
        const src = f.path.find((s) => s.type === 'source')!;
        expect(src).toMatchObject({ line: 3, file: 'main.ts' });
        expect(files[src.file!].split('\n')[src.line - 1]).toContain('process.env.API_BASE_URL');
        for (const step of f.path) {
          const stepFile = step.file ?? 'client.ts';
          expect(forbiddenLines(files[stepFile]).has(step.line), `step ${stepFile}:${step.line}`).toBe(false);
        }
        // The sink step is in the flow's own file and carries no file.
        const sink = f.path.find((s) => s.type === 'sink')!;
        expect(sink.line).toBe(f.sink_line);
        expect(sink.file).toBeUndefined();
      }
    });

    it('a per-file flow keeps file-less path steps', async () => {
      const proj = await scan();
      for (const { analysis } of proj.files) {
        for (const f of analysis.taint.flows ?? []) {
          if (f.source_file !== undefined) continue;
          for (const step of f.path) expect(step.file).toBeUndefined();
        }
      }
    });
  });
});
