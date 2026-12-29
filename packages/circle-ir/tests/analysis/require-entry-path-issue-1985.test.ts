/**
 * cognium-dev#1985 — CommonJS `module.exports = fn` registered as `app.get(path, t)`
 * with `const t = require('./handler')` must be a Tier-1 entry point for
 * require-entry-path.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { applyRequireEntryPath } from '../../src/analysis/require-entry-path.js';
import { analyzeProject, initAnalyzer } from '../../src/analyzer.js';
import type {
  CircleIR,
  ImportInfo,
  Meta,
  MethodInfo,
  RuntimeRegistration,
  SastFinding,
  TypeInfo,
} from '../../src/types/index.js';

function makeMeta(file: string, language: string): Meta {
  return {
    file,
    language,
    loc: 50,
    hash: 'test',
    parsed_at: new Date().toISOString(),
  } as Meta;
}

function makeMethod(name: string, startLine: number, endLine: number): MethodInfo {
  return {
    name,
    return_type: 'void',
    parameters: [],
    annotations: [],
    modifiers: [],
    start_line: startLine,
    end_line: endLine,
  };
}

function makeType(name: string, methods: MethodInfo[]): TypeInfo {
  return {
    name,
    kind: 'class',
    package: null,
    extends: null,
    implements: [],
    annotations: [],
    methods,
    fields: [],
    start_line: 1,
    end_line: 999,
  };
}

function makeIR(
  file: string,
  language: string,
  types: TypeInfo[],
  opts: {
    imports?: ImportInfo[];
    runtimeRegistrations?: RuntimeRegistration[];
    findings?: SastFinding[];
  } = {},
): CircleIR {
  return {
    meta: makeMeta(file, language),
    types,
    calls: [],
    cfg: { blocks: [], edges: [] },
    dfg: { defs: [], uses: [], chains: [] },
    taint: { sources: [], sinks: [], sanitizers: [] },
    imports: opts.imports ?? [],
    exports: [],
    unresolved: [],
    enriched: { types: [] },
    findings: opts.findings,
    runtime_registrations: opts.runtimeRegistrations,
  } as unknown as CircleIR;
}

describe('require-entry-path #1985 CommonJS module.exports handler', () => {
  it('keeps sql_injection on routes/t when app.js registers require-bound t', () => {
    const track = makeMethod('track', 4, 8);
    const index = makeMethod('index', 5, 7);
    const appRegs: RuntimeRegistration[] = [
      {
        kind: 'http_route',
        framework: 'express',
        registrar: { method: 'get', receiver: 'app', line: 5, column: 0 },
        path: '/t',
        handler: { name: 't', line: 5, column: 12 },
      },
      {
        kind: 'http_route',
        framework: 'express',
        registrar: { method: 'get', receiver: 'app', line: 6, column: 0 },
        path: '/x',
        handler: { name: 'index', line: 6, column: 12 },
      },
    ];
    const appIR = makeIR('app.js', 'javascript', [makeType('<module>', [index])], {
      imports: [
        {
          imported_name: '*',
          from_package: './routes/t',
          alias: 't',
          is_wildcard: true,
          line_number: 2,
        },
      ],
      runtimeRegistrations: appRegs,
    });

    const finding: SastFinding = {
      id: 'sqli-1',
      pass: 'sink-filter',
      category: 'security',
      rule_id: 'sql_injection',
      severity: 'critical',
      level: 'error',
      message: 'sqli',
      file: 'routes/t.js',
      line: 5,
    };
    const routeIR = makeIR('routes/t.js', 'javascript', [makeType('<module>', [track])], {
      findings: [finding],
    });

    applyRequireEntryPath(
      [
        { file: 'app.js', analysis: appIR },
        { file: 'routes/t.js', analysis: routeIR },
      ],
      { projectProfile: 'application/production' },
    );

    expect(routeIR.findings).toHaveLength(1);
    expect(routeIR.findings![0].entryPath).toBeDefined();
    expect(routeIR.findings![0].entryPathTier).toBe('tier1-entry-point');
  });
});

describe('require-entry-path #1985 analyzeProject', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('reports sql_injection for module.exports handler wired with require', async () => {
    const app = `const express = require('express');
const t = require('./routes/t');
const app = express();
app.get('/t', t);
function index(req, res) { res.json({}); }
app.get('/x', index);
app.listen(3000);
`;
    const route = `const mysql = require('mysql');
const db = mysql.createConnection({});
function track(req, res) {
  db.query("SELECT * FROM t WHERE id = '" + req.query.id + "'", (e, r) => res.json(r));
}
module.exports = track;
`;
    const result = await analyzeProject([
      { filePath: 'app.js', code: app, language: 'javascript' },
      { filePath: 'routes/t.js', code: route, language: 'javascript' },
    ]);
    const flows = (result.files.find(f => f.file === 'routes/t.js')?.analysis.taint.flows ?? [])
      .filter(f => f.sink_type === 'sql_injection');
    expect(flows.length).toBeGreaterThanOrEqual(1);
  });
});