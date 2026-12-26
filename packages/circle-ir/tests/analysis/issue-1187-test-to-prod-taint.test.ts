/**
 * cognium-dev #1187 — JS/TS: test-file sources must not produce findings on production sinks.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyzeProject } from '../../src/analyzer.js';
import { generateFindings } from '../../src/analysis/findings.js';
import {
  dropTestToProductionTaintPaths,
  isJsTsTestFilePath,
  isPythonTestFilePath,
} from '../../src/analysis/test-to-production-taint-gate.js';
import type { TaintPath } from '../../src/types/index.js';

describe('cognium-dev #1187 — JS test → production taint suppression', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  const exportProd = `import { writeFileSync } from 'node:fs';

export function exportReport(dir: string, body: string) {
  writeFileSync(\`\${dir}/report.txt\`, body);
}
`;

  const exportTest = `import { exportReport } from './export';

test('writes', () => {
  exportReport(process.env.TMP_DIR!, 'x');
});
`;

  it('classifies JS/TS test paths per acceptance globs', () => {
    expect(isJsTsTestFilePath('src/lib/export.test.ts')).toBe(true);
    expect(isJsTsTestFilePath('src/__tests__/util.ts')).toBe(true);
    expect(isJsTsTestFilePath('src/lib/export.ts')).toBe(false);
  });

  it('classifies Python test files by the names pytest collects', () => {
    for (const f of ['app/tests/test_views.py', 'test_views.py', 'app/views_test.py', 'app/conftest.py']) {
      expect(isPythonTestFilePath(f), f).toBe(true);
    }
    for (const f of ['app/views.py', 'app/tests/upload.py', 'app/latest_views.py', 'app/contest.py']) {
      expect(isPythonTestFilePath(f), f).toBe(false);
    }
  });

  it('drops a Python test source for an application sink, and keeps it from an application file', async () => {
    const report = 'def write_report(name, body):\n    with open(name, "w") as f:\n        f.write(body)\n';
    const caller = 'from flask import request\nfrom app.report import write_report\n\ndef test_it():\n    name = request.args.get("name")\n    write_report(name, "x")\n';
    const sources = async (filePath: string, code = caller): Promise<string[]> => (await analyzeProject([
      { filePath: 'app/report.py', code: report, language: 'python' },
      { filePath, code, language: 'python' },
    ])).taint_paths.map((p) => p.source.file);
    expect(await sources('app/test_report.py', `import pytest\n${caller}`)).toEqual([]);
    expect(await sources('app/conftest.py')).toEqual([]);
    // No test library: `test_it` may be wired as a page by `add_url_rule`, or in another file.
    expect(await sources('app/test_report.py')).toContain('app/test_report.py');
    expect(await sources('app/ab_test.py', caller.replace('from flask', 'from app.web'))).toContain('app/ab_test.py');
    expect(await sources('app/test_conn.py', 'from django.http import HttpResponse\nfrom app.report import write_report\n\ndef test_conn(req):\n    write_report(req.GET.get("n"), "x")\n')).toContain('app/test_conn.py');
    expect(await sources('app/test_mail.py', 'from flask import request\nfrom app.report import write_report\n\nclass Mail(MethodView):\n    def post(self):\n        write_report(request.form.get("n"), "x")\n    def test(self):\n        pass\n')).toContain('app/test_mail.py');
    expect(await sources('app/speed_test.py', `from unittest import mock\n${caller.replace('def test_it', '@app.route("/test")\ndef test_it')}`)).toContain('app/speed_test.py');
    expect(await sources('app/make_report.py')).toContain('app/make_report.py');
    const upload = caller.replace('request.args.get("name")', 'request.files["f"].filename');
    expect(await sources('app/test_upload.py', `${upload}\napp.add_url_rule("/t", view_func=test_it)\n`)).toContain('app/test_upload.py');
    expect(await sources('app/upload_test.py', upload.replace('from flask', 'from app.web').replace('test_it', 'page'))).toContain('app/upload_test.py');
    expect(await sources('app/test_mail.py', `from unittest import mock\n${caller}\napp.add_url_rule("/t", view_func=test_it)\n`)).toContain('app/test_mail.py');
    expect(await sources('app/test_mail.py', `from unittest import mock\n${caller.replace('from flask', 'from tests.fakes')}`)).toEqual([]);
    // A handler can have a test's name.
    expect(await sources('app/test_report.py', caller.replace('def test_it', '@app.route("/test")\ndef test_it'))).toContain('app/test_report.py');
    expect(await sources('app/speed_test.py', caller.replace('test_it', 'speed'))).toContain('app/speed_test.py');
    const script = 'import sys\nfrom app.report import write_report\n\ndef main():\n    name = input()\n    write_report(name, "x")\n';
    expect(await sources('dev/make_report.py', script)).toContain('dev/make_report.py');
    expect(await sources('dev/stress_test.py', script)).toEqual([]);
    const load = 'import requests\nfrom app.report import write_report\n\ndef main():\n    r = requests.get("http://localhost/x")\n    write_report(r.json()["n"], "x")\n';
    expect(await sources('dev/make_report.py', load)).toContain('dev/make_report.py');
    expect(await sources('dev/stress_test.py', load)).toEqual([]);
    expect(await sources('app/ab_test.py', `import requests\n${caller.replace('from flask', 'from app.web')}`)).toContain('app/ab_test.py');
    expect(await sources('app/test_report.py', `import pytest\n${caller.replace('def test_it', '@app.route("/test")\ndef test_it')}`)).toEqual([]);
    expect(await sources('app/test_report.py', `"""How to test this page:\nimport pytest\n"""\n${caller.replace('def test_it', '@app.route("/test")\ndef test_it')}`)).not.toEqual([]);
  });

  it('dropTestToProductionTaintPaths preserves prod→prod and drops test→prod', () => {
    const paths: TaintPath[] = [
      {
        id: 'a',
        source: { file: 'src/a.test.ts', line: 1, type: 'env_input', code: '' },
        sink: { file: 'src/a.ts', line: 2, type: 'path_traversal', cwe: 'CWE-22', code: '' },
        hops: [],
        sanitizers_in_path: [],
        path_exists: true,
        confidence: 1,
      },
      {
        id: 'b',
        source: { file: 'src/b.ts', line: 1, type: 'http_param', code: '' },
        sink: { file: 'src/c.ts', line: 2, type: 'xss', cwe: 'CWE-79', code: '' },
        hops: [],
        sanitizers_in_path: [],
        path_exists: true,
        confidence: 1,
      },
    ];
    const out = dropTestToProductionTaintPaths(paths);
    expect(out).toHaveLength(1);
    expect(out[0]!.id).toBe('b');
  });

  it('drops cross-file path when only test file seeds taint', async () => {
    const r = await analyzeProject([
      { code: exportProd, filePath: 'src/lib/export.ts', language: 'typescript' },
      { code: exportTest, filePath: 'src/lib/export.test.ts', language: 'typescript' },
    ]);
    const badPaths = (r.taint_paths ?? []).filter(
      p =>
        p.sink.file === 'src/lib/export.ts'
        && p.sink.type === 'path_traversal'
        && p.source.file === 'src/lib/export.test.ts',
    );
    expect(badPaths).toHaveLength(0);

    const prod = r.files.find(f => f.file === 'src/lib/export.ts');
    expect(prod).toBeTruthy();
    const flows = (prod!.analysis.taint.flows ?? []).filter(f => f.sink_type === 'path_traversal');
    expect(flows).toHaveLength(0);

    const sources = prod!.analysis.taint.sources ?? [];
    const sinks = prod!.analysis.taint.sinks ?? [];
    const findings = generateFindings(sources, sinks, prod!.analysis.dfg, 'src/lib/export.ts', flows);
    // A named `node:fs` import is a sink, as the namespace form
    // (`fs.writeFileSync`) already was, so the exported function's own
    // parameter pairs with it here; no finding carries the test's input.
    const pt = findings.filter(f => f.type === 'path_traversal' && f.source.type !== 'interprocedural_param');
    expect(pt).toHaveLength(0);
  });
});
