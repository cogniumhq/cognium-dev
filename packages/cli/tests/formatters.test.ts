import { describe, test, expect } from 'bun:test';
import { formatResults, formatJSON, formatSARIF, applyTagSeverityDowngrade, flowVulnerability, ARGV_NO_SHELL_TAG, termSafe, type ScanResult, type CrossFileData } from '../src/formatters.js';
import { REACT_BLOCKS_JAVASCRIPT_URL_NOTE, REACT_BLOCKS_JAVASCRIPT_URL_TAG } from 'circle-ir';
import { version } from '../src/version.js';

function makeResult(file: string, vulns: ScanResult['vulnerabilities'], error?: string): ScanResult {
  return { file, vulnerabilities: vulns, error };
}

const sqlVuln = {
  type: 'sql_injection',
  severity: 'critical',
  message: 'sql_injection vulnerability: tainted data flows from line 5 to line 20',
  line: 20,
  cwe: 'CWE-89',
  category: 'security',
};

const deadCodeVuln = {
  type: 'dead-code',
  severity: 'low',
  message: 'Unreachable block',
  line: 42,
  cwe: 'CWE-561',
  category: 'reliability',
};

// ─── formatResults (text) ────────────────────────────────────────────────────

describe('formatResults', () => {
  test('shows file name and vulnerability', () => {
    const results = [makeResult('src/Foo.java', [sqlVuln])];
    const output = formatResults(results);
    expect(output).toContain('src/Foo.java');
    expect(output).toContain('sql_injection');
    expect(output).toContain('Line 20');
  });

  test('shows category tag for non-security findings', () => {
    const results = [makeResult('src/App.ts', [deadCodeVuln])];
    const output = formatResults(results);
    expect(output).toContain('[reliability]');
  });

  test('a quality finding leads with its rule title and keeps the rule id', () => {
    const results = [makeResult('src/App.ts', [deadCodeVuln, { ...deadCodeVuln, type: 'missing-public-doc', category: 'maintainability' }])];
    const prev = process.env.NO_COLOR;
    process.env.NO_COLOR = '1';
    try {
      const output = formatResults(results);
      expect(output).toContain('Dead code [dead-code] (Low)');
      expect(output).toContain('Missing doc comment [missing-public-doc] (Low)');
    } finally {
      if (prev === undefined) delete process.env.NO_COLOR; else process.env.NO_COLOR = prev;
    }
  });

  test('does not show category tag for security findings', () => {
    const results = [makeResult('src/Foo.java', [sqlVuln])];
    const output = formatResults(results);
    expect(output).not.toContain('[security]');
  });

  test('shows fix suggestion from VULNERABILITY_HELP', () => {
    const results = [makeResult('src/Foo.java', [sqlVuln])];
    const output = formatResults(results);
    expect(output).toContain('Fix:');
    expect(output).toContain('PreparedStatement');
  });

  test('prefers instance-specific fix over VULNERABILITY_HELP', () => {
    const withFix = { ...deadCodeVuln, fix: 'Remove the unreachable if-block' };
    const results = [makeResult('src/App.ts', [withFix])];
    const output = formatResults(results);
    expect(output).toContain('Remove the unreachable if-block');
  });

  test('shows [OK] for clean files in verbose mode', () => {
    const results = [makeResult('src/Clean.java', [])];
    const output = formatResults(results, true);
    expect(output).toContain('[OK]');
    expect(output).toContain('Clean.java');
  });

  test('hides clean files in non-verbose mode', () => {
    const results = [makeResult('src/Clean.java', [])];
    const output = formatResults(results, false);
    expect(output).not.toContain('Clean.java');
  });

  test('shows errors', () => {
    const results = [makeResult('src/Bad.java', [], 'Parse error')];
    const output = formatResults(results);
    expect(output).toContain('[ERROR]');
    expect(output).toContain('Parse error');
  });

  test('marks a partly parsed file, even when it has no findings', () => {
    const output = formatResults([{ file: 'src/A.java', vulnerabilities: [], parseErrors: { count: 1, lines: [3] } }]);
    expect(output).toContain('[PARTIAL] src/A.java: 1 syntax error(s) (first at line 3)');
    expect(output).toContain('may be incomplete');
  });

  test('states how many findings the entry-path gate dropped and how to keep them', () => {
    const output = formatResults([], false, { taintPaths: [], crossFileCalls: [], entryPathDropped: 2 });
    expect(output).toContain('2 high/critical security finding(s) dropped by require-entry-path');
    expect(output).toContain('--disable-pass require-entry-path');
    expect(formatResults([], false, { taintPaths: [], crossFileCalls: [], entryPathDropped: 0 })).not.toContain('require-entry-path');
  });

  test('the cross-file budget warning names the CLI flag', () => {
    const output = formatResults([], false, { taintPaths: [], crossFileCalls: [], budgetExceeded: true });
    expect(output).toContain('--cross-file-budget-ms');
  });
});

// ─── formatJSON ──────────────────────────────────────────────────────────────

describe('formatJSON', () => {
  test('produces valid JSON', () => {
    const results = [makeResult('src/Foo.java', [sqlVuln])];
    const output = formatJSON(results);
    const parsed = JSON.parse(output);
    expect(parsed).toBeDefined();
  });

  test('includes version from package', () => {
    const results = [makeResult('src/Foo.java', [])];
    const parsed = JSON.parse(formatJSON(results));
    expect(parsed.version).toBe(version);
  });

  test('includes summary counts', () => {
    const results = [
      makeResult('src/A.java', [sqlVuln]),
      makeResult('src/B.java', []),
    ];
    const parsed = JSON.parse(formatJSON(results));
    expect(parsed.summary.filesScanned).toBe(2);
    expect(parsed.summary.filesWithVulnerabilities).toBe(1);
    expect(parsed.summary.totalVulnerabilities).toBe(1);
    expect(parsed.summary.errors).toBe(0);
    expect(parsed.summary.filesWithParseErrors).toBe(0);
    expect(parsed.summary.entryPathDropped).toBe(0);
    expect(parsed.summary.executionSuccessful).toBe(true);
    const gated = JSON.parse(formatJSON(results, { taintPaths: [], crossFileCalls: [], entryPathDropped: 4 }));
    expect(gated.summary.entryPathDropped).toBe(4);
    expect(gated.summary.executionSuccessful).toBe(true);
  });

  test('counts partly parsed and unanalysed files instead of reporting errors: 0 alone', () => {
    const results: ScanResult[] = [
      { file: 'src/A.java', vulnerabilities: [], parseErrors: { count: 2, lines: [3, 9] } },
      { file: 'src/B.java', vulnerabilities: [], error: 'analysis timed out after 5ms (at parse); file skipped', errorKind: 'timeout' },
    ];
    const parsed = JSON.parse(formatJSON(results));
    expect(parsed.summary.errors).toBe(1);
    expect(parsed.summary.filesWithParseErrors).toBe(1);
    expect(parsed.summary.executionSuccessful).toBe(false);
    expect(parsed.results[0].parse_errors).toEqual({ count: 2, lines: [3, 9] });
    expect(parsed.results[1].parse_errors).toBeUndefined();
  });

  test('includes cross-file taint paths when provided', () => {
    const crossFileData: CrossFileData = {
      taintPaths: [{
        id: 'tp-1',
        source: { file: 'A.java', line: 5, type: 'http_param', cwe: '', code: '' },
        sink: { file: 'B.java', line: 20, type: 'sql_injection', cwe: 'CWE-89', code: '' },
        hops: [],
        sanitizers_in_path: [],
        path_exists: true,
        confidence: 0.95,
      }],
      crossFileCalls: [],
    };
    const results = [makeResult('A.java', [])];
    const parsed = JSON.parse(formatJSON(results, crossFileData));
    expect(parsed.cross_file_taint_paths).toHaveLength(1);
    expect(parsed.summary.crossFileTaintPaths).toBe(1);
  });

  test('every finding carries its rule id and a short rule title', () => {
    const plist = { type: 'hardcoded-credential', severity: 'critical', message: 'API key', line: 3, cwe: 'CWE-798', category: 'security' };
    const results = [
      makeResult('src/Foo.java', [sqlVuln, deadCodeVuln]),
      makeResult('src/Bar.java', [{ ...deadCodeVuln, type: 'n-plus-one', category: 'performance' }]),
      makeResult('ios/App/Info.plist', [plist]),
    ];
    const parsed = JSON.parse(formatJSON(results));
    const vulns = parsed.results.flatMap((r: any) => r.vulnerabilities);
    expect(vulns.map((v: any) => [v.rule_id, v.rule_title])).toEqual([
      ['sql_injection', 'SQL Injection'],
      ['dead-code', 'Dead code'],
      ['n-plus-one', 'N+1 query'],
      ['hardcoded-credential', 'Hardcoded credential'],
    ]);
    // the existing fields are unchanged
    expect(vulns[1]).toMatchObject(deadCodeVuln);
  });

  test('a taint finding names its source as a field; the message is unchanged', () => {
    const v = flowVulnerability({ sink_type: 'sql_injection', source_line: 5, sink_line: 20 }, 'src/Foo.java');
    expect(v.source).toEqual({ file: 'src/Foo.java', line: 5 });
    expect(v.message).toBe('sql_injection vulnerability: tainted data flows from line 5 to line 20');
    expect(v.cwe).toBe('CWE-89');
    const parsed = JSON.parse(formatJSON([makeResult('src/Foo.java', [v])]));
    expect(parsed.results[0].vulnerabilities[0].source).toEqual({ file: 'src/Foo.java', line: 5 });
  });

  test('a finding mirrored from a cross-file path names the file its source is in', () => {
    const v = flowVulnerability(
      { sink_type: 'open_redirect', source_line: 6, source_file: 'main.go', sink_line: 6 },
      'redirect.go',
    );
    expect(v.source).toEqual({ file: 'main.go', line: 6 });
  });

  test('a taint finding carries the steps its flow lists, in JSON', () => {
    const v = flowVulnerability({
      sink_type: 'ssrf', source_line: 16, source_file: 'views.py', sink_line: 5,
      steps: [
        { file: 'views.py', line: 17, note: '`data` holds the tainted value' },
        { file: 'views.py', line: 21, note: 'Passed to `probe_ok`' },
      ],
    }, 'checks.py');
    expect(v.steps).toEqual([
      { file: 'views.py', line: 17, note: '`data` holds the tainted value' },
      { file: 'views.py', line: 21, note: 'Passed to `probe_ok`' },
    ]);
    const parsed = JSON.parse(formatJSON([makeResult('checks.py', [v])]));
    expect(parsed.results[0].vulnerabilities[0].steps.map((s: { line: number }) => s.line)).toEqual([17, 21]);
    // A flow with no steps has no `steps` field.
    expect(flowVulnerability({ sink_type: 'ssrf', source_line: 4, sink_line: 5 }, 'a.py').steps).toBeUndefined();
  });

  test('a template-engine finding is reported with CWE-1336', () => {
    const v = flowVulnerability({ sink_type: 'template_injection', source_line: 9, sink_line: 10 }, 'main.go');
    expect(v.cwe).toBe('CWE-1336');
    expect(v.severity).toBe('critical');
    const code = flowVulnerability({ sink_type: 'code_injection', source_line: 9, sink_line: 10 }, 'main.go');
    expect(code.cwe).toBe('CWE-94');
  });

  test('a finding that is not a taint flow has no source field', () => {
    const parsed = JSON.parse(formatJSON([makeResult('src/Foo.java', [deadCodeVuln])]));
    expect(parsed.results[0].vulnerabilities[0].source).toBeUndefined();
  });

  test('the summary counts files skipped for want of an analyser, by extension', () => {
    const none = JSON.parse(formatJSON([makeResult('src/Foo.java', [])]));
    expect(none.summary.unsupportedFiles).toBe(0);
    expect(none.summary.unsupportedFilesByExtension).toEqual({});
    const some = JSON.parse(formatJSON([makeResult('src/Foo.java', [])], {
      taintPaths: [], crossFileCalls: [], unsupportedFiles: { '.md': 2, '.svelte': 1 },
    }));
    expect(some.summary.unsupportedFiles).toBe(3);
    expect(some.summary.unsupportedFilesByExtension).toEqual({ '.md': 2, '.svelte': 1 });
    expect(some.summary.executionSuccessful).toBe(true);
  });

  test('a cross-file taint path carries the rule id SARIF gives it', () => {
    const crossFileData: CrossFileData = {
      taintPaths: [{
        id: 'tp-1',
        source: { file: 'A.java', line: 5, type: 'http_param', cwe: '', code: '' },
        sink: { file: 'B.java', line: 20, type: 'sql_injection', cwe: 'CWE-89', code: '' },
        hops: [],
        sanitizers_in_path: [],
        path_exists: true,
        confidence: 0.95,
      }],
      crossFileCalls: [],
    };
    const parsed = JSON.parse(formatJSON([makeResult('A.java', [])], crossFileData));
    expect(parsed.cross_file_taint_paths[0]).toMatchObject({
      id: 'tp-1', rule_id: 'cross-file-sql_injection', rule_title: 'Cross-file SQL Injection',
    });
    const sarif = JSON.parse(formatSARIF([makeResult('A.java', [])], crossFileData));
    expect(sarif.runs[0].results[0].ruleId).toBe('cross-file-sql_injection');
  });
});

// ─── formatSARIF ─────────────────────────────────────────────────────────────

describe('formatSARIF', () => {
  test('produces valid SARIF 2.1.0', () => {
    const results = [makeResult('src/Foo.java', [sqlVuln])];
    const parsed = JSON.parse(formatSARIF(results));
    expect(parsed.version).toBe('2.1.0');
    expect(parsed.$schema).toContain('sarif-schema-2.1.0');
    expect(parsed.runs).toHaveLength(1);
  });

  test('uses actual cognium version', () => {
    const results = [makeResult('src/Foo.java', [])];
    const parsed = JSON.parse(formatSARIF(results));
    expect(parsed.runs[0].tool.driver.version).toBe(version);
  });

  test('maps severity to SARIF level', () => {
    const results = [makeResult('src/Foo.java', [sqlVuln, deadCodeVuln])];
    const parsed = JSON.parse(formatSARIF(results));
    const sarifResults = parsed.runs[0].results;
    const sqlResult = sarifResults.find((r: any) => r.ruleId === 'sql_injection');
    const deadResult = sarifResults.find((r: any) => r.ruleId === 'dead-code');
    expect(sqlResult.level).toBe('error');
    expect(deadResult.level).toBe('warning');
  });

  test('includes CWE in properties', () => {
    const results = [makeResult('src/Foo.java', [sqlVuln])];
    const parsed = JSON.parse(formatSARIF(results));
    expect(parsed.runs[0].results[0].properties.cwe).toBe('CWE-89');
  });

  test('generates unique rules', () => {
    const results = [
      makeResult('A.java', [sqlVuln]),
      makeResult('B.java', [sqlVuln]),
    ];
    const parsed = JSON.parse(formatSARIF(results));
    const rules = parsed.runs[0].tool.driver.rules;
    // Should have 1 unique rule, not 2
    expect(rules).toHaveLength(1);
  });

  test('includes fix in properties when present', () => {
    const withFix = { ...deadCodeVuln, fix: 'Remove unreachable block' };
    const results = [makeResult('src/Foo.java', [withFix])];
    const parsed = JSON.parse(formatSARIF(results));
    expect(parsed.runs[0].results[0].properties.fix).toBe('Remove unreachable block');
  });

  test('a rule\'s short description is its title; ruleId matches the JSON rule_id', () => {
    const results = [makeResult('src/Foo.java', [sqlVuln, deadCodeVuln])];
    const parsed = JSON.parse(formatSARIF(results));
    const rules = parsed.runs[0].tool.driver.rules;
    expect(rules.map((r: any) => [r.id, r.shortDescription.text])).toEqual([
      ['sql_injection', 'SQL Injection'],
      ['dead-code', 'Dead code'],
    ]);
    const json = JSON.parse(formatJSON(results));
    expect(parsed.runs[0].results.map((r: any) => r.ruleId))
      .toEqual(json.results[0].vulnerabilities.map((v: any) => v.rule_id));
  });
});

// ─── applyTagSeverityDowngrade ───────────────────────────────────────────────

describe('applyTagSeverityDowngrade', () => {
  test('argv with no shell is reported at medium', () => {
    expect(applyTagSeverityDowngrade('critical', [ARGV_NO_SHELL_TAG])).toBe('medium');
    expect(applyTagSeverityDowngrade('low', [ARGV_NO_SHELL_TAG])).toBe('low');
  });

  test('untagged severity is unchanged', () => {
    expect(applyTagSeverityDowngrade('critical', undefined)).toBe('critical');
    expect(applyTagSeverityDowngrade('critical', ['other'])).toBe('critical');
  });

  test('a JSX href that React 19 guards is reported at low, with a note', () => {
    expect(applyTagSeverityDowngrade('high', [REACT_BLOCKS_JAVASCRIPT_URL_TAG])).toBe('low');
    const v = flowVulnerability(
      { sink_type: 'xss', source_line: 2, sink_line: 3, tags: [REACT_BLOCKS_JAVASCRIPT_URL_TAG] }, 'Next.jsx',
    );
    expect(v.severity).toBe('low');
    expect(v.message).toContain(REACT_BLOCKS_JAVASCRIPT_URL_NOTE);
    expect(v.source).toEqual({ file: 'Next.jsx', line: 2 });
    expect(flowVulnerability({ sink_type: 'xss', source_line: 2, sink_line: 3 }, 'Next.jsx').severity).toBe('high');
  });
});

// ─── termSafe / file names in text output (#1305 R1) ─────────────────────────

describe('file names in text output', () => {
  test('termSafe escapes control characters and bidi overrides, keeps the rest', () => {
    expect(termSafe('src/Foo.java')).toBe('src/Foo.java');
    expect(termSafe('src\\win\\Ünï.ts')).toBe('src\\win\\Ünï.ts');
    expect(termSafe('a\x1b[2Jb')).toBe('a\\x1b[2Jb');
    expect(termSafe('a\nb\r\tc\x7f\x9b')).toBe('a\\x0ab\\x0d\\x09c\\x7f\\x9b');
    expect(termSafe('x‮txt.js')).toBe('x\\u{202e}txt.js');
  });

  test('formatResults writes no raw escape sequence or newline from a file name', () => {
    const evil = 'src/a\x1b]0;pwned\x07\n[OK] forged.ts';
    const results = [makeResult(evil, [sqlVuln]), makeResult(evil, [], 'boom')];
    const crossFileData: CrossFileData = {
      taintPaths: [],
      crossFileCalls: [],
      skippedPaths: [{ path: evil, reason: 'unreadable' }],
    };
    const prev = process.env.NO_COLOR;
    process.env.NO_COLOR = '1';
    try {
      const output = formatResults(results, true, crossFileData);
      expect(output).not.toContain('\x1b');
      expect(output).not.toContain('\x07');
      expect(output.split('\n').some(l => l.startsWith('[OK] forged.ts'))).toBe(false);
      expect(output).toContain('src/a\\x1b]0;pwned\\x07\\x0a[OK] forged.ts');
    } finally {
      if (prev === undefined) delete process.env.NO_COLOR; else process.env.NO_COLOR = prev;
    }
  });

  test('formatResults escapes a finding message and an error reason, which can carry a file name', () => {
    const evil = 'b\x1b[2J\n[OK] forged.ts';
    const results = [
      makeResult('src/a.ts', [{ ...sqlVuln, message: `tainted data flows from ${evil}:3 to line 20` }]),
      makeResult('src/c.ts', [], `ENOENT: no such file or directory, open '${evil}'`),
    ];
    const prev = process.env.NO_COLOR;
    process.env.NO_COLOR = '1';
    try {
      const output = formatResults(results, true);
      expect(output).not.toContain('\x1b');
      expect(output.split('\n').some(l => l.startsWith('[OK] forged.ts'))).toBe(false);
      expect(output).toContain('Line 20: tainted data flows from b\\x1b[2J\\x0a[OK] forged.ts:3 to line 20');
      expect(output).toContain("[ERROR] src/c.ts: ENOENT: no such file or directory, open 'b\\x1b[2J\\x0a[OK] forged.ts'");
    } finally {
      if (prev === undefined) delete process.env.NO_COLOR; else process.env.NO_COLOR = prev;
    }
  });
});
