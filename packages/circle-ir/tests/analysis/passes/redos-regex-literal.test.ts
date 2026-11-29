/**
 * `redos-regex-literal` (CWE-1333) — a request value matched against a regex
 * literal that can backtrack exponentially, on JavaScript / TypeScript.
 *
 * Fixtures in `tests/fixtures/redos-regex-literal/`:
 *   - vulnerable.ts  — every `// FLAG` line gives exactly one finding
 *   - fixed.ts       — the same handlers with linear regexes: zero
 *   - safe-shapes.ts — near misses (values not from the request, linear or
 *                      bounded patterns, nothing mandatory after the group): zero
 *   - h3-vulnerable.ts / h3-safe.ts         — h3 handlers, `new RegExp('…')`,
 *                      overlapping alternation; FLAG / SOURCE lines, and zero
 *   - flask_vulnerable.py / flask_safe.py   — Python `re` and compiled
 *                      patterns on Flask request input; FLAG / SOURCE lines, and zero
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';
import { analyze, initAnalyzer } from '../../../src/analyzer.js';
import { hasExponentialBacktracking } from '../../../src/analysis/regex-backtracking.js';
import {
  MAX_GROUP_DEPTH,
  MAX_SOURCE_LENGTH,
  isExponentialRegex,
  parseRegex,
  pythonStringValue,
  regExpConstructorLiteral,
  requestMemberBase,
  splitRegexLiteral,
  stripWrappers,
} from '../../../src/analysis/passes/redos-regex-literal-pass.js';

const FIXTURES = resolve(dirname(fileURLToPath(import.meta.url)), '../../fixtures/redos-regex-literal');
const fixture = (name: string) => readFileSync(resolve(FIXTURES, name), 'utf8');

type R = Awaited<ReturnType<typeof analyze>>;
const redos = (r: R) => (r.findings ?? []).filter(f => f.rule_id === 'redos-regex-literal');

describe('redos-regex-literal: the regex', () => {
  it.each([
    '^(a+)+$',
    '^(a*)*$',
    '^([a-zA-Z0-9]+)*@example\\.com$',
    '^([a-zA-Z0-9]+[-._]?)+@example\\.com$',
    '^(\\w+\\s?)*$',
    '^(([a-z])+,?)+;$',
    '^(\\d+)+-x$',
    '^((a+))+$',
    '^(?:[a-z]+|b)+$',
    '^(?<w>\\w+)+!',
    '(x+x?)+y',
    '^([^/]+/?)*\\.js$',
    '^(a+){2,}$',
  ])('%s is exponential', (src) => {
    expect(isExponentialRegex(src)).toBe(true);
  });

  it.each([
    '^[a-zA-Z0-9]+@example\\.com$',
    '^[a-zA-Z0-9]+(?:[-._][a-zA-Z0-9]+)*@example\\.com$',
    '^\\w+(?:\\s\\w+)*$',
    '^(\\d+,)*\\d+$',
    '^(ab+)+$',
    '(a+)+',
    '^(a{1,3}){1,4}$',
    '^((a+)\\2)+$',
    '^(?=(a+)+)b$',
    '^[(a+)+]$',
    '^\\(a+\\)+$',
    '^(\\w+\\b)+!$',
    '^(a|b)+$',
  ])('%s is not reported', (src) => {
    expect(isExponentialRegex(src)).toBe(false);
  });

  it('skips the v flag and unparsable sources', () => {
    expect(isExponentialRegex('^(a+)+$', 'v')).toBe(false);
    expect(parseRegex('(a')).toBeNull();
    expect(parseRegex('a)')).toBeNull();
    expect(parseRegex('[a')).toBeNull();
  });

  // `d` groups nested inside each other, each repeated: `((…(a+)+…)+)+$`.
  const nested = (d: number) => '('.repeat(d) + 'a+' + ')+'.repeat(d) + '$';

  it('abstains on 2000 nested groups instead of overflowing the stack', () => {
    expect(() => parseRegex(nested(2000))).not.toThrow();
    expect(parseRegex(nested(2000))).toBeNull();
    expect(() => isExponentialRegex(nested(2000))).not.toThrow();
    expect(isExponentialRegex(nested(2000))).toBe(false);
    expect(isExponentialRegex(nested(20000))).toBe(false);
  });

  it('nesting limit: MAX_GROUP_DEPTH groups parse, one more does not', () => {
    expect(MAX_GROUP_DEPTH).toBe(100);
    expect(parseRegex(nested(MAX_GROUP_DEPTH))).not.toBeNull();
    expect(isExponentialRegex(nested(MAX_GROUP_DEPTH))).toBe(true);
    expect(parseRegex(nested(MAX_GROUP_DEPTH + 1))).toBeNull();
    expect(isExponentialRegex(nested(MAX_GROUP_DEPTH + 1))).toBe(false);
    // Lookarounds count toward the depth.
    const inLookahead = '(?=' + nested(MAX_GROUP_DEPTH).slice(0, -1) + ')x';
    expect(parseRegex(inLookahead)).toBeNull();
  });

  it('length limit: MAX_SOURCE_LENGTH characters parse, one more does not', () => {
    expect(MAX_SOURCE_LENGTH).toBe(10_000);
    const at = 'b'.repeat(MAX_SOURCE_LENGTH - '(a+)+$'.length) + '(a+)+$';
    expect(at.length).toBe(MAX_SOURCE_LENGTH);
    expect(isExponentialRegex(at)).toBe(true);
    expect(parseRegex('b' + at)).toBeNull();
    expect(isExponentialRegex('b' + at)).toBe(false);
  });

  it('splits a regex literal', () => {
    expect(splitRegexLiteral('/^(a+)+$/iu')).toEqual({ source: '^(a+)+$', flags: 'iu' });
    expect(splitRegexLiteral('/[/]x/')).toEqual({ source: '[/]x', flags: '' });
    expect(splitRegexLiteral('a / b / c')).toBeNull();
    expect(splitRegexLiteral('/a/ + b / c')).toBeNull();
    expect(splitRegexLiteral('// comment')).toBeNull();
  });
});

describe('redos-regex-literal: the value', () => {
  it.each([
    ['req.query.q', 'req'],
    ["req.body['email']", 'req'],
    ['request.headers.host', 'request'],
    ['req.params.id as string', 'req'],
    ['String(req.query.q).trim()', 'req'],
    ["(req.query.q as string) || ''", 'req'],
    ['req.body', 'req'],
  ])('%s is a request value', (expr, base) => {
    expect(requestMemberBase(expr)).toBe(base);
  });

  it.each([
    'req.query', 'req.query.q.length', 'req.user.email', 'res.locals.q', 'reqs.query.q',
    'req.query.q.split(",")', 'foo(req.query.q)', 'req.query[q]',
  ])('%s is not', (expr) => {
    expect(requestMemberBase(expr)).toBeNull();
  });

  it('strips value-preserving wrappers', () => {
    expect(stripWrappers('String(req.query.q).toLowerCase()')).toBe('req.query.q');
    expect(stripWrappers('req.body.x!')).toBe('req.body.x');
  });
});

describe('redos-regex-literal: fixtures', () => {
  beforeAll(async () => { await initAnalyzer(); });

  it('vulnerable.ts: one finding per FLAG line, CWE-1333, medium', async () => {
    const code = fixture('vulnerable.ts');
    const expected = code.split('\n').flatMap((l, i) => (l.includes('// FLAG') ? [i + 1] : []));
    const found = redos(await analyze(code, 'vulnerable.ts', 'typescript'));
    expect(found.map(f => f.line).sort((a, b) => a - b)).toEqual(expected);
    for (const f of found) {
      expect(f.cwe).toBe('CWE-1333');
      expect(f.severity).toBe('medium');
      expect(f.category).toBe('security');
    }
  });

  it('fixed.ts: no finding', async () => {
    expect(redos(await analyze(fixture('fixed.ts'), 'fixed.ts', 'typescript'))).toEqual([]);
  });

  it('safe-shapes.ts: no finding', async () => {
    expect(redos(await analyze(fixture('safe-shapes.ts'), 'safe-shapes.ts', 'typescript'))).toEqual([]);
  });

  it('JavaScript: an Express handler', async () => {
    const code = [
      "const app = require('express')();",
      "app.get('/check', function checkEmail(req, res) {",
      '  const email = req.query.email;',
      '  const ok = /^([a-zA-Z0-9]+)*@example\\.com$/.test(email);',
      '  res.json({ ok });',
      '});',
    ].join('\n');
    expect(redos(await analyze(code, 'app.js', 'javascript')).map(f => f.line)).toEqual([4]);
  });

  it('a 2000-deep nested literal: no throw, no finding; a normal one beside it still fires', async () => {
    const deep = '('.repeat(2000) + 'a+' + ')+'.repeat(2000) + '$';
    const code = [
      "const app = require('express')();",
      "app.get('/x', function check(req, res) {",
      `  const deep = /${deep}/.test(req.query.q);`,
      '  const ok = /^(\\w+\\s?)*$/.test(req.query.name);',
      '  res.json({ deep, ok });',
      '});',
    ].join('\n');
    // Before the depth cap this call threw `RangeError: Maximum call stack size exceeded`.
    const r = await analyze(code, 'deep.js', 'javascript');
    expect(redos(r).map(f => f.line)).toEqual([4]);
  });

  it('other languages are not scanned', async () => {
    const code = 'package main\n\nimport "regexp"\n\nvar re = regexp.MustCompile(`^(a+)+$`)\n';
    expect(redos(await analyze(code, 'a.go', 'go'))).toEqual([]);
  });

  it('can be disabled', async () => {
    const r = await analyze(fixture('vulnerable.ts'), 'vulnerable.ts', 'typescript', { disabledPasses: ['redos-regex-literal'] } as never);
    expect(redos(r)).toEqual([]);
  });
});

const marked = (code: string, mark: string) => code.split('\n').flatMap((l, i) => (l.includes(mark) ? [i + 1] : []));

describe('redos-regex-literal: overlapping alternation and other dialects', () => {
  it.each([
    '^(a|a)*$',
    '^(\\d|\\d\\d)+$',
    '(a|a)*b',
    '^(\\w|\\d)+$',
    '^(?:a|ab|b)*c$',
    '^(x+x+)+y$',
    '^(a*b*)*$',
    '^(\\d{1,3}\\.?)+$',
  ])('%s is exponential', (src) => {
    expect(isExponentialRegex(src)).toBe(true);
  });

  it.each([
    '^(a|b)*$',
    '^\\d+\\d+$',
    '^(\\d+,)*\\d+$',
    '^(?:[a-z]+\\.)*[a-z]+$',
    '^(\\d{1,3}\\.)+$',
    '(a|a)*',
    '^(a|a)*b?',
  ])('%s is not reported', (src) => {
    expect(isExponentialRegex(src)).toBe(false);
  });

  it('flags: case folding makes two branches overlap; dotAll and multiline are read', () => {
    expect(isExponentialRegex('^(a|A)*!$')).toBe(false);
    expect(isExponentialRegex('^(a|A)*!$', 'i')).toBe(true);
    expect(isExponentialRegex('^(.|\\n)*x$')).toBe(false);
    expect(isExponentialRegex('^(.|\\n)*x$', 's')).toBe(true);
  });

  it('Python syntax: named groups, inline flags, verbose mode, \\Z, fullmatch', () => {
    const py = (src: string, opts: { flags?: string; fullMatch?: boolean } = {}) =>
      hasExponentialBacktracking(src, { dialect: 'python', ...opts });
    expect(py('^(?P<user>[a-z0-9._-]+)+@x\\.com\\Z')).toBe(true);
    expect(py('(?i)^(a|A)*!')).toBe(true);
    expect(py('(?x) ^ ( \\w+ \\s? )* $   # words')).toBe(true);
    expect(py('(?#note)^(\\w+\\s?)*$')).toBe(true);
    expect(py('(\\d|\\d\\d)+')).toBe(false);
    expect(py('(\\d|\\d\\d)+', { fullMatch: true })).toBe(true);
    expect(py('^(?P<a>x+)(?P=a)+$')).toBe(false); // backreference: skipped
    expect(py('^(?>a+)+$')).toBe(false); // atomic group: skipped
    expect(py('^(a++)+$')).toBe(false); // possessive: skipped
  });

  it('Python: \\w, \\d, \\s and \\b are Unicode classes unless re.ASCII', () => {
    const py = (src: string, flags = '') => hasExponentialBacktracking(src, { dialect: 'python', flags });
    // `\w` reads `é`, and so does `[À-ÿ]`.
    expect(py('^(?:\\w|[À-ÿ])+$')).toBe(true);
    expect(py('^(?:\\d|[\u0660-\u0669])+$')).toBe(true);
    expect(py('^(?:\\s|\\x1c)+$')).toBe(true);
    // `\\b` between `é` and `a`: none in Unicode (both are word characters), one in ASCII.
    expect(py('^(?:é\\ba|éa)+!$')).toBe(false);
    expect(py('^(?:é\\ba|éa)+!$', 'a')).toBe(true);
    // JavaScript, `re.ASCII` and `(?a)`: ASCII classes.
    expect(isExponentialRegex('^(?:\\w|[À-ÿ])+$')).toBe(false);
    expect(py('^(?:\\w|[À-ÿ])+$', 'a')).toBe(false);
    expect(py('(?a)^(?:\\w|[À-ÿ])+$')).toBe(false);
    expect(py('^(?:\\d|[\u0660-\u0669])+$', 'a')).toBe(false);
    // What Python's `\\w` does not read: emoji, punctuation, white space.
    expect(py('^(?:\\w|[\\U0001F600-\\U0001F64F])+$')).toBe(false);
    expect(py('^(?:\\w|[\u2010-\u2027])+$')).toBe(false);
    expect(py('^(?:\\w|\\s)+$')).toBe(false);
  });

  it('reads literal arguments of the RegExp constructor and Python strings', () => {
    expect(regExpConstructorLiteral("new RegExp('^(a+)+$', 'i')")).toEqual({ source: '^(a+)+$', flags: 'i' });
    expect(regExpConstructorLiteral('RegExp("\\\\d+")')).toEqual({ source: '\\d+', flags: '' });
    expect(regExpConstructorLiteral('new RegExp(`^${p}$`)')).toBeNull();
    expect(regExpConstructorLiteral('new RegExp(pattern)')).toBeNull();
    expect(pythonStringValue("r'^(\\w+)+$'")).toBe('^(\\w+)+$');
    expect(pythonStringValue("'\\\\d' r'+'")).toBe('\\d+');
    expect(pythonStringValue("f'{x}+'")).toBeNull();
  });
});

describe('redos-regex-literal: h3 handlers and Python views', () => {
  beforeAll(async () => { await initAnalyzer(); });

  it('h3-vulnerable.ts: one finding per FLAG line, each with its SOURCE line and the bindings between', async () => {
    const code = fixture('h3-vulnerable.ts');
    const found = redos(await analyze(code, 'h3-vulnerable.ts', 'typescript'));
    expect(found.map(f => f.line)).toEqual(marked(code, '// FLAG'));
    expect(found.map(f => f.source?.line)).toEqual(marked(code, 'SOURCE'));
    const tidy = found[2];
    expect(tidy.steps).toEqual([{ file: 'h3-vulnerable.ts', line: tidy.line - 1, note: '`name` holds the request value' }]);
    expect(found.every(f => f.cwe === 'CWE-1333' && f.severity === 'medium')).toBe(true);
  });

  it('h3-safe.ts: no finding', async () => {
    expect(redos(await analyze(fixture('h3-safe.ts'), 'h3-safe.ts', 'typescript'))).toEqual([]);
  });

  it('flask_vulnerable.py: one finding per FLAG line, each with its SOURCE line', async () => {
    const code = fixture('flask_vulnerable.py');
    const found = redos(await analyze(code, 'flask_vulnerable.py', 'python'));
    expect(found.map(f => f.line).sort((a, b) => a - b)).toEqual(marked(code, '# FLAG'));
    const bySink = new Map(found.map(f => [f.line, f.source?.line]));
    const sources = marked(code, 'SOURCE');
    expect(marked(code, '# FLAG').map(l => bySink.get(l))).toEqual(sources);
    expect(found.find(f => f.line === sources[1] + 2)?.steps?.map(s => s.line)).toEqual([sources[1] + 1]);
  });

  it('flask_safe.py: no finding', async () => {
    expect(redos(await analyze(fixture('flask_safe.py'), 'flask_safe.py', 'python'))).toEqual([]);
  });

  it('a Unicode \\w overlapping a Latin-1 range; re.ASCII and a bytes pattern keep it ASCII', async () => {
    const code = [
      'import re',
      'from flask import Flask, request',
      'app = Flask(__name__)',
      '',
      "@app.route('/name')",
      'def name():',
      "    if re.match(r'^(?:\\w|[À-ÿ])+$', request.args['n']):",
      "        return 'ok'",
      "    if re.match(r'^(?:\\w|[À-ÿ])+$', request.args['m'], re.ASCII):",
      "        return 'ok'",
      "    if re.compile(rb'^(?:\\w|[\\xc0-\\xff])+$').match(request.args['b'].encode()):",
      "        return 'ok'",
      "    return 'no'",
    ].join('\n');
    expect(redos(await analyze(code, 'names.py', 'python')).map(f => [f.line, f.source?.line])).toEqual([[7, 7]]);
  });

  it('Express: `new RegExp` bound once, a request value through a local', async () => {
    const code = [
      "const app = require('express')();",
      "const EMAIL = new RegExp('^([a-z0-9._-]+)+@example\\\\.com$');",
      "app.get('/check', (req, res) => {",
      '  const email = String(req.query.email);',
      '  res.json({ ok: EMAIL.test(email) });',
      '});',
      "app.get('/safe', (req, res) => {",
      "  res.json({ ok: /^[a-z0-9._-]+@example\\.com$/.test(String(req.query.email)) });",
      '});',
    ].join('\n');
    const found = redos(await analyze(code, 'app.js', 'javascript'));
    expect(found.map(f => [f.line, f.source?.line])).toEqual([[5, 4]]);
  });
});
