/**
 * Python log_injection: value-shape rules.
 *
 * `len(x)`, `json.dumps(x)` and the keys of a `**kwargs` dict reach a logging
 * call without the request value's text; the value itself, a lookup into the
 * dict, or the values still flag. Fixtures follow the Python `logging` and
 * `json` documentation and the webargs / flask-apispec view idioms.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';
import {
  countIdentifier,
  isKeyLoopVariable,
  logLineUsesOnlyValueShape,
  stripPlainStringLiterals,
} from '../../src/analysis/py-log-value-shape.js';

type Result = Awaited<ReturnType<typeof analyze>>;
const run = (lines: string[]): Promise<Result> => analyze(lines.join('\n'), 'app.py', 'python');
const logLines = (r: Result): number[] =>
  (r.taint.flows ?? []).filter(f => f.sink_type === 'log_injection').map(f => f.sink_line).sort((a, b) => a - b);

beforeAll(async () => {
  await initAnalyzer();
});

const HEAD = [
  'import json',
  'import logging',
  'from flask import Flask',
  'from flask_apispec import use_kwargs',
  'from webargs import fields',
  '',
  'app = Flask(__name__)',
  'log = logging.getLogger(__name__)',
  '',
  '@app.route("/s")',
  '@use_kwargs({"q": fields.Str()}, location="query")',
];

describe('**kwargs view: shape-only uses do not flag log_injection', () => {
  it('len(kwargs), the keys, a key loop and json.dumps(kwargs) are not flagged', async () => {
    const r = await run([
      ...HEAD,
      'def s(**kwargs):',
      '    log.info("n=%d", len(kwargs))',                      // 13
      '    log.info("keys=%s", sorted(kwargs.keys()))',         // 14
      '    log.info("keys=%s", list(kwargs))',                  // 15
      '    for key in kwargs:',                                 // 16
      '        log.debug("param %s", key)',                     // 17
      '    log.info("dump=%s", json.dumps(kwargs))',            // 18
      '    return {}',
    ]);
    expect(logLines(r)).toEqual([]);
  });

  it('the value itself, a lookup, the values and an f-string still flag', async () => {
    const r = await run([
      ...HEAD,
      'def s(**kwargs):',
      '    log.info("all=%s", kwargs)',                         // 13
      '    log.info("q=%s", kwargs["q"])',                      // 14
      '    log.info("q=%s", kwargs.get("q"))',                  // 15
      '    log.info("v=%s", list(kwargs.values()))',            // 16
      '    log.info(f"q={kwargs[\'q\']}")',                     // 17
      '    return {}',
    ]);
    expect(logLines(r)).toEqual([13, 14, 15, 16, 17]);
  });

  it('a shape-only use beside a raw use on the same line still flags', async () => {
    const r = await run([
      ...HEAD,
      'def s(**kwargs):',
      '    log.info("%d %s", len(kwargs), kwargs["q"])',        // 13
      '    log.info("%s %s", json.dumps(kwargs), kwargs.get("q"))', // 14
      '    return {}',
    ]);
    expect(logLines(r)).toEqual([13, 14]);
  });

  it('the values of a key/value loop still flag, the key does not', async () => {
    const r = await run([
      ...HEAD,
      'def s(**kwargs):',
      '    for k, v in kwargs.items():',                        // 13
      '        log.info("key %s", k)',                          // 14
      '        log.info("value %s", v)',                        // 15
      '    return {}',
    ]);
    expect(logLines(r)).not.toContain(14);
  });
});

describe('named parameter: len and json.dumps', () => {
  it('len(q) and json.dumps(q) are not flagged; q itself and list(q) are', async () => {
    const r = await run([
      ...HEAD,
      'def s(q):',
      '    log.info("n=%d", len(q))',                           // 13
      '    log.info("dump=%s", json.dumps({"q": q}))',          // 14
      '    log.info("dump=%s", json.dumps(q))',                 // 15
      '    log.info("q=%s", q)',                                // 16
      '    log.info("chars=%s", list(q))',                      // 17
      '    return {}',
    ]);
    expect(logLines(r)).toEqual([16, 17]);
  });
});

describe('only log_injection is gated', () => {
  it('json.dumps(kwargs) in a SQL query still flags sql_injection', async () => {
    const r = await run([
      'import json',
      'import sqlite3',
      'from flask import Flask',
      'from flask_apispec import use_kwargs',
      'from webargs import fields',
      '',
      'app = Flask(__name__)',
      '',
      '@app.route("/s")',
      '@use_kwargs({"q": fields.Str()}, location="query")',
      'def s(**kwargs):',
      '    conn = sqlite3.connect("app.db")',
      '    return {"rows": conn.execute("SELECT * FROM t WHERE q = \'%s\'" % kwargs["q"]).fetchall()}',
    ]);
    expect((r.taint.flows ?? []).filter(f => f.sink_type === 'sql_injection').length).toBeGreaterThan(0);
  });
});

describe('py-log-value-shape (text rules)', () => {
  const dicts = new Set(['kwargs']);

  it('countIdentifier ignores attributes and longer names', () => {
    expect(countIdentifier('a(kwargs) + kwargs2 + obj.kwargs + kwargs', 'kwargs')).toBe(2);
  });

  it('stripPlainStringLiterals blanks plain strings and keeps f-string fields', () => {
    expect(stripPlainStringLiterals('log("kwargs %d", n)')).toBe('log("", n)');
    expect(stripPlainStringLiterals('log(f"{kwargs}")')).toBe('log(f"{kwargs}")');
  });

  it('a word inside plain text is not a use of the variable', () => {
    expect(logLineUsesOnlyValueShape('log.info("kwargs=%d", len(kwargs))', 'kwargs', dicts)).toBe(true);
  });

  it('a line that does not mention the variable is left alone', () => {
    expect(logLineUsesOnlyValueShape('log.info("x")', 'kwargs', dicts)).toBe(false);
  });

  it('key wrappers apply to a **kwargs dict only', () => {
    expect(logLineUsesOnlyValueShape('log.info(sorted(q))', 'q', new Set())).toBe(false);
    expect(logLineUsesOnlyValueShape('log.info(sorted(kwargs))', 'kwargs', dicts)).toBe(true);
    expect(logLineUsesOnlyValueShape('log.info(list(kwargs.values()))', 'kwargs', dicts)).toBe(false);
  });

  it('unbalanced or attribute forms are not credited', () => {
    expect(logLineUsesOnlyValueShape('log.info(len(kwargs', 'kwargs', dicts)).toBe(false);
    expect(logLineUsesOnlyValueShape('log.info(obj.len(kwargs))', 'kwargs', dicts)).toBe(false);
    expect(logLineUsesOnlyValueShape('log.info(strlen(kwargs))', 'kwargs', dicts)).toBe(false);
  });

  it('isKeyLoopVariable: keys yes, a rebinding or another iterable no', () => {
    expect(isKeyLoopVariable(['    for key in kwargs:'], 'key', dicts)).toBe(true);
    expect(isKeyLoopVariable(['    for key in kwargs.keys():'], 'key', dicts)).toBe(true);
    expect(isKeyLoopVariable(['    for k, v in kwargs.items():'], 'k', dicts)).toBe(true);
    expect(isKeyLoopVariable(['    for k, v in kwargs.items():'], 'v', dicts)).toBe(false);
    expect(isKeyLoopVariable(['    for key in names:'], 'key', dicts)).toBe(false);
    expect(isKeyLoopVariable(['    for key in kwargs:', '    key = kwargs["q"]'], 'key', dicts)).toBe(false);
  });
});
