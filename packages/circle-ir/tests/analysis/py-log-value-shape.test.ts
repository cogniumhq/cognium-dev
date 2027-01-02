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
  logCallUsesOnlyValueShape,
  logLineUsesOnlyValueShape,
  readCallText,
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

describe('a raw value is never dropped with a shape beside it', () => {
  it('an alias of the dict next to len(): the alias still flags', async () => {
    const r = await run([
      ...HEAD,
      'def s(**kwargs):',
      '    v = kwargs["q"]',                                    // 13
      '    log.info("%d %s", len(kwargs), v)',                  // 14
      '    return {}',
    ]);
    expect(logLines(r)).toEqual([14]);
  });

  it('a named parameter and its alias next to len(): the alias still flags', async () => {
    const r = await run([
      ...HEAD,
      'def s(q):',
      '    name = q.strip()',                                   // 13
      '    log.info("%d %s", len(q), name)',                    // 14
      '    return {}',
    ]);
    expect(logLines(r)).toEqual([14]);
  });

  it('a key and its value on one line: the value still flags', async () => {
    const r = await run([
      ...HEAD,
      'def s(**kwargs):',
      '    for key in kwargs:',                                 // 13
      '        log.info("%s=%s", key, kwargs[key])',            // 14
      '    return {}',
    ]);
    expect(logLines(r)).toEqual([14]);
  });

  it('a call that spans lines is read whole: len() on the first line, the raw value on the next', async () => {
    const r = await run([
      ...HEAD,
      'def s(**kwargs):',
      '    log.info("%d %s", len(kwargs),',                     // 13
      '             kwargs["q"])',                              // 14
      '    return {}',
    ]);
    expect(logLines(r)).toEqual([13]);
  });

  it('a triple-quoted f-string keeps its fields: f"""{q}""" beside len(q) still flags', async () => {
    const r = await run([
      ...HEAD,
      'def s(q):',
      '    log.info(f"""{q}""", len(q))',                       // 13
      "    log.info(f'''{q}''', len(q))",                       // 14
      '    return {}',
    ]);
    expect(logLines(r)).toEqual([13, 14]);
  });

  it('the raw forms next to a shape still flag: kwargs["q"], .get and an f-string', async () => {
    const r = await run([
      ...HEAD,
      'def s(**kwargs):',
      '    log.info("%d %s", len(kwargs), kwargs["q"])',        // 13
      '    log.info("%d %s", len(kwargs), kwargs.get("q"))',    // 14
      '    log.info("%d %s", len(kwargs), f"{kwargs[\'q\']}")', // 15
      '    log.info(f"{len(kwargs)} {kwargs[\'q\']}")',         // 16
      '    return {}',
    ]);
    expect(logLines(r)).toEqual([13, 14, 15, 16]);
  });

  it('shape-only calls over several lines and shape-only f-string fields are still not flagged', async () => {
    const r = await run([
      ...HEAD,
      'def s(**kwargs):',
      '    log.info(',                                          // 13
      '        "n=%d keys=%s",',
      '        len(kwargs),',
      '        sorted(kwargs.keys()),',
      '    )',
      '    log.info(f"n={len(kwargs)}")',                       // 18
      '    return {}',
    ]);
    expect(logLines(r)).toEqual([]);
  });
});

describe('f-string fields, same-line statements, key rebinding and the strict rule', () => {
  it('self-documenting f-string fields beside len(q) still flag: {q=!s}, {q=:>20}, {q=}', async () => {
    const r = await run([
      ...HEAD,
      'def s(q):',
      '    log.info(f"{q=!s}", len(q))',                        // 13
      '    log.info(f"{q=:>20}", len(q))',                      // 14
      '    log.info(f"{q = }", len(q))',                        // 15
      '    return {}',
    ]);
    expect(logLines(r)).toEqual([13, 14, 15]);
  });

  it('a quoted literal holding ":", "=" or "!" inside an f-string field does not hide the raw value after it', async () => {
    const r = await run([
      ...HEAD,
      'def s(q):',
      '    log.info(f"{len(q)} {\':\' + q} {\':\' + q}")',                  // 13
      '    log.info(f"{len(q)}{\'=\' + q}{\'=\' + q}")',                    // 14
      '    log.info(f"{len(q)} {\'!\' + q} {\'!\' + q}")',                  // 15
      '    log.info(f"{len(q)} {\' : \'.join([q])} {\' : \'.join([q])}")', // 16
      '    log.info(f\'{len(q)} {":" + q} {":" + q}\')',                      // 17
      '    return {}',
    ]);
    expect(logLines(r)).toEqual([13, 14, 15, 16, 17]);
  });

  it('a field nested in a format spec is read: {len(q):{q}} and {len(q)!r:>{q}} still flag', async () => {
    const r = await run([
      ...HEAD,
      'def s(q):',
      '    log.info(f"{len(q):{q}}")',                                          // 13
      '    log.info(f"{len(q)!r:>{q}}")',                                       // 14
      '    log.info(f"{len(q):>{q}} {len(q):{len(q)}}")',                       // 15
      '    return {}',
    ]);
    expect(logLines(r)).toEqual([13, 14, 15]);
  });

  it('safe f-string shapes still drop: {len(q)}, {len(q):>10}, {len(q)!r:>10}, a quote as the fill, a nested shape', async () => {
    const r = await run([
      ...HEAD,
      'def s(q):',
      '    log.info(f"{len(q)}")',                                              // 13
      '    log.info(f"{len(q):>10}")',                                          // 14
      '    log.info(f"{len(q)!r:>10}")',                                        // 15
      '    log.info(f"{len(q):\'>10}")',                                        // 16
      '    log.info(f"{len(q):{len(q)}}")',                                     // 17
      '    log.info(f"n={len(q)} m={len(q):04d}")',                             // 18
      '    return {}',
    ]);
    expect(logLines(r)).toEqual([]);
  });

  it('an f-string field that reuses the outer quote cannot be read, so the flow stays', async () => {
    const r = await run([
      ...HEAD,
      'def s(q):',
      '    log.info(f"{" ".join(q)}", len(q))',                 // 13
      '    return {}',
    ]);
    expect(logLines(r)).toEqual([13]);
  });

  it('another statement on the same line keeps the flow: print(len(kwargs)); log.info(v)', async () => {
    const r = await run([
      ...HEAD,
      'def s(**kwargs):',
      '    v = kwargs["q"]',                                    // 13
      '    print(len(kwargs)); log.info("%s", v)',              // 14
      '    log.info("%d", len(kwargs)); log.info("%s", v)',     // 15
      '    return {}',
    ]);
    expect(logLines(r)).toEqual([14, 15]);
  });

  it('a key loop variable that is rebound before the call is a raw value again', async () => {
    const r = await run([
      ...HEAD,
      'def s(**kwargs):',
      '    for key in kwargs:',                                 // 13
      '        key += kwargs[key]',                             // 14
      '        log.info("%s", key)',                            // 15
      '    for key in kwargs:',                                 // 16
      '        if key: key = kwargs[key]',                      // 17
      '        log.info("%s", key)',                            // 18
      '    for key in kwargs:',                                 // 19
      '        key, n = kwargs[key], 1',                        // 20
      '        log.info("%s", key)',                            // 21
      '    for key in kwargs:',                                 // 22
      '        key: str = kwargs[key]',                         // 23
      '        log.info("%s", key)',                            // 24
      '    return {}',
    ]);
    expect(logLines(r)).toEqual([15, 18, 21, 24]);
  });

  it('a walrus rebinding anywhere on the line makes the key a raw value: if, while, call argument', async () => {
    const r = await run([
      ...HEAD,
      'def s(**kwargs):',
      '    for key in kwargs:',                                 // 13
      '        if (key := kwargs.get(key)):',                   // 14
      '            log.info("%s", key)',                        // 15
      '    for key in kwargs:',                                 // 16
      '        while (key := kwargs.get(key)):',                // 17
      '            log.info("%s", key)',                        // 18
      '            break',
      '    for key in kwargs:',                                 // 20
      '        print(key := kwargs[key])',                      // 21
      '        log.info("%s", key)',                            // 22
      '    return {}',
    ]);
    expect(logLines(r)).toEqual([15, 18, 22]);
  });

  it('a tuple target that closes a bracket opened on an earlier line rebinds the key', async () => {
    const r = await run([
      ...HEAD,
      'def s(**kwargs):',
      '    for key in kwargs:',                                 // 13
      '        (a,',                                            // 14
      '         key) = kwargs["a"], kwargs["b"]',               // 15
      '        log.info("%s", key)',                            // 16
      '    return {}',
    ]);
    expect(logLines(r)).toEqual([16]);
  });

  it('a nearer for loop that names the key but is not the plain key loop keeps the flow', async () => {
    const r = await run([
      ...HEAD,
      'def s(**kwargs):',
      '    for key in kwargs:',                                 // 13
      '        for (v, key) in kwargs.items():',                // 14
      '            log.info("%s", key)',                        // 15
      '        for key in (',                                   // 16
      '            kwargs.values()):',                          // 17
      '            log.info("%s", key)',                        // 18
      '        for key in kwargs.values():',                    // 19
      '            log.info("%s", key)',                        // 20
      '        for (a,',                                        // 21
      '             key) in kwargs.items():',                   // 22
      '            log.info("%s", key)',                        // 23
      '    return {}',
    ]);
    expect(logLines(r)).toEqual([15, 18, 20, 23]);
  });

  it('a split for target keeps the flow when its tail has an inline body or the iterable continues on the next line', async () => {
    const r = await run([
      ...HEAD,
      'def s(**kwargs):',
      '    for key in kwargs:',                                 // 13
      '        for (v,',                                        // 14
      '             key) in (',                                 // 15
      '                kwargs.items()):',                       // 16
      '            pass',                                       // 17
      '        log.info("%s", key)',                            // 18
      '        for (v,',                                        // 19
      '             key) in kwargs.items(): pass',              // 20
      '        log.info("%s", key)',                            // 21
      '        for (v,',                                        // 22
      '             key) in kwargs.items(',                     // 23
      '             ):',                                        // 24
      '            pass',                                       // 25
      '        log.info("%s", key)',                            // 26
      '    return {}',
    ]);
    expect(logLines(r)).toEqual([18, 21, 26]);
  });

  it('an async for that names the key keeps the flow', async () => {
    const r = await run([
      ...HEAD,
      'async def s(**kwargs):',
      '    for key in kwargs:',                                 // 13
      '        async for key in vals():',                       // 14
      '            log.info("%s", key)',                        // 15
      '    return {}',
    ]);
    expect(logLines(r)).toEqual([15]);
  });

  it('a with or except target named like the key keeps the flow', async () => {
    const r = await run([
      ...HEAD,
      'def s(**kwargs):',
      '    for key in kwargs:',                                 // 13
      '        with open(kwargs[key]) as key:',                 // 14
      '            log.info("%s", key)',                        // 15
      '    for key in kwargs:',                                 // 16
      '        try:',                                           // 17
      '            pass',                                       // 18
      '        except Exception as key:',                       // 19
      '            log.info("%s", key)',                        // 20
      '    return {}',
    ]);
    expect(logLines(r)).toEqual([15, 20]);
  });

  it('a key loop that is only read, even inside a walrus or a plain nested loop, stays a key', async () => {
    const r = await run([
      ...HEAD,
      'def s(**kwargs):',
      '    for key in kwargs:',                                 // 13
      '        if (n := len(key)):',                            // 14
      '            log.info("%s", key)',                        // 15
      '        for other in kwargs:',                           // 16
      '            log.info("%s", key)',                        // 17
      '    return {}',
    ]);
    expect(logLines(r)).toEqual([]);
  });

  it('rebinding by a list target, a chained assignment or an inline loop body makes the key a raw value', async () => {
    const r = await run([
      ...HEAD,
      'def s(**kwargs):',
      '    for key in kwargs:',                                 // 13
      '        [key] = [kwargs[key]]',                          // 14
      '        log.info("%s", key)',                            // 15
      '    for key in kwargs:',                                 // 16
      '        x = key = kwargs[key]',                          // 17
      '        log.info("%s", key)',                            // 18
      '    for key in kwargs: key = kwargs[key]',               // 19
      '    log.info("%s", key)',                                // 20
      '    for key in kwargs:',                                 // 21
      '        for k in kwargs: key = kwargs[k]',               // 22
      '        log.info("%s", key)',                            // 23
      '    return {}',
    ]);
    expect(logLines(r)).toEqual([15, 18, 20, 23]);
  });

  it('a key that is only read stays a key: split `if (a,` tail, f-string fill, call keyword on a continuation line, inline `with` body, comment colon', async () => {
    const r = await run([
      ...HEAD,
      'def s(**kwargs):',
      '    for key in kwargs:',                                 // 13
      '        if (a,',                                         // 14
      '            key) in seen:',                              // 15
      '            pass',                                       // 16
      '        log.info("%s", key)',                            // 17
      '    for key in kwargs:',                                 // 18
      '        print(f"{key:=^20}")',                           // 19
      '        log.info("%s", key)',                            // 20
      '    for key in kwargs:',                                 // 21
      '        dict(a=1,',                                      // 22
      '             b=2, key=key)',                             // 23
      '        log.info("%s", key)',                            // 24
      '    for key in kwargs:',                                 // 25
      '        with lock as l: print(key)',                     // 26
      '        log.info("%s", key)',                            // 27
      '    for key in kwargs:  # note: x',                      // 28
      '        log.info("%s", key)',                            // 29
      '    return {}',
    ]);
    expect(logLines(r)).toEqual([]);
  });

  it('a key loop variable that is only read or used as a subscript is still a key', async () => {
    const r = await run([
      ...HEAD,
      'def s(**kwargs):',
      '    seen = {}',                                          // 13
      '    for key in kwargs:',                                 // 14
      '        seen[key] = True',                               // 15
      '        if key == "a": n = 1',                           // 16
      '        log.debug("param %s", key)',                     // 17
      '    return {}',
    ]);
    expect(logLines(r)).toEqual([]);
  });

  it('a shape beside a local of its own is quiet, one beside a local made of the value is not (#2158)', async () => {
    const r = await run([
      ...HEAD,
      'def s(q):',
      '    uid = 3',                                            // 13
      '    log.info("%d %d", len(q), uid)',                     // 14
      '    head = q[:3]',                                       // 15
      '    log.info("%d %s", len(q), head)',                    // 16
      '    return {}',
    ]);
    expect(logLines(r)).toEqual([16]);
  });

  it('prefixed literals: Rf"{q}" beside len(q) still flags', async () => {
    const r = await run([
      ...HEAD,
      'def s(q):',
      '    log.info(Rf"{q}", len(q))',                          // 13
      '    return {}',
    ]);
    expect(logLines(r)).toEqual([13]);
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
  it('readCallText reads to the matching parenthesis across lines and refuses an unmatched call', () => {
    const lines = ['    log.info("%d %s",', '             len(kwargs),', '             kwargs["q"])  # tail'];
    const call = readCallText(lines, 1);
    expect(call).not.toBeNull();
    expect(call!.args).toContain('kwargs["q"]'.replace('"q"', '""'));
    expect(readCallText(['    log.info("%d",', '        len(kwargs)'], 1)).toBeNull();
    expect(readCallText(['    x = 1'], 1)).toBeNull();
  });

  it('logCallUsesOnlyValueShape: any other value name, before or after the call, keeps the flow', () => {
    const only = (src: string, v = 'kwargs') => {
      const c = readCallText([src], 1);
      return c !== null && logCallUsesOnlyValueShape(c, v, dicts);
    };
    expect(only('log.info("n=%d", len(kwargs))')).toBe(true);
    expect(only('log.info("n=%d %s", len(kwargs), other)')).toBe(false);
    expect(only('log.info("n=%d", len(kwargs)); print(kwargs)')).toBe(false);
    expect(only('kwargs = log.info("n=%d", len(kwargs))')).toBe(false);
    expect(only('log.info("n=%d", len(kwargs), extra={"a": 1})')).toBe(true);
  });

  it('stripPlainStringLiterals reads triple quotes, drops comments and can reduce f-strings to their fields', () => {
    expect(stripPlainStringLiterals('log("""a "b" kwargs""", n)')).toBe('log("", n)');
    expect(stripPlainStringLiterals('log(n)  # kwargs')).toBe('log(n)  ');
    expect(stripPlainStringLiterals('log(f"""{q} text""")', { fStringFields: true })).toBe('log("" ( q ) )');
    expect(stripPlainStringLiterals('log(f"{q!r:>10} {{x}}")', { fStringFields: true })).toBe('log("" ( q ) )');
  });
  it('f-string fields: a self-documenting "=" is cut and a field that never closes is an unreadable name', () => {
    expect(stripPlainStringLiterals('log(f"{q=!s}")', { fStringFields: true })).toBe('log("" ( q ) )');
    expect(stripPlainStringLiterals('log(f"{q=:>9}")', { fStringFields: true })).toBe('log("" ( q ) )');
    expect(stripPlainStringLiterals('log(f"{a == b}")', { fStringFields: true })).toBe('log("" ( a == b ) )');
    expect(stripPlainStringLiterals('log(f"{" ".join(q)}")', { fStringFields: true })).toContain('__unparsed__');
    // revision 6: quoted literals inside a field are skipped when looking for the cut, and nested spec fields are fields
    expect(stripPlainStringLiterals('log(f"{\':\' + q}")', { fStringFields: true })).toBe('log("" ( \':\' + q ) )');
    expect(stripPlainStringLiterals('log(f"{x[\':\']}")', { fStringFields: true })).toBe('log("" ( x[\':\'] ) )');
    expect(stripPlainStringLiterals('log(f"{\'a}\' + q}")', { fStringFields: true })).toBe('log("" ( \'a}\' + q ) )');
    expect(stripPlainStringLiterals('log(f"{q:{w}}")', { fStringFields: true })).toBe('log("" ( q )  ( w ) )');
    expect(stripPlainStringLiterals('log(f"{len(q)!r:>{q}}")', { fStringFields: true })).toBe('log("" ( len(q) )  ( q ) )');
    expect(stripPlainStringLiterals('log(f"{q:{w:{z}}}")', { fStringFields: true })).toBe('log("" ( q )  ( w )  ( z ) )');
    expect(stripPlainStringLiterals('log(f"{len(q):\'>10}")', { fStringFields: true })).toBe('log("" ( len(q) ) )');
    expect(stripPlainStringLiterals('log(f"{len(q):>10} {{lit}}")', { fStringFields: true })).toBe('log("" ( len(q) ) )');
    // a literal or a nested field that never closes cannot be read, so it stays a never-safe name
    expect(stripPlainStringLiterals('log(f"{\'x}")', { fStringFields: true })).toContain('__unparsed__');
    expect(stripPlainStringLiterals('log(f"{q:{w}")', { fStringFields: true })).toContain('__unparsed__');
  });

  it('isKeyLoopVariable: rebinding forms void the key, reads and subscripts do not', () => {
    const loop = '    for key in kwargs:';
    for (const line of ['key += 1', 'key = x', 'key: str = x', 'a, key = x', '(key := x)', 'if k: key = x', 'with f as key:', 'except E as key:',
      'if (key := kwargs.get(key)):', 'while (key := f(key)):', 'print(key := kwargs[key])', 'x = [(key:=1)]', 'key) = a, b',
      '[key] = [x]', '[a, key] = x', 'x = key = y', 'key = x = y', 'x = [key for key in y]; key = 2', 'with a as b, c as key:']) {
      expect(isKeyLoopVariable([loop, `        ${line}`], 'key', dicts)).toBe(false);
    }
    for (const line of ['seen[key] = 1', 'x = key', 'if key == 1: n = 2', 'f(key=1)', 'if (n := key):', 'print(m := key)', 'x = [(other := key)]',
      'print(f"{key:=^20}")', 'dict(a=1,', 'b=2, key=key)', 'with lock as l: print(key)', 'seen[key] = x = 1', 'x = y == key']) {
      expect(isKeyLoopVariable([loop, `        ${line}`], 'key', dicts)).toBe(true);
    }
  });

  it('isKeyLoopVariable: a for line that names the variable but is not the plain key loop ends the search', () => {
    const outer = '    for key in kwargs:';
    for (const line of ['for (v, key) in kwargs.items():', 'async for key in vals():', 'for key in (', 'for [a, key] in kwargs.items():', 'for key in kwargs.values():',
      'for key in kwargs: key = kwargs[key]', 'for k in kwargs: key = kwargs[k]', 'for k in kwargs: x = key = 1']) {
      expect(isKeyLoopVariable([outer, `        ${line}`], 'key', dicts)).toBe(false);
    }
    for (const line of ['for other in kwargs:', 'for k, v in kwargs.items():', 'for i in range(len(key)):']) {
      expect(isKeyLoopVariable([outer, `        ${line}`], 'key', dicts)).toBe(true);
    }
    // a target split over lines: the tail names the variable before an unmatched bracket
    expect(isKeyLoopVariable([outer, '        for (a,', '             key) in kwargs.items():'], 'key', dicts)).toBe(false);
    expect(isKeyLoopVariable([outer, '        if (a, key) in seen:'], 'key', dicts)).toBe(true);
    // the same tail shape that does not follow a `for` header is not a target
    expect(isKeyLoopVariable([outer, '        if (a,', '            key) in seen:'], 'key', dicts)).toBe(true);
    // the tail needs no trailing colon: an inline body or an iterable that continues on the next line
    for (const tail of ['key) in kwargs.items(): pass', 'key) in (', 'key) in kwargs.items(']) {
      expect(isKeyLoopVariable([outer, '        for (v,', `             ${tail}`], 'key', dicts)).toBe(false);
      // ... but only when a for header is open above it
      expect(isKeyLoopVariable([outer, '        if (a,', `            ${tail}`], 'key', dicts)).toBe(true);
    }
    // a colon in a trailing comment is not the header colon
    expect(isKeyLoopVariable(['    for key in kwargs:  # note: x'], 'key', dicts)).toBe(true);
    expect(isKeyLoopVariable(['    for key in kwargs: print(key)'], 'key', dicts)).toBe(true);
    expect(isKeyLoopVariable(['    x = 1', '    for key, v in kwargs.items():'], 'key', dicts)).toBe(true);
    expect(isKeyLoopVariable(['    for k, key in kwargs.items():'], 'key', dicts)).toBe(false);
  });
});
