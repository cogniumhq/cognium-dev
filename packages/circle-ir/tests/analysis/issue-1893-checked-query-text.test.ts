/**
 * cognium-dev#1893: a request value in the query text beside an array of bound
 * values is quiet after a check that leaves only a list, a number or a word.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const TOP = `const _ = require('lodash');
const assert = require('assert');
const validator = require('validator');
const SORTS = ['name', 'age'];
const COLUMNS = { name: 'name', age: 'age' };
const WORD = /^[a-z_]+$/;
`;
const END = 'return res.end();';

async function reported(checks: string, before = '', language: 'javascript' | 'typescript' = 'javascript', value = 'm'): Promise<boolean> {
  const code = `const express = require('express');
const db = require('mysql').createConnection({});
const app = express();
${TOP}${before}
app.get('/x', async (req, res) => {
  ${language === 'typescript' ? 'const m = req.query.m as string;' : 'const m = req.query.m;'}
  const id = req.query.id;
  const n = req.body.n;
  ${checks.replace('QUERY', `db.query('SELECT * FROM t WHERE id = ? ORDER BY ' + ${value}, [id]);`)}
});
`;
  const ir = await analyze(code, language === 'typescript' ? 'src/a.ts' : 'src/a.js', language);
  return (ir.taint.flows ?? []).some((f) => f.sink_type === 'sql_injection');
}

const rejects = (condition: string): string => `if (${condition}) ${END}\n  QUERY`;

// Each name, conditions that reject every other value, and conditions that do not.
const CONDITIONS: Array<[string, string[], string[]]> = [
  ['isNaN', ['isNaN(m)', 'isNaN(+m)', 'isNaN(Number(m))', 'Number.isNaN(+m)', 'Number.isNaN(Number(m))', '!m || isNaN(m)'],
    ['!isNaN(m)', 'isNaN(id)', 'isNaN(parseInt(m))', 'isNaN(parseInt(m, 10))', 'isNaN(parseFloat(m))', 'Number.isNaN(m)', 'Number.isNaN(parseInt(m))', 'isNaN(m) && id', 'isNaN(m.length)']],
  ['Number tests', ['!Number.isInteger(+m)', '!Number.isInteger(Number(m))', '!Number.isInteger(m)', '!Number.isSafeInteger(+m)', '!Number.isFinite(Number(m))', '!isFinite(m)'],
    ['Number.isInteger(+m)', '!Number.isInteger(+id)', '!Number.isInteger(parseInt(m))', '!Number.isFinite(parseFloat(m))', '!isFinite(parseInt(m))']],
  ['typeof', ["typeof m !== 'number'", "typeof m != 'number'", "'number' !== typeof m", "!(typeof m === 'number')"],
    ["typeof m !== 'string'", "typeof m === 'number'", "typeof id !== 'number'", "typeof m !== 'object'"]],
  ['validator', ['!validator.isInt(m)', '!validator.isInt(m, { min: 1 })', '!validator.isNumeric(m)', '!validator.isAlpha(m)', "!validator.isAlpha(m, 'en-US')", '!validator.isUUID(m)', '!validator.isUUID(m, 4)', '!validator.isAlphanumeric(String(m))'],
    ['validator.isInt(m)', '!validator.isInt(id)', '!validator.isEmail(m)', '!validator.isLength(m, { max: 90 })', '!validator.isAscii(m)', "!validator.isAlpha(m, 'en-US', { ignore: ' ;' })", '!validator.isAlpha(m, id)', '!other.isInt(m)']],
  ['a list', ['!SORTS.includes(m)', '!_.includes(SORTS, m)', '!~SORTS.indexOf(m)', '!SORTS.some(s => s === m)', '!SORTS.some((s) => { return s === m; })', 'SORTS.every(s => s !== m)', '!SORTS.find(s => s === m)', 'SORTS.includes(m) === false', 'SORTS.includes(m) !== true', '!SORTS.includes(m.toLowerCase())', '!SORTS.includes(String(m))'],
    ['!_.includes(SORTS, id)', '!_.includes(m, SORTS)', '!_.includes(id, m)', '~SORTS.indexOf(m)', '!~SORTS.indexOf(id)', 'SORTS.some(s => s === m)', '!SORTS.some(s => s !== m)', '!SORTS.some(s => s === m || id)', '!SORTS.some(m => m === m)', '!id.some(s => s === m)', '!SORTS.every(s => s !== m)', 'SORTS.some(s => s !== m)', 'SORTS.includes(m) === true', 'SORTS.find(s => s === m) === false', '!SORTS.includes(m.length)', '!m.includes(SORTS)']],
  ['a pattern', ['!m.match(/^[a-z_]+$/)', 'm.match(/^\\d+$/) === null', '!/^[a-zA-Z0-9_-]+$/.exec(m)', '!WORD.test(m)', '!/^[\\w-]{1,20}$/.test(m)', '!/^[a-z0-9-_]+$/i.test(m)', '/[^a-z_]/.test(m)', '/[^\\w-]/.test(m)', '/\\W/.test(m)', 'm.match(/[^a-z_]/)'],
    ['m.match(/^[a-z_]+$/)', '!id.match(/^[a-z_]+$/)', '!m.match(/[a-z_]+/)', '!m.match(/^[a-z_]+/)', '!m.match(/[a-z_]+$/)', '!m.match(/^[a-z_]+$/m)', '!m.match(/^[a-z_ ;]+$/)', '!m.match(/^[A-z]+$/)', '!m.match(/^[0-z]+$/)', '!m.match(/^.+$/)', '!m.match(/^[^;]+$/)', '!m.match(/^a|b$/)',
      '!/[^a-z_]/.test(m)', '/[^a-z_]/.test(id)', '/[^a-z_ ;]/.test(m)', '/[^A-z]/.test(m)', '/^[^a-z_]/.test(m)', '/[^a-z_]$/.test(m)', '/[a-z_]/.test(m)', '/[;]/.test(m)', '/\\w/.test(m)', '!/[^a-z]*/.test(m)']],
];

describe.each(CONDITIONS)('#1893 a check by %s', (_name, quiet, raw) => {
  it.each(quiet.map((c) => [c]))('if (%s) return: quiet', async (condition) => {
    expect(await reported(rejects(condition))).toBe(false);
  });
  it.each(raw.map((c) => [c]))('if (%s) return: reported', async (condition) => {
    expect(await reported(rejects(condition))).toBe(true);
  });
});

describe('#1893 how a check leaves', () => {
  it.each<[string, string, string]>([
    ['a condition that does not leave', rejects('isNaN(m)'), "if (isNaN(m)) console.log('?');\n  QUERY"],
    ['else', `if (SORTS.includes(m)) {\n    console.log('ok');\n  } else {\n    ${END}\n  }\n  QUERY`, `if (SORTS.includes(m)) {\n    console.log('ok');\n  } else {\n    console.log('?');\n  }\n  QUERY`],
    ['else of the other way round', `if (!SORTS.includes(m)) {\n    ${END}\n  } else {\n    console.log('ok');\n  }\n  QUERY`, `if (!SORTS.includes(m)) {\n    console.log('?');\n  } else {\n    ${END}\n  }\n  QUERY`],
    ['a switch', `switch (m) {\n    case 'name':\n    case 'age':\n      break;\n    default:\n      ${END}\n  }\n  QUERY`, `switch (m) {\n    case 'name':\n    case 'age':\n      break;\n    default:\n      console.log('?');\n      break;\n  }\n  QUERY`],
    ['a switch with a block', `switch (m) {\n    case 'name': break;\n    default: { res.status(400); ${END} }\n  }\n  QUERY`, `switch (m) {\n    case 'name': break;\n    default: { if (id) break; ${END} }\n  }\n  QUERY`],
    ['a switch over fixed cases', `switch (m) {\n    case 'name': break;\n    default: ${END}\n  }\n  QUERY`, `switch (m) {\n    case req.query.z: break;\n    default: ${END}\n  }\n  QUERY`],
    ['a switch with a default', `switch (m) {\n    case 'name': break;\n    default: ${END}\n  }\n  QUERY`, `switch (m) {\n    case 'name': break;\n    case 'age': ${END}\n  }\n  QUERY`],
    ['a switch over the value', `switch (m) {\n    case 'name': break;\n    default: ${END}\n  }\n  QUERY`, `switch (id) {\n    case 'name': break;\n    default: ${END}\n  }\n  QUERY`],
    ['a case', "switch (m) {\n    case 'name':\n    case 'age':\n      QUERY\n  }", "switch (m) {\n    case 'name': break;\n    default:\n      QUERY\n  }"],
    ['a case after the default', "switch (m) {\n    case 'name':\n      QUERY\n      break;\n    default:\n  }", "switch (m) {\n    default:\n    case 'name':\n      QUERY\n  }"],
    ['assert', 'assert(SORTS.includes(m));\n  QUERY', 'console.assert(SORTS.includes(m));\n  QUERY'],
    ['assert.ok', "assert.ok(SORTS.includes(m), 'sort');\n  QUERY", 'assert.ok(m, SORTS.includes(m));\n  QUERY'],
    ['assert before the use', 'assert(SORTS.includes(m));\n  QUERY', 'QUERY\n  assert(SORTS.includes(m));'],
    ['assert that is not caught', 'assert(!isNaN(m));\n  QUERY', 'try { assert(!isNaN(m)); } catch (e) { console.log(e); }\n  QUERY'],
  ])('%s', async (_name, quiet, raw) => {
    expect(await reported(quiet)).toBe(false);
    expect(await reported(raw)).toBe(true);
  });

  it('assert under another name, and another function of the module', async () => {
    const imported = (what: string, call: string): Promise<boolean> => reported(`${call}\n  QUERY`, `import ${what} from 'node:assert';`, 'typescript');
    expect(await imported('check', 'check(SORTS.includes(m));')).toBe(false);
    expect(await imported('{ strict as check }', 'check(SORTS.includes(m));')).toBe(false);
    expect(await imported('{ ok }', 'ok(SORTS.includes(m));')).toBe(false);
    expect(await imported('{ equal }', 'equal(SORTS.includes(m), id);')).toBe(true);
    expect(await imported('{ notEqual as ok }', 'ok(SORTS.includes(m), true);')).toBe(true);
  });

  it.each<[string, string, string]>([
    ['after a check', "if (isNaN(v)) return res.end();\n  QUERY", 'if (isNaN(v)) return res.end();\n  v = req.query.z;\n  QUERY'],
    ['in the else of a check', "if (!SORTS.includes(v)) return res.end();\n  else console.log('ok');\n  QUERY", 'if (!SORTS.includes(v)) return res.end();\n  else v = req.query.z;\n  QUERY'],
    ['in a case', "switch (v) {\n    case 'name': break;\n    default: return res.end();\n  }\n  QUERY", "switch (v) {\n    case 'name': v = req.query.z; break;\n    default: return res.end();\n  }\n  QUERY"],
    ['by the default of a switch', "switch (v) {\n    case 'name': break;\n    default: v = 'age';\n  }\n  QUERY", "switch (v) {\n    case 'name': break;\n    default: v = req.query.z;\n  }\n  QUERY"],
  ])('a new value %s', async (_name, quiet, raw) => {
    expect(await reported(`let v = m;\n  ${quiet}`, '', 'javascript', 'v')).toBe(false);
    expect(await reported(`let v = m;\n  ${raw}`, '', 'javascript', 'v')).toBe(true);
  });

  it('a number of the body', async () => {
    expect(await reported(rejects("typeof n !== 'number'"), '', 'javascript', 'n')).toBe(false);
    expect(await reported(rejects("typeof n !== 'string'"), '', 'javascript', 'n')).toBe(true);
  });
});

describe('#1893 a check in a function of the file', () => {
  const VALID = rejects('!valid(m)');
  it.each<[string, string, string]>([
    ['a list', 'function valid(v) { return SORTS.includes(v); }', 'function valid(v) { return v.includes(SORTS); }'],
    ['an arrow', 'const valid = (v) => WORD.test(v);', 'const valid = (v) => /[a-z]+/.test(v);'],
    ['texts', "function valid(v) { return v === 'name' || v === 'age'; }", "function valid(v) { return v === 'name' || v; }"],
    ['its own value', "function valid(v) { return v === 'name'; }", 'function valid(v) { return v === v; }'],
    ['a number', 'function valid(v) { return !isNaN(v); }', 'function valid(v) { return !isNaN(parseInt(v)); }'],
    ['several returns', 'function valid(v) {\n  if (!v) return false;\n  if (SORTS.includes(v)) return true;\n  return false;\n}', 'function valid(v) {\n  if (!v) return false;\n  if (SORTS.includes(v)) return false;\n  return true;\n}'],
    ['a rejecting return', 'function valid(v) {\n  if (!SORTS.includes(v)) return false;\n  return true;\n}', 'function valid(v) {\n  if (!SORTS.includes(v)) console.log(v);\n  return true;\n}'],
    ['a switch', "function valid(v) {\n  switch (v) {\n    case 'name':\n    case 'age':\n      return true;\n    default:\n      return false;\n  }\n}", "function valid(v) {\n  switch (v) {\n    case 'name':\n      return true;\n    default:\n      return true;\n  }\n}"],
    ['another function', 'function listed(x) { return SORTS.includes(x); }\nfunction valid(v) { return !!v && listed(v); }', 'function listed(x) { return SORTS.includes(x); }\nfunction valid(v) { return !!v || listed(v); }'],
    ['a parameter that is kept', 'function valid(v) { console.log(v); return SORTS.includes(v); }', "function valid(v) { v = 'name'; return SORTS.includes(v); }"],
    ['a result at once', 'function valid(v) { return SORTS.includes(v); }', 'async function valid(v) { return SORTS.includes(v); }'],
    ['itself', 'function valid(v) { return SORTS.includes(v); }', 'function valid(v) { return valid(v); }'],
    ['no more than one function', 'function valid(v) { return SORTS.includes(v); }', 'let valid = (v) => SORTS.includes(v);\nvalid = () => true;'],
  ])('%s', async (_name, quiet, raw) => {
    expect(await reported(VALID, quiet)).toBe(false);
    expect(await reported(VALID, raw)).toBe(true);
  });

  it('the function looks at the right argument', async () => {
    const both = 'function valid(a, b) { return !!a && SORTS.includes(b); }';
    expect(await reported(rejects('!valid(id, m)'), both)).toBe(false);
    expect(await reported(rejects('!valid(m, id)'), both)).toBe(true);
    expect(await reported(rejects('invalid(m)'), 'function invalid(v) { return !SORTS.includes(v); }')).toBe(false);
    expect(await reported(rejects('!invalid(m)'), 'function invalid(v) { return !SORTS.includes(v); }')).toBe(true);
  });

  it('the function throws', async () => {
    const check = (body: string): string => `function check(v) {\n  ${body}\n}`;
    expect(await reported('check(m);\n  QUERY', check("if (!SORTS.includes(v)) throw new Error('sort');"))).toBe(false);
    expect(await reported('check(id);\n  QUERY', check("if (!SORTS.includes(v)) throw new Error('sort');"))).toBe(true);
    expect(await reported('check(m);\n  QUERY', check('if (!SORTS.includes(v)) return;'))).toBe(true);
    expect(await reported('check(m);\n  QUERY', check("if (!SORTS.includes(v)) v = 'name';"))).toBe(true);
    expect(await reported('check(m);\n  QUERY', check("try { if (!SORTS.includes(v)) throw new Error('sort'); } catch (e) { console.log(e); }"))).toBe(true);
  });

  it('TypeScript: a type guard and an enum', async () => {
    const guard = (value: string): string => `function isSort(v: unknown): v is 'name' | 'age' { return ${value}; }`;
    expect(await reported(rejects('!isSort(m)'), guard("v === 'name' || v === 'age'"), 'typescript')).toBe(false);
    expect(await reported(rejects('!isSort(m)'), guard("typeof v === 'string'"), 'typescript')).toBe(true);
    const sort = "enum Sort { Name = 'name', Age = 'age' }";
    expect(await reported(rejects('!Object.values(Sort).includes(m as Sort)'), sort, 'typescript')).toBe(false);
    expect(await reported(rejects('!Object.values(Sort).includes(id as Sort)'), sort, 'typescript')).toBe(true);
  });
});
