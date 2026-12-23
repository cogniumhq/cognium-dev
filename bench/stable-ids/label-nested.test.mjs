// Unit tests for stable-labels@2: nested and anonymous functions (node --test).
import test from 'node:test';
import assert from 'node:assert/strict';
import { LABEL_RULE, LABEL_RULE_V1, LABEL_RULE_V2, declarationsOf, labelPair, labelsNested, summarize } from './label.mjs';
import { labelJavaPair } from './label-java.mjs';

const outcome = x => x.judgement ? `judgement:${x.judgement}` : x.label === 'stable' ? 'stable' : `changed:${x.change}`;

function ts(before, after, rule = LABEL_RULE_V2, path = 'src/a.ts') {
  return labelPair([{ before: path, after: path }], side => (side === 'before' ? before : after), { rule });
}

function java(before, after, rule = LABEL_RULE_V2, path = 'p/A.java') {
  return labelJavaPair([{ before: path, after: path }], side => (side === 'before' ? before : after), { rule });
}

/** Nested records by `chain @ path`. */
const nestedBy = r => Object.fromEntries(r.records.filter(x => x.nested).map(x => [`${x.chain} @ ${x.path}`, x]));

const TS = `export function run(xs: string[], el: any) {
  const a = xs.map(x => x.length);
  el.on('click', () => { go(); });
  el.on('key', function named() { stop(); });
  const obj = { m() { return 1; }, f: () => 2 };
  class Local { k = () => 3; meth() { return [1].map(y => y + 1); } }
  return a;
}
export const top = () => [1].forEach(z => z);
describe('x', () => { it('y', () => {}); });
`;

test('rule versions: @1 labels named declarations only, @2 adds nested functions', () => {
  assert.equal(LABEL_RULE, LABEL_RULE_V2);
  assert.equal(labelsNested(LABEL_RULE_V1), false);
  assert.equal(labelsNested(LABEL_RULE_V2), true);
  assert.throws(() => labelsNested('stable-labels@9'), /unknown label rule/);
  const v1 = ts(TS, TS, LABEL_RULE_V1);
  const v2 = ts(TS, TS);
  assert.equal(v1.records.some(x => x.nested), false);
  assert.equal(v1.nested_added, undefined);
  // @2's named records are @1's, byte for byte and in the same order.
  assert.deepEqual(v2.records.filter(x => !x.nested), v1.records);
  assert.deepEqual(v2.kinds, v1.kinds);
  assert.equal(v2.nested_added, 0);
  assert.deepEqual(summarize(v1.records), { declarations: 3, stable: 3, body: 0, identity: 0, judgement: 0 });
  assert.deepEqual(summarize(v2.records, { nested: true }).nested, { declarations: 12, stable: 12, body: 0, identity: 0, judgement: 0 });
});

test('typescript: each nested function is keyed by its enclosing declaration and a structural path', () => {
  const by = nestedBy(ts(TS, TS));
  assert.deepEqual(Object.keys(by), [
    'run @ .map(0)#0', 'run @ .on(1)#0', 'run @ named#0', 'run @ m#0', 'run @ f:#0',
    'run @ Local#0', 'run @ Local#0/k:#0', 'run @ Local#0/meth#0', 'run @ Local#0/meth#0/.map(0)#0',
    'top @ .forEach(0)#0', ' @ describe(1)#0', ' @ describe(1)#0/it(1)#0',
  ]);
  assert.equal(by['run @ named#0'].name, 'named');
  assert.equal(by['run @ f:#0'].name, 'f');
  assert.equal(by['run @ m#0'].kind, 'method');
  assert.equal(by['run @ Local#0'].kind, 'type');
  assert.equal(by['run @ .map(0)#0'].name, '<anonymous>');
  assert.equal(by['run @ .map(0)#0'].col, 19);
  // `const top = () => …` is the declaration `top`, not a nested function.
  assert.equal(Object.keys(by).some(k => k === ' @ top=#0'), false);
  // Two callbacks in the same slot are told apart by their ordinal.
  const two = nestedBy(ts('export function w(el: any) {\n  el.on(1, () => a());\n  el.on(2, () => b());\n}\n', 'export function w(el: any) {\n  el.on(1, () => a());\n  el.on(2, () => b());\n}\n'));
  assert.deepEqual(Object.keys(two), ['w @ .on(1)#0', 'w @ .on(1)#1']);
});

test('typescript: statements added around nested functions keep them stable; edits are body or identity changes', () => {
  const after = TS
    .replace('  const a =', '  log();\n  const a =')         // a statement added before them
    .replace('stop();', 'stop(); more();')                 // a callback's own body
    .replace('return [1].map', 'return [2].map')           // a nested class method's body
    .replace("el.on('click', () => { go(); });\n", '');    // one removed
  const r = ts(TS, after);
  const by = nestedBy(r);
  assert.equal(outcome(by['run @ .map(0)#0']), 'stable');
  assert.equal(by['run @ .map(0)#0'].after.start, 3);
  assert.equal(outcome(by['run @ named#0']), 'changed:body');
  assert.equal(outcome(by['run @ Local#0/meth#0']), 'changed:body');
  // A nested class is a container: a member's edit is not the class's.
  assert.equal(outcome(by['run @ Local#0']), 'stable');
  assert.equal(outcome(by['run @ .on(1)#0']), 'changed:identity');
  assert.equal(by['run @ .on(1)#0'].reason, 'removed');
  assert.equal(outcome(by['top @ .forEach(0)#0']), 'stable');
  // Formatting only: set aside.
  const fmt = nestedBy(ts(TS, TS.replace('x => x.length', 'x =>  x.length').replace('{ go(); }', '{ go() }')));
  assert.equal(outcome(fmt['run @ .on(1)#0']), 'judgement:formatting');
  assert.equal(outcome(fmt['run @ .map(0)#0']), 'stable');
});

test('typescript: a renamed enclosing declaration changes the identity of its nested functions', () => {
  const r = nestedBy(ts(TS, TS.replace('function run(', 'function go(')));
  assert.equal(outcome(r['run @ .map(0)#0']), 'changed:identity');
  assert.equal(r['run @ .map(0)#0'].reason, 'parent-changed');
  const parse = nestedBy(ts(TS, TS.replace('return a;', 'return a; {')));
  assert.equal(outcome(parse['run @ .map(0)#0']), 'judgement:parse-error');
  const dup = 'export function d() { return 1; }\nexport function d() { return [1].map(x => x); }\n';
  assert.equal(outcome(nestedBy(ts(dup, dup))['d @ .map(0)#0']), 'judgement:duplicate');
});

test('typescript: declarationsOf gives nested functions only when asked', () => {
  assert.equal(declarationsOf('a.ts', TS).nested, undefined);
  assert.equal(declarationsOf('a.ts', TS, { nested: true }).nested.length, 12);
});

const JAVA = `package p;
import java.util.*;
public class A {
  Runnable r = () -> go();
  Comparator<String> c = new Comparator<String>() {
    @Override public int compare(String a, String b) { return list.stream().map(x -> x).count() > 0 ? 1 : 0; }
  };
  void run(List<String> xs) {
    xs.forEach(x -> System.out.println(x));
    Runnable q = () -> { stop(); };
    class Local { int f() { return 1; } }
    new Thread(() -> q.run()).start();
  }
  enum E { ONE { void g() {} }; void g() {} }
}
`;

test('java: lambdas, anonymous and local classes and their methods, keyed by enclosing declaration and path', () => {
  const v1 = java(JAVA, JAVA, LABEL_RULE_V1);
  const v2 = java(JAVA, JAVA);
  assert.deepEqual(v2.records.filter(x => !x.nested), v1.records);
  const by = nestedBy(v2);
  assert.deepEqual(Object.keys(by), [
    'A.c @ c=#0', 'A.c @ c=#0/compare#0', 'A.c @ c=#0/compare#0/.map(0)#0',
    'A.run @ .forEach(0)#0', 'A.run @ q=#0', 'A.run @ Local#0', 'A.run @ Local#0/f#0', 'A.run @ new Thread(0)#0',
    'A.E.ONE @ ONE=#0', 'A.E.ONE @ ONE=#0/g#0',
  ]);
  // `Runnable r = () -> …`: the lambda is the field's value, not a nested function.
  assert.equal(Object.keys(by).some(k => k.startsWith('A.r ')), false);
  assert.equal(by['A.c @ c=#0'].name, '<anonymous Comparator>');
  assert.equal(by['A.c @ c=#0'].kind, 'type');
  assert.equal(by['A.run @ .forEach(0)#0'].name, '<lambda>');
  assert.equal(by['A.run @ Local#0/f#0'].kind, 'method');
});

test('java: added statements keep nested functions stable; member edits belong to the member', () => {
  const after = JAVA
    .replace('    xs.forEach', '    log();\n    xs.forEach')
    .replace('stop();', 'stop(); more();')
    .replace('? 1 : 0', '? 2 : 0')
    .replace('int f() { return 1; }', 'int f() { return 2; }');
  const by = nestedBy(java(JAVA, after));
  assert.equal(outcome(by['A.run @ .forEach(0)#0']), 'stable');
  assert.equal(outcome(by['A.run @ new Thread(0)#0']), 'stable');
  assert.equal(outcome(by['A.run @ q=#0']), 'changed:body');
  assert.equal(outcome(by['A.c @ c=#0']), 'stable');
  assert.equal(outcome(by['A.c @ c=#0/compare#0']), 'changed:body');
  assert.equal(outcome(by['A.run @ Local#0']), 'stable');
  assert.equal(outcome(by['A.run @ Local#0/f#0']), 'changed:body');
  const renamed = nestedBy(java(JAVA, JAVA.replace('void run(', 'void go(')));
  assert.equal(renamed['A.run @ q=#0'].reason, 'parent-changed');
});
