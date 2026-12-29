// Unit tests for the independent JDK 17 Java labelling rule (node --test).
import { execFile, execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import test from 'node:test';
import assert from 'node:assert/strict';
import { declarationsOfJava, isLabelledJavaPath, javaModulePath, labelJavaPair } from './label-java.mjs';

function one(before, after, path = 'src/A.java') {
  const r = labelJavaPair([{ before: path, after: path }], side => (side === 'before' ? before : after));
  const by = {};
  for (const x of r.records) by[(x.chain ? x.chain + '.' : '') + (x.name || '<file>') + (x.signature ? '#' + x.signature : '')] = x;
  return { ...r, by };
}

const outcome = x => x.judgement ? 'judgement:' + x.judgement : x.label === 'stable' ? 'stable' : 'changed:' + x.change;

test('java paths and module names', () => {
  assert.equal(isLabelledJavaPath('src/Foo.java'), true);
  assert.equal(isLabelledJavaPath('src/Foo.ts'), false);
  assert.equal(isLabelledJavaPath('node_modules/a/Foo.java'), false);
  assert.equal(javaModulePath('src/com/example/Foo.java'), 'src/com/example/Foo');
  assert.equal(javaModulePath('src\\Foo.java'), 'src/Foo');
});

test('java declarations: classes, interfaces, enums, records, annotations, overloads, varargs', () => {
  const { decls, partial } = declarationsOfJava('src/Repo.java', [
    'package app;',
    'import java.util.*;',
    'public class Repo<T extends Comparable<T>> {',
    '  public static final int MAX = 10;',
    '  private int a = 1, b = 2;',
    '  static { System.out.println("init"); }',
    '  public Repo(int size) { this.a = size; }',
    '  public <U> T find(String id, U... extras) {',
    '    Runnable r = new Runnable() { public void run() {} };',
    '    return null;',
    '  }',
    '  public T find(int id) { return null; }',
    '  public enum Mode { ON, OFF; public boolean isOn() { return this == ON; } }',
    '  public record Pair(String a, int b) { public Pair { if (b < 0) throw new IllegalArgumentException(); } }',
    '  public @interface Hook { String value() default ""; }',
    '  public interface Listener { void on(String msg); }',
    '}',
  ].join('\n'));
  assert.equal(partial, false);
  const got = decls.map(d => d.kind + ' ' + [...d.chain, d.name].join('.') + ' ' + d.signature);
  assert.deepEqual(got, [
    'module  ',
    'type Repo <T extends Comparable<T>>',
    'field Repo.MAX static int',
    'field Repo.a int',
    'field Repo.b int',
    'method Repo.constructor (int)',
    'method Repo.find <U>(String,...U):T',
    'method Repo.find (int):T',
    'type Repo.Mode ',
    'field Repo.Mode.ON ',
    'field Repo.Mode.OFF ',
    'method Repo.Mode.isOn ():boolean',
    'type Repo.Pair ',
    'field Repo.Pair.a String',
    'field Repo.Pair.b int',
    'method Repo.Pair.constructor <compact>',
    'type Repo.Hook ',
    'method Repo.Hook.value ():String',
    'type Repo.Listener ',
    'method Repo.Listener.on (String):void',
  ]);
});

test('java whitespace and comments keep stable and record format kind', () => {
  const before = 'class A {\n  int f(int x) { return x + 1; }\n}\n';
  const after = 'class A {\n  // added comment\n  int f(int x) {\n    return x + 1;\n  }\n}\n';
  const r = one(before, after);
  assert.equal(outcome(r.by['A.f#(int):int']), 'stable');
  assert.equal(outcome(r.by['A']), 'stable');
  assert.ok(r.kinds.includes('format'));
});

test('java body edit changes only the method, not its enclosing class', () => {
  const before = 'class A {\n  int f(int x) { return x + 1; }\n  int g() { return 0; }\n}\n';
  const after = 'class A {\n  int f(int x) { return x + 2; }\n  int g() { return 0; }\n}\n';
  const r = one(before, after);
  assert.equal(outcome(r.by['A.f#(int):int']), 'changed:body');
  assert.equal(outcome(r.by['A.g#():int']), 'stable');
  assert.equal(outcome(r.by['A']), 'stable');
  assert.ok(r.kinds.includes('body'));
});

test('java signature change, rename, move, and member reorder', () => {
  const sig = one(
    'class A { int f(int x) { return x; } }\n',
    'class A { int f(long x) { return (int) x; } }\n',
  );
  assert.equal(sig.by['A.f#(int):int'].reason, 'signature');
  assert.ok(sig.kinds.includes('signature'));

  const ren = one(
    'class A { int f(int x) { return x; } }\n',
    'class A { int g(int x) { return x; } }\n',
  );
  assert.equal(ren.by['A.f#(int):int'].reason, 'renamed');
  assert.ok(ren.kinds.includes('rename'));

  const reord = one(
    'class A {\n  int f() { return 1; }\n  int g() { return 2; }\n}\n',
    'class A {\n  int g() { return 2; }\n  int f() { return 1; }\n}\n',
  );
  assert.equal(outcome(reord.by['A.f#():int']), 'stable');
  assert.equal(outcome(reord.by['A.g#():int']), 'stable');
  assert.equal(outcome(reord.by['A']), 'judgement:member-order');
  assert.ok(reord.kinds.includes('reorder'));

  const mv = labelJavaPair(
    [{ before: 'src/A.java', after: 'src/sub/A.java' }],
    () => 'class A { int f() { return 1; } }\n',
  );
  assert.ok(mv.records.every(x => x.reason === 'moved'));
  assert.ok(mv.kinds.includes('move'));
});

test('java parse errors set declarations aside as parse-error', () => {
  const r = one('class A { int f() { return 1; } }\n', 'class A { int f( { return 1; } }\n');
  assert.ok(r.records.every(x => x.judgement === 'parse-error'));
});

test('java labeller: a second process does not load a class file the first is still writing', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'stable-ids-race-'));
  try {
    // A javac that stops half way through the class file, then finishes.
    const bin = join(dir, 'bin');
    const cache = join(dir, 'cache');
    mkdirSync(bin);
    mkdirSync(cache);
    const real = execFileSync('sh', ['-c', 'command -v javac'], { encoding: 'utf8' }).trim();
    writeFileSync(join(bin, 'javac'), `#!/bin/sh
printf '\\312\\376\\272\\276' > "$2/JavaAst.class"
touch "${dir}/started"
while [ ! -e "${dir}/go" ]; do sleep 0.05; done
exec "${real}" "$@"
`, { mode: 0o755 });
    const load = `import(${JSON.stringify(new URL('./label-java.mjs', import.meta.url).href)}).then(m => m.loadJavaCompiler())`;
    const run = path => promisify(execFile)(process.execPath, ['-e', load], { env: { ...process.env, TMPDIR: cache, PATH: path } });

    const first = run(`${bin}:${process.env.PATH}`);
    while (!existsSync(join(dir, 'started'))) await new Promise(r => setTimeout(r, 20));
    try {
      await run(process.env.PATH);
    } finally {
      writeFileSync(join(dir, 'go'), '');
      await first;
    }
    assert.equal(readdirSync(cache).length, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
