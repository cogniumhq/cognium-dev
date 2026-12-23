// Nested and anonymous functions whose own text does not change while the
// body around them does. Synthetic code written for this set; see
// ../README.md ("Nested and anonymous functions").
//
// A pair is one file in two versions. `enclosing` names the declaration
// whose body is edited (`<file>#<qualified name after the module>`), and
// each entry of `nested` names one function inside it by an `anchor`: text
// that occurs exactly once in each version, inside that function and in no
// function nested deeper. Its own text is identical on both sides, so an id
// that depends only on what the function is would be kept.
//
// `edit` says what happened to the enclosing body, as seen from the nested
// functions (an entry of `nested` may override it):
//   insert-before  a statement added before the nested functions
//   insert-after   a statement added after them
//   edit-in-place  a statement changed without adding or removing any
//   remove-before  a statement removed before them
//   wrap           the statements holding them moved into a new block

const TS_FILE = 'src/jobs.ts';

const tsHead = `import { log } from './log';

export const LIMIT = 10;
`;

const tsTail = `
export function unrelated(x: number): number {
  return x * 2;
}
`;

const ts = body => tsHead + body + tsTail;

const QUEUE_BEFORE = `export function runQueue(jobs: string[]): number[] {
  const started = Date.now();
  const sizes = jobs.map(j => j.length);
  const longest = jobs.filter(function (j) { return j.length > LIMIT; });
  function report(n: number): void {
    log(\`done \${n} in \${Date.now() - started}ms\`);
  }
  report(longest.length);
  return sizes;
}
`;

const HANDLERS_BEFORE = `export function wire(el: { on(ev: string, fn: (e: unknown) => void): void }): void {
  let clicks = 0;
  el.on('click', () => { clicks++; });
  el.on('keydown', (e) => { if (String(e) === 'Enter') clicks++; });
  const reset = () => { clicks = 0; };
  el.on('blur', reset);
}
`;

const CLASS_BEFORE = `export class Cache {
  private items = new Map<string, number>();

  prune(max: number): string[] {
    const keys = [...this.items.keys()];
    const dropped = keys.filter(k => (this.items.get(k) ?? 0) > max);
    dropped.forEach(function (k: string) { log('drop ' + k); });
    return dropped;
  }
}
`;

const PIPELINE_BEFORE = `export const pipeline = (input: number[]): number => {
  const doubled = input.map(n => n * 2);
  const evens = doubled.filter(n => n % 4 === 0);
  return evens.reduce((sum, n) => sum + n, 0);
};
`;

const NESTED_DEEP_BEFORE = `export function outer(rows: string[][]): string[] {
  function flatten(xs: string[][]): string[] {
    return xs.reduce((acc, row) => acc.concat(row), [] as string[]);
  }
  const trimmed = flatten(rows).map(cell => cell.trim());
  return trimmed;
}
`;

const at = (src, from, to) => {
  if (!src.includes(from)) throw new Error(`nested/cases: "${from}" not found`);
  return src.replace(from, to);
};

const queueNested = [
  { kind: 'arrow', anchor: 'j => j.length' },
  { kind: 'function-expression', anchor: 'return j.length > LIMIT' },
  { kind: 'named', anchor: 'log(`done ${n}' },
];
const handlerNested = [
  { kind: 'arrow', anchor: 'clicks++; });\n  el.on(\'keydown\'' },
  { kind: 'arrow', anchor: "=== 'Enter'" },
  { kind: 'arrow', anchor: '{ clicks = 0; }' },
];
const cacheNested = [
  { kind: 'arrow', anchor: 'this.items.get(k)' },
  { kind: 'function-expression', anchor: "log('drop ' + k)" },
];
const pipelineNested = [
  { kind: 'arrow', anchor: 'n * 2' },
  { kind: 'arrow', anchor: 'n % 4 === 0' },
  { kind: 'arrow', anchor: 'sum + n' },
];
const deepNested = [
  { kind: 'named', anchor: 'return xs.reduce' },
  { kind: 'arrow', anchor: 'acc.concat(row)' },
  { kind: 'arrow', anchor: 'cell.trim()' },
];

export const tsPairs = [
  {
    id: 'ts-n01', edit: 'insert-before', file: TS_FILE, enclosing: `${TS_FILE}#runQueue`,
    before: ts(QUEUE_BEFORE),
    after: ts(at(QUEUE_BEFORE, '  const started = Date.now();\n', '  const started = Date.now();\n  if (jobs.length === 0) return [];\n')),
    nested: queueNested,
  },
  {
    id: 'ts-n02', edit: 'insert-after', file: TS_FILE, enclosing: `${TS_FILE}#runQueue`,
    before: ts(QUEUE_BEFORE),
    after: ts(at(QUEUE_BEFORE, '  return sizes;\n', '  log(`sizes ${sizes.length}`);\n  return sizes;\n')),
    nested: queueNested,
  },
  {
    id: 'ts-n03', edit: 'edit-in-place', file: TS_FILE, enclosing: `${TS_FILE}#runQueue`,
    before: ts(QUEUE_BEFORE),
    after: ts(at(QUEUE_BEFORE, 'const started = Date.now();', 'const started = performance.now();')),
    nested: queueNested,
  },
  {
    id: 'ts-n04', edit: 'wrap', file: TS_FILE, enclosing: `${TS_FILE}#runQueue`,
    before: ts(QUEUE_BEFORE),
    after: ts(`export function runQueue(jobs: string[]): number[] {
  const started = Date.now();
  try {
    const sizes = jobs.map(j => j.length);
    const longest = jobs.filter(function (j) { return j.length > LIMIT; });
    function report(n: number): void {
      log(\`done \${n} in \${Date.now() - started}ms\`);
    }
    report(longest.length);
    return sizes;
  } finally {
    log('queue finished');
  }
}
`),
    nested: queueNested,
  },
  {
    id: 'ts-n05', edit: 'insert-before', file: TS_FILE, enclosing: `${TS_FILE}#wire`,
    before: ts(HANDLERS_BEFORE),
    after: ts(at(HANDLERS_BEFORE, '  let clicks = 0;\n', "  let clicks = 0;\n  log('wiring');\n")),
    nested: handlerNested,
  },
  {
    id: 'ts-n06', edit: 'remove-before', file: TS_FILE, enclosing: `${TS_FILE}#wire`,
    before: ts(at(HANDLERS_BEFORE, '  let clicks = 0;\n', "  let clicks = 0;\n  log('wiring');\n")),
    after: ts(HANDLERS_BEFORE),
    nested: handlerNested,
  },
  {
    id: 'ts-n07', edit: 'insert-after', file: TS_FILE, enclosing: `${TS_FILE}#wire`,
    before: ts(HANDLERS_BEFORE),
    after: ts(at(HANDLERS_BEFORE, "  el.on('blur', reset);\n", "  el.on('blur', reset);\n  log('wired');\n")),
    nested: handlerNested,
  },
  {
    id: 'ts-n08', edit: 'insert-before', file: TS_FILE, enclosing: `${TS_FILE}#Cache.prune`,
    before: ts(CLASS_BEFORE),
    after: ts(at(CLASS_BEFORE, '    const keys = [...this.items.keys()];\n', '    if (max < 0) throw new RangeError(\'max\');\n    const keys = [...this.items.keys()];\n')),
    nested: cacheNested,
  },
  {
    id: 'ts-n09', edit: 'edit-in-place', file: TS_FILE, enclosing: `${TS_FILE}#Cache.prune`,
    before: ts(CLASS_BEFORE),
    after: ts(at(CLASS_BEFORE, 'return dropped;', 'return dropped.sort();')),
    nested: cacheNested,
  },
  {
    id: 'ts-n10', edit: 'insert-before', file: TS_FILE, enclosing: `${TS_FILE}#pipeline`,
    before: ts(PIPELINE_BEFORE),
    after: ts(at(PIPELINE_BEFORE, '  const doubled', "  if (input.length === 0) return 0;\n  const doubled")),
    nested: pipelineNested,
  },
  {
    id: 'ts-n11', edit: 'insert-after', file: TS_FILE, enclosing: `${TS_FILE}#pipeline`,
    before: ts(PIPELINE_BEFORE),
    after: ts(at(PIPELINE_BEFORE, '  const evens = doubled.filter(n => n % 4 === 0);\n', '  const evens = doubled.filter(n => n % 4 === 0);\n  log(String(evens.length));\n')),
    // The new statement follows the first two callbacks but precedes the third.
    nested: [pipelineNested[0], pipelineNested[1], { ...pipelineNested[2], edit: 'insert-before' }],
  },
  {
    id: 'ts-n12', edit: 'insert-before', file: TS_FILE, enclosing: `${TS_FILE}#outer`,
    before: ts(NESTED_DEEP_BEFORE),
    after: ts(at(NESTED_DEEP_BEFORE, '  function flatten', "  log('outer');\n  function flatten")),
    nested: deepNested,
  },
  {
    id: 'ts-n13', edit: 'edit-in-place', file: TS_FILE, enclosing: `${TS_FILE}#outer`,
    before: ts(NESTED_DEEP_BEFORE),
    after: ts(at(NESTED_DEEP_BEFORE, 'return trimmed;', 'return trimmed.filter(Boolean);')),
    nested: deepNested,
  },
];

const J_FILE = 'src/main/java/org/example/Scheduler.java';

const jHead = `package org.example;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Executor;

public class Scheduler {
  private final Executor executor;
  private int submitted;

  public Scheduler(Executor executor) {
    this.executor = executor;
  }

`;
const jTail = `
  public int submitted() {
    return submitted;
  }
}
`;
const java = body => jHead + body + jTail;

const SUBMIT_BEFORE = `  public void submitAll(List<String> names) {
    submitted += names.size();
    names.forEach(n -> executor.execute(() -> System.out.println("run " + n)));
    executor.execute(new Runnable() {
      @Override
      public void run() {
        System.out.println("batch of " + names.size());
      }
    });
  }
`;

const SORT_BEFORE = `  public List<String> sorted(List<String> names) {
    List<String> copy = new ArrayList<>(names);
    copy.sort((a, b) -> a.length() != b.length() ? a.length() - b.length() : a.compareTo(b));
    copy.removeIf(s -> s.isBlank());
    return copy;
  }
`;

const LOCAL_BEFORE = `  public String describe(List<String> names) {
    class Joiner {
      String join(List<String> xs) {
        return String.join(", ", xs);
      }
    }
    String text = new Joiner().join(names);
    return "[" + text + "]";
  }
`;

const submitNested = [
  { kind: 'lambda', anchor: 'n -> executor' },
  { kind: 'lambda', anchor: '"run " + n' },
  { kind: 'anonymous-class', anchor: 'new Runnable() {' },
];
const sortNested = [
  { kind: 'lambda', anchor: 'a.compareTo(b)' },
  { kind: 'lambda', anchor: 's.isBlank()' },
];
const localNested = [{ kind: 'local-class', anchor: 'class Joiner {' }];

export const javaPairs = [
  {
    id: 'java-n01', edit: 'insert-before', file: J_FILE, enclosing: `${J_FILE}#Scheduler.submitAll`,
    before: java(SUBMIT_BEFORE),
    after: java(at(SUBMIT_BEFORE, '    submitted += names.size();\n', '    if (names.isEmpty()) return;\n    submitted += names.size();\n')),
    nested: submitNested,
  },
  {
    id: 'java-n02', edit: 'insert-after', file: J_FILE, enclosing: `${J_FILE}#Scheduler.submitAll`,
    before: java(SUBMIT_BEFORE),
    after: java(at(SUBMIT_BEFORE, '    });\n  }\n', '    });\n    System.out.println("submitted " + submitted);\n  }\n')),
    nested: submitNested,
  },
  {
    id: 'java-n03', edit: 'edit-in-place', file: J_FILE, enclosing: `${J_FILE}#Scheduler.submitAll`,
    before: java(SUBMIT_BEFORE),
    after: java(at(SUBMIT_BEFORE, 'submitted += names.size();', 'submitted = submitted + names.size();')),
    nested: submitNested,
  },
  {
    id: 'java-n04', edit: 'wrap', file: J_FILE, enclosing: `${J_FILE}#Scheduler.submitAll`,
    before: java(SUBMIT_BEFORE),
    after: java(`  public void submitAll(List<String> names) {
    submitted += names.size();
    synchronized (this) {
      names.forEach(n -> executor.execute(() -> System.out.println("run " + n)));
      executor.execute(new Runnable() {
        @Override
        public void run() {
          System.out.println("batch of " + names.size());
        }
      });
    }
  }
`),
    nested: submitNested,
  },
  {
    id: 'java-n05', edit: 'insert-before', file: J_FILE, enclosing: `${J_FILE}#Scheduler.sorted`,
    before: java(SORT_BEFORE),
    after: java(at(SORT_BEFORE, '    List<String> copy', '    if (names == null) return List.of();\n    List<String> copy')),
    nested: sortNested,
  },
  {
    id: 'java-n06', edit: 'insert-after', file: J_FILE, enclosing: `${J_FILE}#Scheduler.sorted`,
    before: java(SORT_BEFORE),
    after: java(at(SORT_BEFORE, '    return copy;\n', '    submitted++;\n    return copy;\n')),
    nested: sortNested,
  },
  {
    id: 'java-n07', edit: 'remove-before', file: J_FILE, enclosing: `${J_FILE}#Scheduler.sorted`,
    before: java(at(SORT_BEFORE, '    List<String> copy', '    if (names == null) return List.of();\n    List<String> copy')),
    after: java(SORT_BEFORE),
    nested: sortNested,
  },
  {
    id: 'java-n08', edit: 'insert-before', file: J_FILE, enclosing: `${J_FILE}#Scheduler.describe`,
    before: java(LOCAL_BEFORE),
    after: java(at(LOCAL_BEFORE, '    class Joiner {', '    if (names.isEmpty()) return "[]";\n    class Joiner {')),
    nested: localNested,
  },
  {
    id: 'java-n09', edit: 'edit-in-place', file: J_FILE, enclosing: `${J_FILE}#Scheduler.describe`,
    before: java(LOCAL_BEFORE),
    after: java(at(LOCAL_BEFORE, 'return "[" + text + "]";', 'return "{" + text + "}";')),
    nested: localNested,
  },
];

export const pairs = [...tsPairs, ...javaPairs];
