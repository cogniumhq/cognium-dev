/**
 * #2151 — Rust: each definition and use has an id of its own, and the value of
 * a `let` or `=` reads the names from before.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';
import type { CircleIR } from '../../src/types/index.js';

beforeAll(async () => {
  await initAnalyzer();
});

const graphOf = async (code: string): Promise<CircleIR['dfg']> => (await analyze(code, 'src/main.rs', 'rust')).dfg;
const commands = async (code: string): Promise<string[]> => ((await analyze(code, 'src/main.rs', 'rust')).taint.flows ?? [])
  .filter(f => f.sink_type === 'command_injection').map(f => `${f.source_type} ${f.source_line}>${f.sink_line}`);

/** The line of the definition that the use of `name` on `line` reads. */
function readAt(dfg: CircleIR['dfg'], name: string, line: number): Array<number | undefined> {
  return dfg.uses.filter(u => u.variable === name && u.line === line).map(u => dfg.defs.find(d => d.id === u.def_id)?.line);
}

describe('#2151: the ids of the Rust data-flow graph', () => {
  it('are used once', async () => {
    const dfg = await graphOf(`
fn one(a: &str) { let b = a.trim(); let c = b.len(); run(b, c); }
fn two(d: &str) { let e = d.trim(); let mut f = e; f = g(f); run(f, e); }
struct S;
impl S { fn three(&self, h: &str) { let i = move |j: u8| { let k = h; call(k, j) }; i(1); } }
`);
    expect(new Set(dfg.defs.map(d => d.id)).size).toBe(dfg.defs.length);
    expect(new Set(dfg.uses.map(u => u.id)).size).toBe(dfg.uses.length);
    expect(dfg.defs.map(d => d.variable)).toEqual(['a', 'b', 'c', 'd', 'e', 'f', 'f', 'h', 'k', 'i']);
  });

  it('list a name that is read in the value of a let once', async () => {
    const dfg = await graphOf('fn one(a: &str) {\n    let b = f(g(a));\n}\n');
    expect(dfg.uses.filter(u => u.variable === 'a')).toHaveLength(1);
  });

  it('lead a shadowed or reassigned name to the one from before', async () => {
    const dfg = await graphOf(`fn one(name: &str) {
    let name = name.trim();
    let name = clean(name);
    let mut text = name;
    text = add(text);
    run(text);
}
`);
    expect(readAt(dfg, 'name', 2)).toEqual([1]);
    expect(readAt(dfg, 'name', 3)).toEqual([2]);
    expect(readAt(dfg, 'name', 4)).toEqual([3]);
    expect(readAt(dfg, 'text', 5)).toEqual([4]);
    expect(readAt(dfg, 'text', 6)).toEqual([5]);
  });

  it('see what a block defines before its value is used', async () => {
    const dfg = await graphOf('fn one(a: &str) {\n    let b = {\n        let c = a;\n        run(c)\n    };\n    run(b);\n}\n');
    expect(readAt(dfg, 'c', 4)).toEqual([3]);
    expect(readAt(dfg, 'b', 6)).toEqual([2]);
  });

  it('read a function in a function with its own parameters, and with the names around it', async () => {
    const dfg = await graphOf('fn one(a: &str) {\n    fn two(a: u8) {\n        run(a);\n    }\n    run(a);\n}\n');
    expect(readAt(dfg, 'a', 3).sort()).toEqual([1, 2]);
    expect(readAt(dfg, 'a', 5)).toEqual([1]);
  });

  it('keep the locals of a function in a function inside it', async () => {
    const dfg = await graphOf('fn one(a: &str) {\n    fn two() {\n        let a = 1;\n        run(a);\n    }\n    run(a);\n}\n');
    expect(new Set(readAt(dfg, 'a', 4))).toEqual(new Set([3]));
    expect(readAt(dfg, 'a', 6)).toEqual([1]);
  });
});

describe('#2151: flows', () => {
  const file = (helper: string, handler: string): string => `use std::process::Command;
use actix_web::{web, HttpResponse};
fn helper() {
    ${helper}
    Command::new("sh").arg("-c").arg(c).output();
}
async fn index(q: web::Query<Q>) -> HttpResponse {
    ${handler}
    HttpResponse::Ok().finish()
}
`;

  it.each([
    'let c = format!("ls {}", 1);',
    'let d = 1; let c = d;',
    'let mut c = "ls".to_string();',
  ])('do not lead into a function that gets nothing: %s', async helper => {
    expect(await commands(file(helper, 'let n = q.n.clone();'))).toEqual([]);
  });

  it.each([
    'Command::new("sh").arg("-c").arg(q.n.clone()).output();',
    'let n = q.n.clone(); let n = n.trim(); Command::new("sh").arg("-c").arg(n).output();',
    'let n = q.n.clone();\n    let n = format!("ls {}", n);\n    Command::new("sh").arg("-c").arg(n).output();',
  ])('are found in the handler: %s', async handler => {
    const flows = await commands(file('let c = 1;', handler));
    expect(flows).toHaveLength(1);
    expect(flows[0]).toMatch(/^http_param 7>/);
  });
});
