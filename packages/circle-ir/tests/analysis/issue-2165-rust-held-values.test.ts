/**
 * cognium-dev#2165: Rust: a request value is followed through the names that a
 * pattern binds and the texts it is added to; its length, a comparison and a
 * name in a written text are none of it.
 */

import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

const USES = 'use actix_web::{web, HttpRequest, HttpResponse};\nuse std::process::Command;\n';
const HANDLERS = [
  (body: string) => `${USES}async fn h(req: HttpRequest, pool: web::Data<Pool>) -> HttpResponse {\n    let n = req.query_string().to_string();\n    ${body}\n    HttpResponse::Ok().finish()\n}\n`,
  (body: string) => `${USES}async fn h(q: web::Query<Q>, pool: web::Data<Pool>) -> HttpResponse {\n    let n = q.name.clone();\n    ${body}\n    HttpResponse::Ok().finish()\n}\n`,
  (body: string) => `${USES}async fn h(n: web::Path<String>, pool: web::Data<Pool>) -> HttpResponse {\n    ${body}\n    HttpResponse::Ok().finish()\n}\n`,
];
const sh = (value: string): string => `Command::new("sh").arg("-c").arg(${value}).output().unwrap();`;

async function counts(body: string, type = 'command_injection'): Promise<number[]> {
  const found: number[] = [];
  for (const handler of HANDLERS) {
    found.push(((await analyze(handler(body), 'src/main.rs', 'rust')).taint.flows ?? []).filter(f => f.sink_type === type).length);
  }
  return found;
}
const reported = async (body: string, type?: string): Promise<void> => { for (const n of await counts(body, type)) expect(n).toBeGreaterThan(0); };
const quiet = async (body: string, type?: string): Promise<void> => expect(await counts(body, type)).toEqual([0, 0, 0]);

beforeAll(async () => { await initAnalyzer(); });

describe('#2165: names bound by a pattern', () => {
  it.each([
    ['if let', `if let Some(a) = n.strip_prefix("x") {\n        ${sh('a')}\n    }`],
    ['if let with another condition', `if let Some(a) = n.strip_prefix("x") && ready() {\n        ${sh('a')}\n    }`],
    ['let … else', `let Some(a) = n.strip_prefix("x") else { return HttpResponse::Ok().finish() };\n    ${sh('a')}`],
    ['while let', `let mut parts = n.split(",");\n    while let Some(a) = parts.next() {\n        ${sh('a')}\n    }`],
    ['a match arm', `match n.strip_prefix("x") {\n        Some(a) => { ${sh('a')} }\n        None => {}\n    }`],
    ['a match arm that binds the rest', `match n.as_str() {\n        "a" => {}\n        other => { ${sh('other')} }\n    }`],
    ['a match arm with a guard', `match n.as_str() {\n        a if a.len() > 1 => { ${sh('a')} }\n        _ => {}\n    }`],
    ['the value of a match', `let a = match n.as_str() {\n        "a" => "b",\n        other => other,\n    };\n    ${sh('a')}`],
    ['a tuple', `let (a, _b) = n.split_once(":").unwrap();\n    ${sh('a')}`],
    ['the other half of a tuple', `let (_a, b) = (1, n.clone());\n    ${sh('b')}`],
    ['a struct', `let Pair { left, right: r } = Pair { left: 1, right: n.clone() };\n    ${sh('r')}`],
    ['a for loop', `for part in n.split(",") {\n        ${sh('part')}\n    }`],
    ['a closure', `n.split(",").for_each(|part| { ${sh('part')} });`],
  ])('reports %s', (_label, body) => reported(body));

  it.each([
    ['the other half of a tuple', `let (a, _b) = ("x", n.clone());\n    ${sh('a')}`],
    ['a match that picks a word', `let a = match n.as_str() {\n        "a" => "x",\n        _ => "y",\n    };\n    ${sh('a')}`],
    ['a number that was read', `if let Ok(a) = n.parse::<i64>() {\n        ${sh('a.to_string()')}\n    }`],
    ['a name that an inner block used', `let m = "a";\n    if let Some(m) = n.strip_prefix("x") { keep(m); }\n    ${sh('m')}`],
    ['the error of a call', `if let Err(e) = store(&n).await {\n        log::error!("{e}");\n    }`, 'log_injection'],
  ])('is quiet with %s', (_label, body, type = 'command_injection') => quiet(body, type));
});

describe('#2165: texts that are built', () => {
  it.each([
    ['push_str', `let mut c = String::from("ls ");\n    c.push_str(&n);\n    ${sh('c')}`],
    ['+=', `let mut c = String::from("ls ");\n    c += &n;\n    ${sh('&c')}`],
    ['write!', `let mut c = String::new();\n    write!(c, "ls {}", n).unwrap();\n    ${sh('&c')}`],
    ['write! with the name in the text', `let mut c = String::new();\n    write!(&mut c, "ls {n}").unwrap();\n    ${sh('&c')}`],
    ['a list', `let mut v = Vec::new();\n    v.push(n.to_string());\n    Command::new("sh").args(v).output().unwrap();`],
    ['vec!', `let v = vec![n.to_string()];\n    Command::new("sh").args(v).output().unwrap();`],
    ['format! over several lines', `let c = format!(\n        "ls {}",\n        n,\n    );\n    ${sh('c')}`],
    ['format! with the name in the text', sh('format!("ls {n}")')],
    ['format! with a width', sh('format!("ls {n:>8}")')],
    ['a loop that adds to it later', `let mut c = String::new();\n    for _ in 0..2 {\n        ${sh('&c')}\n        c = n.to_string();\n    }`],
  ])('reports %s', (_label, body) => reported(body));

  it.each([
    ['a word like the name', sh('"ls n"')],
    ['braces that are written out', sh('format!("ls {{n}}")')],
    ['a length', sh('format!("ls {}", n.len())')],
    ['a comparison', sh('(n.as_str() == "a").to_string()')],
    ['a test', sh('format!("ls {}", n.contains("a"))')],
    ['a number', sh('format!("ls {}", n.parse::<u32>().unwrap())')],
    ['a value that was replaced', `let mut c = n.to_string();\n    c = "ls".to_string();\n    ${sh('c')}`],
  ])('is quiet with %s', (_label, body) => quiet(body));

  it('keeps a value that is replaced in one branch only', () =>
    reported(`let mut c = n.to_string();\n    if ready() { c = "ls".to_string(); }\n    ${sh('c')}`));
});

describe('#2165: other calls', () => {
  it('reads the text of a query, not what is bound to it', async () => {
    await quiet('let q = "SELECT n FROM t WHERE a = $1";\n    sqlx::query(q).bind(&n).execute(pool.get_ref()).await;', 'sql_injection');
    await quiet('sqlx::query(&format!("SELECT n FROM {}", TABLE)).fetch_all(&pool).await;', 'sql_injection');
    await reported('if let Some(a) = n.strip_prefix("x") {\n        sqlx::query(&format!("SELECT {a} FROM t")).fetch_all(&pool).await;\n    }', 'sql_injection');
  });

  it('follows a path, an address and a page', async () => {
    await reported('if let Some(a) = n.strip_prefix("x") {\n        std::fs::read_to_string(a).unwrap();\n    }', 'path_traversal');
    await reported('if let Some(a) = n.strip_prefix("x") {\n        reqwest::get(a).await;\n    }', 'ssrf');
    await reported('if let Some(a) = n.strip_prefix("x") {\n        return HttpResponse::Ok().body(format!("<b>{a}</b>"));\n    }', 'xss');
  });

  it('is quiet with the body of a request that is sent, and with an escaped text in a log', async () => {
    await quiet('if let Some(a) = n.strip_prefix("x") {\n        req_builder = req_builder.body(a.to_string());\n    }', 'xss');
    await quiet('if let Some(a) = n.strip_prefix("x") {\n        log::info!("{}", a.escape_debug());\n    }', 'log_injection');
    await reported('if let Some(a) = n.strip_prefix("x") {\n        log::info!("{}", a);\n    }', 'log_injection');
  });

  it('reports one flow for a sink, from the row the value is read on', async () => {
    const { taint } = await analyze(HANDLERS[0]!(`if let Some(a) = n.strip_prefix("x") {\n        ${sh('a')}\n    }`), 'src/main.rs', 'rust');
    const flows = (taint.flows ?? []).filter(f => f.sink_type === 'command_injection');
    expect(flows.map(f => [f.source_line, f.sink_line])).toEqual([[4, 6]]);
  });
});
