/**
 * #2132: a parameter that a request value of the same file is handed to: in a
 * method (whose signature counts `self`), by name, inside an f-string, and on
 * through a second helper.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';
import type { SupportedLanguage } from '../../src/core/parser.js';

async function commandsOf(code: string, language: SupportedLanguage): Promise<number> {
  const ir = await analyze(code, `src/app.${{ python: 'py', javascript: 'js', rust: 'rs' }[language as string]}`, language);
  return new Set((ir.taint.flows ?? []).filter(f => f.sink_type === 'command_injection').map(f => f.sink_line)).size;
}

const python = (above: string, ...body: string[]): string => `import os
from flask import Flask, request
app = Flask(__name__)
${above}
@app.route("/")
def h():
    n = request.args.get("n")
${body.map(l => `    ${l}\n`).join('')}`;

const RUN = `def run(cmd):
    os.system(cmd)
`;
const SHELL = `class Shell:
    def __init__(self, first=None):
        self.first = first
    def run(self, cmd, label=""):
        os.system(cmd)
`;

describe('#2132 parameters that a request value is handed to', () => {
  beforeAll(async () => { await initAnalyzer(); });

  it.each([
    ['a method of a new object', python(SHELL, 'Shell().run(n)')],
    ['a method of an object in a variable', python(SHELL, 's = Shell()', 's.run(n, "x")')],
    ['a method, by name', python(SHELL, 'Shell().run(label="x", cmd=n)')],
    ['a constructor', python('class Job:\n    def __init__(self, cmd):\n        os.system(cmd)\n', 'Job(n)')],
    ['a static method', python('class T:\n    @staticmethod\n    def run(cmd):\n        os.system(cmd)\n', 'T.run(n)')],
    ['a class method', python('class T:\n    @classmethod\n    def run(cls, cmd):\n        os.system(cmd)\n', 'T.run(n)')],
    ['an f-string', python(RUN, 'run(f"ls {n}")')],
    ['an f-string, by name', python(RUN, 'run(cmd=f"ls {n.strip()}")')],
    ['a longer text', python(RUN, 'run("ls " + n.strip())')],
    ['a second helper', python(`${RUN}def pass_on(text):\n    run(text)\n`, 'pass_on(n)')],
    ['a second helper that makes a longer text', python(`${RUN}def pass_on(text):\n    line = f"ls {text}"\n    run(line)\n`, 'pass_on(n)')],
    ['a third helper', python(`${RUN}def b(x):\n    run(x)\ndef a(y):\n    b(y)\n`, 'a(n)')],
    ['a method that calls a method', python(`class S:\n    def run(self, cmd):\n        os.system(cmd)\n    def start(self, name):\n        self.run(name)\n`, 'S().start(n)')],
  ])('Python: %s', async (_name, code) => {
    expect(await commandsOf(code, 'python')).toBe(1);
  });

  it('Python: a method of a view that calls its own method', async () => {
    expect(await commandsOf(`import os
from flask import request
from flask.views import MethodView
class V(MethodView):
    def _run(self, cmd):
        os.system(cmd)
    def get(self):
        n = request.args.get("n")
        self._run(n)
`, 'python')).toBe(1);
  });

  it.each([
    ['another argument of the method', python(SHELL, 'Shell().run("date", n)')],
    ['another argument, by name', python(SHELL, 'Shell().run("date", label=n)')],
    ['another argument first, by name', python(SHELL, 'Shell().run(label=n, cmd="date")')],
    ['a fixed text', python(`${RUN}def pass_on(text):\n    run("date")\n`, 'pass_on(n)')],
    ['a number', python(RUN, 'run(f"ls {int(n)}")')],
    ['the answer of an unknown function', python(RUN, 'run(f"ls {clean(n)}")')],
    ['a quoted text', python(RUN, 'run(f"ls {shlex.quote(n)}")')],
    ['a check before the f-string', python(RUN, 'if n not in ("a", "b"):', '    return "no"', 'run(f"ls {n}")')],
    ['a check in the second helper', python(
      `${RUN}def pass_on(text):\n    if text not in ("a", "b"):\n        raise ValueError(text)\n    run(text)\n`, 'pass_on(n)')],
    ['a helper that only tells about it', python(`${RUN}def pass_on(text):\n    run("x" if text.startswith("a") else "y")\n`, 'pass_on(n)')],
    ['two helpers that call each other', python('def a(x):\n    b(x)\ndef b(y):\n    a(y)\ndef run(cmd):\n    os.system(cmd)\n', 'a(n)')],
  ])('Python, quiet: %s', async (_name, code) => {
    expect(await commandsOf(code, 'python')).toBe(0);
  });

  const js = (above: string, ...body: string[]): string => `const { exec } = require('child_process');
const app = require('express')();
function run(cmd) {
  exec(cmd);
}
${above}
app.get('/', (req, res) => {
  const n = req.query.n;
${body.map(l => `  ${l}\n`).join('')}});
`;

  it('JS: a second helper', async () => {
    expect(await commandsOf(js('function pass(t) {\n  run(t);\n}', 'pass(n);'), 'javascript')).toBe(1);
    expect(await commandsOf(js('const pass = t => {\n  const c = `ls ${t}`;\n  run(c);\n};', 'pass(req.query.n);'), 'javascript')).toBe(1);
  });

  it('JS, quiet: a second helper that hands on something else', async () => {
    expect(await commandsOf(js('function pass(t) {\n  run("date");\n  console.log(t);\n}', 'pass(n);'), 'javascript')).toBe(0);
    expect(await commandsOf(js('function pass(t, u) {\n  run(u);\n}', 'pass(n, "date");'), 'javascript')).toBe(0);
    expect(await commandsOf(js('function pass(t) {\n  run(t);\n}', 'pass("date");'), 'javascript')).toBe(0);
  });

  const rust = (above: string, call: string): string => `use actix_web::{web, HttpResponse};
use std::process::Command;
struct Tool;
impl Tool {
    fn start(&self, cmd: &str, label: &str) {
        Command::new("sh").arg("-c").arg(cmd).output().unwrap();
    }
}
${above}
async fn h(q: web::Query<Q>) -> HttpResponse {
    let n = q.name.clone();
    ${call}
    HttpResponse::Ok().finish()
}
`;

  it('Rust: a method and a second helper', async () => {
    expect(await commandsOf(rust('', 'Tool.start(&n, "x");'), 'rust')).toBe(1);
    expect(await commandsOf(rust('fn pass(t: &str) {\n    Tool.start(t, "x");\n}', 'pass(&n);'), 'rust')).toBe(1);
  });

  it('Rust, quiet: another argument of the method', async () => {
    expect(await commandsOf(rust('', 'Tool.start("date", &n);'), 'rust')).toBe(0);
  });
});
