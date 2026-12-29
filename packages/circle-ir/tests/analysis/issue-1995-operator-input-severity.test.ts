/**
 * cognium-dev#1995 — a flow from the program's own arguments or environment is
 * reported at `medium` at most. It carries a tag that says so, unless another
 * input could be behind it.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, analyzeProject, initAnalyzer } from '../../src/analyzer.js';
import { generateFindings } from '../../src/analysis/findings.js';
import { ENVIRONMENT_INPUT_TAG, OPERATOR_INPUT_TAG as ONLY, TOOL_ARGUMENTS_TAG, operatorInputSeverity } from '../../src/index.js';
import type { SupportedLanguage } from '../../src/index.js';

/** The tags of a flow whose whole value is operator input. */
const ENV = `${ENVIRONMENT_INPUT_TAG},${ONLY}`;
const ARGS = `${TOOL_ARGUMENTS_TAG},${ONLY}`;

const FILE: Record<string, string> = { javascript: 'a.js', typescript: 'a.ts', java: 'A.java', go: 'main.go', rust: 'main.rs', csharp: 'P.cs' };

/** `sink line type` → tags of the flows there. */
async function tags(language: SupportedLanguage, code: string): Promise<Record<string, string[]>> {
  const out: Record<string, string[]> = {};
  for (const f of (await analyze(code, FILE[language], language)).taint.flows ?? []) {
    (out[`${f.sink_line} ${f.sink_type}`] ??= []).push((f.tags ?? []).join() || 'none');
  }
  return out;
}

const EXPRESS = ["const { execSync } = require('child_process');", "const app = require('express')();"];
const js = (...rows: string[]): string => [...EXPRESS, ...rows, ''].join('\n');

describe('#1995 operator input is tagged', () => {
  beforeAll(async () => { await initAnalyzer(); });

  it('JS: argv and environment, into any sink', async () => {
    const t = await tags('javascript', js(
      "execSync('git log ' + process.argv[3]);",
      "execSync('git log ' + process.env.REF);",
      'eval(process.argv[4]);',
    ));
    expect(t['3 command_injection']).toEqual([ARGS]);
    expect(t['4 command_injection']).toEqual([ENV]);
    expect(t['5 code_injection']).toEqual([ARGS]);
  });

  it('Java: main, a helper only main calls, and System.getenv', async () => {
    const t = await tags('java', [
      'public class A {',
      '  public static void main(String[] args) throws Exception {',
      '    Runtime.getRuntime().exec("git log " + args[0]);',
      '    java.sql.DriverManager.getConnection("x").createStatement().executeQuery("select * from t where n=\'" + args[1] + "\'");',
      '  }',
      '  static void env() throws Exception {',
      '    String h = System.getenv("H");',
      '    Runtime.getRuntime().exec("ping " + h);',
      '  }',
      '}',
    ].join('\n'));
    expect(t['3 command_injection']).toEqual([ARGS]);
    expect(t['4 sql_injection']).toEqual([ARGS]);
    expect(t['8 command_injection']).toEqual([ENV]);
  });

  it('Go: os.Args and os.Getenv', async () => {
    const t = await tags('go', [
      'package main', 'import ("os"; "os/exec")', 'func main() {',
      '\tname := os.Args[1]', '\texec.Command("sh", "-c", "ls " + name).Run()',
      '\th := os.Getenv("H")', '\texec.Command("sh", "-c", "ls " + h).Run()', '}',
    ].join('\n'));
    expect(t['5 command_injection']).toEqual([ARGS]);
    expect(t['7 command_injection']).toEqual([ENV]);
  });

  it('Rust: env::args and env::var', async () => {
    const t = await tags('rust', [
      'use std::process::Command;', 'fn main() {',
      '    let arg = std::env::args().nth(1).unwrap();',
      '    Command::new("sh").arg("-c").arg(format!("ls {}", arg)).output().unwrap();',
      '    let h = std::env::var("H").unwrap();',
      '    Command::new("sh").arg("-c").arg(format!("ls {}", h)).output().unwrap();', '}',
    ].join('\n'));
    expect(t['4 command_injection']).toEqual([ARGS]);
    expect(t['6 command_injection']).toEqual([ENV]);
  });

  it('C#: Main and Environment, but not another string[] method', async () => {
    const t = await tags('csharp', [
      'using System; using System.Diagnostics;', 'class P {',
      '  static void Main(string[] args) { Process.Start("sh", "-c " + args[0]); }',
      '  static void Env() {', '    var h = Environment.GetEnvironmentVariable("H");', '    Process.Start("sh", "-c " + h);', '  }',
      '  public static void Run(string[] args) { Process.Start("sh", "-c " + args[0]); }', '}',
    ].join('\n'));
    expect(t['3 command_injection']).toEqual([ARGS]);
    expect(t['6 command_injection']).toEqual([ENV]);
    expect(t['8 command_injection'] ?? ['none']).toEqual(['none']);
  });

  it('a path across two files carries the tag, and so does its copy in the sink file', async () => {
    const r = await analyzeProject([
      { filePath: 'Main.java', language: 'java', code: 'public class Main {\n  public static void main(String[] a) throws Exception {\n    String h = System.getenv("H");\n    new Runner().go(h);\n  }\n}' },
      { filePath: 'Runner.java', language: 'java', code: 'public class Runner {\n  void go(String c) throws Exception {\n    Runtime.getRuntime().exec("sh " + c);\n  }\n}' },
    ]);
    const paths = r.taint_paths.filter(p => p.sink.type === 'command_injection' && p.source.type === 'env_input');
    expect(paths.length).toBeGreaterThan(0);
    for (const p of paths) expect(p.tags?.join()).toBe(ENV);
    const copies = (r.files.find(f => f.file === 'Runner.java')!.analysis.taint.flows ?? []).filter(f => f.source_type === 'env_input');
    for (const f of copies) expect(f.tags?.join()).toBe(ENV);
  });
});

describe('#1995 another input is never rated down', () => {
  beforeAll(async () => { await initAnalyzer(); });

  it.each([
    ["app.get('/', (req, res) => { execSync('a ' + req.query.b); });"],
    ["app.get('/', (req, res) => { execSync('a ' + process.env.A + ' ' + req.query.b); });"],
    ["app.get('/', (req, res) => { execSync('a ' + req.query.b); console.log(process.argv[2]); });"],
    ["app.get('/', (req, res) => {", "  const bin = process.env.BIN;", '  const b = req.query.b;', "  execSync(bin + ' ' + b);", '});'],
    ["app.get('/', (req, res) => {", "  fs.readFileSync(req.query.f); console.log(process.argv[2]);", '});'],
  ])('a request: %s', async (...rows) => {
    const all = Object.values(await tags('javascript', js(...rows))).flat();
    expect(all.length).toBeGreaterThan(0);
    expect(new Set(all)).toEqual(new Set(['none']));
  });

  it('Java: an environment variable beside a request parameter', async () => {
    const t = await tags('java', [
      'import javax.servlet.http.*;', 'public class A extends HttpServlet {',
      '  public void doGet(HttpServletRequest req, HttpServletResponse res) throws Exception {',
      '    String bin = System.getenv("BIN");', '    String q = req.getParameter("q");',
      '    Runtime.getRuntime().exec(bin + " " + q);', '  }', '}',
    ].join('\n'));
    expect(new Set(t['6 command_injection'])).toEqual(new Set(['none']));
  });

  it.each(['QUERY_STRING', 'HTTP_ORIGIN', 'PATH_INFO', 'REMOTE_USER', 'SSH_ORIGINAL_COMMAND', 'GITHUB_HEAD_REF', 'GITHUB_REF_NAME',
    'INPUT_TITLE', 'CI_COMMIT_MESSAGE', 'CHANGE_TITLE', 'BRANCH_NAME', 'TRAVIS_TAG', 'COMMIT_REF', 'GERRIT_CHANGE_SUBJECT', 'GIT_PUSH_OPTION_0',
    'GITLAB_USER_NAME', 'CIRCLE_USERNAME', 'HEAD'])('a variable a remote party fills: %s', async name => {
    const t = await tags('javascript', js(`const q = process.env.${name};`, "execSync('ls ' + q);"));
    expect(t['4 command_injection']).toEqual(['none']);
  });
});

/**
 * A remote value that the engine does not name: mixed in above the sink, in a
 * helper, or read from a socket. The flow names the operator's part only.
 */
describe('#1995 a value that is only partly the operator\'s keeps its severity', () => {
  beforeAll(async () => { await initAnalyzer(); });

  const J = 'import java.io.*; import java.net.*; import javax.servlet.http.*;\n';
  const GO = 'package main\nimport ("bufio"; "net"; "net/http"; "os"; "os/exec")\n';
  const CS = 'using System; using System.Diagnostics; using Microsoft.AspNetCore.Mvc;\n';
  const RS = 'use std::io::Read;\nuse std::process::Command;\n';
  const JS = `${EXPRESS.join('\n')}\n`;
  it.each<[string, SupportedLanguage, string]>([
    ['a helper adds its parameter', 'javascript', `${JS}function run(cmd) {\n  const full = process.env.PREFIX + ' ' + cmd;\n  execSync(full);\n}\napp.get('/', (req, res) => { run(req.query.c); });`],
    ['an exported helper', 'javascript', `${JS}function run(cmd) {\n  const full = process.env.PREFIX + ' ' + cmd;\n  execSync(full);\n}\nmodule.exports = { run };`],
    ['argv in a helper', 'javascript', `${JS}function run(e) {\n  const src = process.argv[2] + e;\n  eval(src);\n}\napp.get('/', (req, res) => { run(req.query.e); });`],
    ['a socket', 'javascript', "const { execSync } = require('child_process');\nrequire('net').createServer(s => {\n  s.on('data', d => {\n    const c = d.toString();\n    execSync(process.env.TOOL + ' ' + c);\n  });\n}).listen(1);"],
    ['a queue job', 'javascript', "const { execSync } = require('child_process');\nqueue.process(async job => {\n  execSync(process.env.TOOL + ' ' + job.data.path);\n});"],
    ['an unknown call', 'javascript', "const { execSync } = require('child_process');\nexecSync(process.env.TOOL + ' ' + nextJob());"],
    ['a module of the project', 'javascript', "const { execSync } = require('child_process');\nconst state = require('./state');\nexecSync(process.env.TOOL + ' ' + state.cmd);"],
    ['a list that is filled later', 'javascript', "const { execSync } = require('child_process');\nconst a = [process.env.TOOL];\nbus.on('x', v => a.push(v));\nexecSync(a.join(' '));"],
    ['the environment under another name', 'javascript', "const { execSync } = require('child_process');\nconst env = process.env;\nconst q = env.QUERY_STRING;\nexecSync('ls ' + q);"],
    ['a variable named by a constant', 'javascript', "const { execSync } = require('child_process');\nconst KEY = 'QUERY_STRING';\nconst q = process.env[KEY];\nexecSync('ls ' + q);"],
    ['a variable the program sets', 'javascript', "const { execSync } = require('child_process');\nbus.on('x', v => { process.env.NEXT = v; });\nexecSync('ls ' + process.env.NEXT);"],
    ['an object that a function fills', 'javascript', "const { execSync } = require('child_process');\nconst cfg = { tool: process.env.TOOL };\nload(cfg);\nexecSync(cfg.tool + ' ' + cfg.cmd);"],
    ['the rest of the environment', 'javascript', "const { execSync } = require('child_process');\nconst { TOOL, ...rest } = process.env;\nexecSync('ls ' + rest.QUERY_STRING);\nexecSync(process.env.TOOL + rest.QUERY_STRING);"],
    ['main called with something else', 'java', 'public class A {\n  public static void main(String[] args) throws Exception {\n    Runtime.getRuntime().exec("ls " + args[0]);\n  }\n  void on(Job j) throws Exception { main(j.words()); }\n}'],
    ['a spread list', 'javascript', "const { execSync } = require('child_process');\nconst args = next();\nexecSync(process.env.TOOL, ...args);"],
    ['every variable', 'javascript', "const { execSync } = require('child_process');\nfor (const [k, v] of Object.entries(process.env)) {\n  if (k.startsWith('HTTP_')) execSync('log ' + v);\n}"],
    ['a helper adds its parameter', 'java', `${J}public class A extends HttpServlet {\n  public void doGet(HttpServletRequest req, HttpServletResponse res) throws Exception { run(req.getParameter("q")); }\n  void run(String q) throws Exception {\n    String cmd = System.getenv("BIN") + " " + q;\n    Runtime.getRuntime().exec(cmd);\n  }\n}`],
    ['a field', 'java', `${J}public class A extends HttpServlet {\n  private String q;\n  public void doGet(HttpServletRequest req, HttpServletResponse res) throws Exception { this.q = req.getParameter("q"); run(); }\n  void run() throws Exception {\n    String cmd = System.getenv("BIN") + " " + this.q;\n    Runtime.getRuntime().exec(cmd);\n  }\n}`],
    ['the name on the next row', 'java', 'public class A {\n  static void f() throws Exception {\n    String q = System.getenv(\n        "QUERY_STRING");\n    Runtime.getRuntime().exec("sh -c " + q);\n  }\n}'],
    ['a variable named by a constant', 'java', 'public class A {\n  static final String KEY = "QUERY_STRING";\n  static void f() throws Exception {\n    String q = System.getenv(KEY);\n    Runtime.getRuntime().exec("sh -c " + q);\n  }\n}'],
    ['a helper adds its parameter', 'go', `${GO}func run(q string) {\n\tcmd := os.Getenv("TOOL") + " " + q\n\texec.Command("sh", "-c", cmd).Run()\n}\nfunc h(w http.ResponseWriter, r *http.Request) { run(r.URL.Query().Get("q")) }`],
    ['a connection', 'go', `${GO}func main() {\n\tln, _ := net.Listen("tcp", os.Args[1])\n\tconn, _ := ln.Accept()\n\tline, _ := bufio.NewReader(conn).ReadString('\\n')\n\tcmd := os.Args[2] + " " + line\n\texec.Command("sh", "-c", cmd).Run()\n}`],
    ['a variable named by a constant', 'go', `${GO}func main() {\n\tkey := "QUERY_STRING"\n\tq := os.Getenv(key)\n\texec.Command("sh", "-c", "ls " + q).Run()\n}`],
    ['a connection', 'rust', `${RS}fn main() {\n    let l = std::net::TcpListener::bind("0.0.0.0:1").unwrap();\n    let (mut s, _) = l.accept().unwrap();\n    let mut buf = String::new();\n    s.read_to_string(&mut buf).unwrap();\n    let tool = std::env::args().nth(1).unwrap();\n    let cmd = format!("{} {}", tool, buf);\n    Command::new("sh").arg("-c").arg(cmd).output().unwrap();\n}`],
    ['a name inside the format text', 'rust', `${RS}fn run(q: &str) {\n    let tool = std::env::var("TOOL").unwrap();\n    let cmd = format!("{tool} {q}");\n    Command::new("sh").arg("-c").arg(cmd).output().unwrap();\n}`],
    ['a helper adds its parameter', 'csharp', `${CS}public class C : Controller {\n  [HttpGet]\n  public IActionResult Run() { Go(Request.Query["q"]); return Ok(); }\n  void Go(string q) {\n    var cmd = Environment.GetEnvironmentVariable("TOOL") + " " + q;\n    Process.Start("sh", "-c " + cmd);\n  }\n}`],
    ['a name inside the string', 'csharp', `${CS}public class C {\n  void Go(string q) {\n    var tool = Environment.GetEnvironmentVariable("TOOL");\n    Process.Start("sh", $"-c {tool} {q}");\n  }\n}`],
    ["a template over two rows", "javascript", "const { execSync } = require('child_process');\nmodule.exports = function run(q) {\n  const c = `${process.env.TOOL}\n${q}`;\n  execSync(c);\n};"],
    ["an index on the next row", "javascript", "const { execSync } = require('child_process');\nmodule.exports = function run(q) {\n  const c = process.env.TOOL\n  [q];\n  execSync(c);\n};"],
    ["a sum after a long comment", "javascript", "const { execSync } = require('child_process');\nmodule.exports = function run(q) {\n  const c = process.env.TOOL\n  // word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word word \n    + q;\n  execSync(c);\n};"],
    ["the second assignment of a row", "javascript", "const { execSync } = require('child_process');\nmodule.exports = function run(q) {\n  let a = 1, c = process.env.TOOL + q; execSync(c);\n};"],
    ["a text block", "java", "public class A {\n  void run(String q) throws Exception {\n    String cmd = System.getenv(\"TOOL\") + \"\"\"\n        x \"\"\" + q;\n    Runtime.getRuntime().exec(cmd);\n  }\n}"],
    ["a raw string over two rows", "go", "package main\nimport (\"os\"; \"os/exec\")\nfunc run(q string) {\n\tcmd := os.Getenv(\"TOOL\") + `\n x ` + q\n\texec.Command(\"sh\", \"-c\", cmd).Run()\n}"],
    ["a string over two rows", "rust", "use std::process::Command;\nfn run(q: &str) {\n    let cmd = std::env::var(\"TOOL\").unwrap() + \"\n \" + q;\n    Command::new(\"sh\").arg(\"-c\").arg(cmd).output().unwrap();\n}"],
    ["a verbatim string over two rows", "csharp", "using System; using System.Diagnostics;\npublic class C {\n  void Go(string q) {\n    var cmd = Environment.GetEnvironmentVariable(\"TOOL\") + @\"\n \" + q;\n    Process.Start(\"sh\", \"-c \" + cmd);\n  }\n}"],
    ["a name outside ASCII", "javascript", "const { execSync } = require('child_process');\nmodule.exports = function run(команда) {\n  execSync(process.env.TOOL + ' ' + команда);\n};"],
    ["Object.assign on the options", "javascript", "const { execSync } = require('child_process');\nconst opts = require('minimist')(process.argv.slice(2));\nbus.on('x', v => { Object.assign(opts, v); });\nexecSync(opts.cmd);"],
    ["options that a function fills", "javascript", "const { execSync } = require('child_process');\nconst opts = require('minimist')(process.argv.slice(2));\nfill(opts);\nexecSync(opts.cmd);"],
    ["options under another name", "javascript", "const { execSync } = require('child_process');\nconst opts = require('minimist')(process.argv.slice(2));\nconst cfg = opts;\nbus.on('x', v => { cfg.cmd = v; });\nexecSync(opts.cmd);"],
    ["arguments under another name", "javascript", "const { execSync } = require('child_process');\nconst parts = process.argv.slice(2);\nbus.on('x', v => { const p = parts; p.push(v); });\nexecSync(parts.join(' '));"],
    ["arguments that a function of the file fills", "javascript", "const { execSync } = require('child_process');\nconst parts = process.argv.slice(2);\nfunction add(list) { list.push(next()); }\nadd(parts);\nexecSync(parts.join(' '));"],
    ["arguments that a function returns", "javascript", "const { execSync } = require('child_process');\nconst parts = process.argv.slice(2);\nfunction all() { return parts; }\nall().push(next());\nexecSync(parts.join(' '));"],
    ["the list in the options under another name", "javascript", "const { execSync } = require('child_process');\nconst opts = require('minimist')(process.argv.slice(2));\nconst p = opts._;\np.push(next());\nexecSync(opts._.join(' '));"],
    ["an object under another name", "javascript", "const { execSync } = require('child_process');\nconst cfg = { cmd: process.env.CMD };\nbus.on('x', v => { const c = cfg; c.cmd = v; });\nexecSync(cfg.cmd);"],
    ["an exported object", "javascript", "const { execSync } = require('child_process');\nconst cfg = { cmd: process.env.CMD };\nmodule.exports = cfg;\nexecSync(cfg.cmd);"],
    ["an object in the exports", "javascript", "const { execSync } = require('child_process');\nconst cfg = { cmd: process.env.CMD };\nmodule.exports = { cfg };\nexecSync(cfg.cmd);"],
    ["arguments that a call fills", "java", "public class A {\n  public static void main(String[] args) throws Exception {\n    Net.fill(args);\n    Runtime.getRuntime().exec(\"ls \" + args[0]);\n  }\n}"],
    ["arguments under another name", "go", "package main\nimport (\"os\"; \"os/exec\")\nfunc main() {\n\ta := os.Args\n\tb := a\n\tb[1] = next()\n\texec.Command(\"sh\", \"-c\", \"ls \" + a[1]).Run()\n}"],
    ["the environment set through a wrapped global", "javascript", "const { execSync } = require('child_process');\nbus.on('x', v => { (globalThis).process.env.NEXT = v; });\nexecSync('ls ' + process.env.NEXT);"],
    ["the environment handed to a function", "javascript", "const { execSync } = require('child_process');\nload(process.env);\nexecSync('ls ' + process.env.NEXT);"],
    ["the environment taken out of process", "javascript", "const { execSync } = require('child_process');\nconst { env } = process;\nbus.on('x', v => { env.NEXT = v; });\nexecSync('ls ' + process.env.NEXT);"],
    ["the environment set under another name", "javascript", "const { execSync } = require('child_process');\nconst e = process.env;\nbus.on('x', v => { e.NEXT = v; });\nexecSync('ls ' + process.env.NEXT);"],
    ["the arguments changed under another name", "javascript", "const { execSync } = require('child_process');\nconst q = process.argv;\nbus.on('x', v => { q.push(v); });\nexecSync('ls ' + process.argv[2]);"],
    ["process under another name", "javascript", "const { execSync } = require('child_process');\nconst p = (globalThis).process;\nbus.on('x', v => { p.env.NEXT = v; });\nexecSync('ls ' + process.env.NEXT);"],
    ["a command that gets its words later", "java", "public class A {\n  void run(String q) throws Exception {\n    ProcessBuilder pb = new ProcessBuilder(System.getenv(\"SHELL\"));\n    pb.command().add(q);\n    pb.start();\n  }\n}"],
    ["a command that is replaced", "java", "public class A {\n  void run(String q) throws Exception {\n    ProcessBuilder pb = new ProcessBuilder(System.getenv(\"SHELL\"));\n    pb.command(\"sh\", \"-c\", q);\n    pb.start();\n  }\n}"],
    ["a command that gets its environment later", "java", "public class A {\n  void run(String q) throws Exception {\n    ProcessBuilder pb = new ProcessBuilder(System.getenv(\"SHELL\"));\n    pb.environment().put(\"BASH_ENV\", q);\n    pb.start();\n  }\n}"],
    ["a command in another directory", "java", "public class A {\n  void run(String q) throws Exception {\n    ProcessBuilder pb = new ProcessBuilder(System.getenv(\"SHELL\"));\n    pb.directory(new java.io.File(q));\n    pb.start();\n  }\n}"],
    ["a command over several rows", "java", "public class A {\n  void run(String q) throws Exception {\n    new ProcessBuilder(System.getenv(\"SHELL\"))\n        .command(\"sh\", \"-c\", q)\n        .start();\n  }\n}"],
    ["a field that a function of the file sets", "javascript", "const { execSync } = require('child_process');\nconst opts = require('minimist')(process.argv.slice(2));\nfunction apply(o, v) {\n  o.cmd = v.cmd;\n}\nbus.on('x', v => apply(opts, v));\nexecSync(opts.cmd);"],
    ["an item that a function of the file sets", "javascript", "const { execSync } = require('child_process');\nconst parts = process.argv.slice(2);\nconst put = (l, v) => { l[0] = v; };\nbus.on('x', v => put(parts, v));\nexecSync(parts.join(' '));"],
    ["an item that a method of the file sets", "java", "public class A {\n  static void set(String[] a, String q) { a[0] = q; }\n  public static void main(String[] args) throws Exception {\n    set(args, Net.next());\n    Runtime.getRuntime().exec(\"ls \" + args[0]);\n  }\n}"],
    ["an item that a function of the file sets", "go", "package main\nimport (\"os\"; \"os/exec\")\nfunc set(a []string, q string) { a[0] = q }\nfunc main() {\n\targs := os.Args[1:]\n\tset(args, next())\n\texec.Command(\"sh\", \"-c\", \"ls \" + args[0]).Run()\n}"],
    ["a default set later", "javascript", "const { execSync } = require('child_process');\nconst opts = require('minimist')(process.argv.slice(2));\nbus.on('x', v => { opts.cmd ||= v; });\nexecSync(opts.cmd);"],
    ["a callback that gets the list", "javascript", "const { execSync } = require('child_process');\nconst parts = process.argv.slice(2);\nparts.forEach((v, i, l) => { l[i] = next(); });\nexecSync(parts.join(' '));"],
    ["an object inside the options", "javascript", "const { execSync } = require('child_process');\nconst opts = require('minimist')(process.argv.slice(2));\nfill(opts.sub);\nexecSync(opts.sub.cmd);"],
  ])('%s (%s)', async (_, language, code) => {
    const r = await analyze(code, FILE[language], language);
    const flows = (r.taint.flows ?? []).filter(f => /command|code/.test(f.sink_type));
    expect(flows.length).toBeGreaterThan(0);
    for (const f of flows) expect(f.tags ?? []).not.toContain(ONLY);
    const found = generateFindings(r.taint.sources, r.taint.sinks, r.dfg, FILE[language], code, language, r.taint.sanitizers ?? [], r.types ?? [], r.taint.flows ?? [])
      .filter(f => /command|code/.test(f.type));
    expect(found.length).toBeGreaterThan(0);
    for (const f of found) expect(['high', 'critical']).toContain(f.severity);
  });
});

describe('#1995 common shapes of a command-line tool are lowered', () => {
  beforeAll(async () => { await initAnalyzer(); });

  it.each<[string, SupportedLanguage, string]>([
    ['locals, a template and path.join', 'javascript', "const { execSync } = require('child_process');\nconst path = require('path');\nconst dir = process.argv[2];\nconst full = `ls ${dir}`;\nexecSync(full + path.sep + path.join(__dirname, 'x'), { stdio: 'inherit' });"],
    ['a default, a check and a callback', 'javascript', "const { exec } = require('child_process');\nlet ref = process.env.REF || 'main';\nref = ref.trim();\nexec('git log ' + ref, (err, out) => { console.log(out); });"],
    ['a private helper', 'java', 'public class A {\n  public static void main(String[] args) throws Exception {\n    String dir = args[0].trim();\n    run(dir);\n  }\n  private static void run(String d) throws Exception {\n    String cmd = "ls " + d;\n    Runtime.getRuntime().exec(cmd);\n  }\n}'],
    ['a list handed to the sink', 'javascript', "const { spawn } = require('child_process');\nconst args = ['-c', 'ls ' + process.argv[2]];\nspawn('sh', args);\nrequire('child_process').execSync('ls ' + process.argv[2]);"],
    ['join of node:path', 'javascript', "import { execSync } from 'node:child_process';\nimport { join } from 'node:path';\nconst dir = process.argv[2];\nexecSync('ls ' + join('/srv', dir) + ' ' + dir);"],
    ['Sprintf', 'go', 'package main\nimport ("fmt"; "os"; "os/exec")\nfunc main() {\n\tdir := os.Args[1]\n\tcmd := fmt.Sprintf("ls %s", dir)\n\texec.Command("sh", "-c", cmd).Run()\n}'],
    ['a name inside the format text', 'rust', 'use std::process::Command;\nfn main() {\n    let dir = std::env::args().nth(1).unwrap();\n    let cmd = format!("ls {dir}");\n    Command::new("sh").arg("-c").arg(cmd).output().unwrap();\n}'],
    ['a name inside the string', 'csharp', 'using System; using System.Diagnostics;\nclass P {\n  static void Main(string[] args) {\n    var dir = args[0];\n    Process.Start("sh", $"-c ls {dir}");\n  }\n}'],
    ["an option handed on as text", "javascript", "const { execSync } = require('child_process');\nconst opts = require('minimist')(process.argv.slice(2));\nif (!opts.file) process.exit(1);\nif (opts.v) console.log(opts);\nconst file = opts.file;\ncheck(file);\nexecSync('cat ' + file);"],
    ["a loop over the arguments", "javascript", "const { execSync } = require('child_process');\nfor (const f of process.argv.slice(2)) { check(f); execSync('cat ' + f); }"],
    ["a value over several rows", "javascript", "const { execSync } = require('child_process');\nconst d = process.argv[2]\ncheck(d)\nexecSync(`ls \\\n  ${d} \\\n  -l`)"],
    ["arguments handed to a private helper that reads them", "java", "public class A {\n  public static void main(String[] args) throws Exception {\n    if (args.length < 1) return;\n    run(args);\n  }\n  private static void run(String[] a) throws Exception {\n    String c = \"ls \"\n        + a[0];\n    Runtime.getRuntime().exec(c);\n  }\n}"],
    ["a part of the arguments", "go", "package main\nimport (\"os\"; \"os/exec\")\nfunc main() {\n\targs := os.Args[1:]\n\tdir := args[0]\n\tcheck(dir)\n\texec.Command(\"sh\", \"-c\", \"ls \" + dir).Run()\n}"],
    ["an argument that is checked", "csharp", "using System; using System.Diagnostics;\nclass P {\n  static void Main(string[] args) {\n    if (args.Length < 1) return;\n    var dir = args[0];\n    Check(dir);\n    Process.Start(\"sh\", \"-c \" + dir);\n  }\n}"],
    ["a program that only reads its environment", "javascript", "const { execSync } = require('child_process');\nif (typeof process !== 'undefined' && process.env.A !== 'x') process.env.NODE_ENV = 'test';\nconst env = process.env;\nconst args = process.argv;\nexecSync('ls', { env: process.env });\nexecSync('ls', { env: { ...process.env, A: '1' } });\nif (env.B) console.log(args.length, Object.keys(process.env));\nexecSync('ls ' + process.argv[2]);"],
    ["a command that is set up", "java", "public class A {\n  public static void main(String[] args) throws Exception {\n    ProcessBuilder pb = new ProcessBuilder(\"sh\", \"-c\", \"ls \" + args[0]);\n    pb.redirectErrorStream(true);\n    pb.directory(new File(args[1]));\n    Process p = pb.start();\n  }\n}"],
    ["a command that is set up", "go", "package main\nimport (\"os\"; \"os/exec\")\nfunc main() {\n\tdir := os.Args[1]\n\tcmd := exec.Command(\"sh\", \"-c\", \"ls \" + dir)\n\tcmd.Stdout = os.Stdout\n\tcmd.Run()\n}"],
  ])('%s (%s)', async (_, language, code) => {
    const flows = ((await analyze(code, FILE[language], language)).taint.flows ?? []).filter(f => f.sink_type === 'command_injection');
    expect(flows.length).toBeGreaterThan(0);
    for (const f of flows) expect(f.tags ?? []).toContain(ONLY);
  });
});

describe('#1995 severity', () => {
  beforeAll(async () => { await initAnalyzer(); });

  it('operatorInputSeverity lowers to medium and never raises', () => {
    expect(['critical', 'high', 'medium', 'low'].map(s => operatorInputSeverity(s, [ONLY]))).toEqual(['medium', 'medium', 'medium', 'low']);
    // Where the input comes from does not lower anything by itself.
    expect(operatorInputSeverity('critical', [TOOL_ARGUMENTS_TAG])).toBe('critical');
    expect(operatorInputSeverity('critical', ['other'])).toBe('critical');
    expect(operatorInputSeverity('critical', undefined)).toBe('critical');
  });

  const severities = async (code: string): Promise<string[]> => {
    const r = await analyze(code, 'a.js', 'javascript');
    return generateFindings(r.taint.sources, r.taint.sinks, r.dfg, 'a.js', code, 'javascript', r.taint.sanitizers ?? [], r.types ?? [], r.taint.flows ?? [])
      .filter(f => f.type === 'command_injection').map(f => f.severity);
  };

  it('the script of the issue has no command or path finding above medium', async () => {
    const code = [
      "const fs = require('fs');", "const { execSync } = require('child_process');", 'const file = process.argv[2];',
      "console.log(fs.readFileSync(file, 'utf8'));", "execSync('git log ' + process.argv[3]);", '',
    ].join('\n');
    const r = await analyze(code, 'cli.js', 'javascript');
    const found = generateFindings(r.taint.sources, r.taint.sinks, r.dfg, 'cli.js', code, 'javascript', r.taint.sanitizers ?? [], r.types ?? [], r.taint.flows ?? []);
    expect(found.map(f => f.type).sort()).toEqual(expect.arrayContaining(['command_injection', 'path_traversal']));
    for (const f of found) expect(['medium', 'low']).toContain(f.severity);
  });

  it('findings: argv is medium, a request keeps its severity', async () => {
    expect(await severities(js("execSync('git log ' + process.argv[3]);"))).toEqual(['medium']);
    expect(await severities(js("app.get('/', (req, res) => { execSync('a ' + process.env.A + ' ' + req.query.b); });"))).toEqual(['critical']);
  });

  it('confidence is halved only for path traversal from the command line', async () => {
    const r = await analyze(js("execSync('git log ' + process.argv[3]);", "require('fs').readFileSync(process.env.F);"), 'a.js', 'javascript');
    const plain = await analyze(js("app.get('/', (req, res) => {", "  execSync('git log ' + req.query.x); });"), 'a.js', 'javascript');
    const at = (x: typeof r, t: string) => (x.taint.flows ?? []).filter(f => f.sink_type === t).map(f => f.confidence);
    expect(Math.max(...at(r, 'command_injection'))).toBeGreaterThan(0.6);
    expect(Math.max(...at(plain, 'command_injection'))).toBeGreaterThan(0.6);
    for (const c of at(r, 'path_traversal')) expect(c).toBeGreaterThan(0.5);
  });
});
