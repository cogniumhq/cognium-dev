/**
 * #1867 — a reject guard on one value covers a sink call only when the call
 * reads that value and no other request value. Java path traversal
 * (`contains("..")`) and Python command / code injection (`re.fullmatch`).
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const JAVA_TYPES = ['path_traversal'];
const PYTHON_TYPES = ['command_injection', 'code_injection'];

/** The reported values, as `<name the source line assigns>` or `<inline>`. */
async function reported(code: string, language: 'java' | 'python'): Promise<string[]> {
  const types = language === 'java' ? JAVA_TYPES : PYTHON_TYPES;
  const result = await analyze(code, language === 'java' ? 'T.java' : 't.py', language);
  const lines = code.split('\n');
  const names = (result.taint.flows ?? []).filter(f => types.includes(f.sink_type)).map(f => {
    const text = lines[f.source_line - 1] ?? '';
    return /^\s*(?:String )?(\w+) = /.exec(text)?.[1] ?? f.path[0]!.variable;
  });
  return [...new Set(names)].sort();
}

const indent = (body: string, by: string): string => body.split('\n').map(l => (l ? by + l : l)).join('\n');

const javaFile = (body: string, members = ''): string => `import java.io.*;
import java.net.URLDecoder;
import java.nio.file.*;
import javax.servlet.http.*;
public class T extends HttpServlet {
  protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
    String n = req.getParameter("n");
    String m = req.getParameter("m");
${indent(body, '    ')}
  }
${indent(members, '  ')}
}
`;
const java = (body: string, members = ''): Promise<string[]> => reported(javaFile(body, members), 'java');

const python = (body: string, before = ''): Promise<string[]> => reported(`import os, re, shlex, subprocess
from urllib.parse import unquote
from flask import Flask, abort, request
app = Flask(__name__)
ALLOWED = {'a', 'b'}
${before}
@app.route('/x')
def x():
    n = request.args.get('n')
    m = request.args.get('m')
${indent(body, '    ')}
    return 'ok'
`, 'python');

const JG = 'if (n.contains("..")) { return; }\n';
const PG = "if not re.fullmatch(r'[a-z]+', n):\n    return 'bad'\n";

describe('#1867 Java: a second value next to a guarded one is reported', () => {
  it.each<[string, string, string[], string?]>([
    ['in the same file name', `${JG}File f = new File("/data/" + n + "/" + m);\nnew FileInputStream(f);`, ['m']],
    ['as the second argument', `${JG}new FileInputStream(new File(m, n));`, ['m']],
    ['through a joined name', `${JG}String p = n + "/" + m;\nnew FileInputStream("/data/" + p);`, ['m']],
    ['joined above the guard', `String p = n + "/" + m;\n${JG}new FileInputStream("/data/" + n + p);`, ['m']],
    ['read in the call', `${JG}new FileInputStream("/data/" + n + req.getParameter("k"));`, ['<inline>']],
    ['on a line below in the call', `${JG}new FileInputStream(\n    "/data/" + n +\n    "/" + m);`, ['m']],
    ['on a line above in the call', `${JG}new FileInputStream(\n    "/data/" + m +\n    "/" + n);`, ['m']],
    ['with the checked name only in a string', `${JG}new FileInputStream("/n/" + m);`, ['m']],
    ['with the checked name only in a comment', `${JG}new FileInputStream("/data/" + m); // below n`, ['m']],
    ['with the checked name only in a block comment', `${JG}new FileInputStream("/data/" + /* n */ m);`, ['m']],
    ['appended to a builder', `${JG}StringBuilder b = new StringBuilder(n);\nb.append(m);\nnew FileInputStream(b.toString());`, ['m']],
    ['handed to a helper of the same name', `${JG}open(n, m);`, ['m'],
      'private void open(String n, String m) throws IOException {\n  new FileInputStream("/data/" + n + m);\n}'],
    ['checked on one way only', `${JG}if (req.isSecure()) { if (m.contains("..")) { return; } }\nnew FileInputStream("/data/" + n + m);`, ['m']],
    ['checked without leaving', `${JG}if (m.contains("..")) { log("bad"); }\nnew FileInputStream("/data/" + n + m);`, ['m']],
  ])('%s', async (_name, body, want, members) => {
    expect(await java(body, members)).toEqual(want);
  });

  it('is the guarded value itself when the guard does not leave the method', async () => {
    const body = 'try {\n  if (n.contains("..")) { throw new IOException("bad"); }\n} catch (IOException e) {\n  log("bad");\n}\n';
    expect(await java(`${body}new FileInputStream("/data/" + n);`)).toEqual(['n']);
    expect(await java('if (n.contains("..")) { if (req.isSecure()) { return; } }\nnew FileInputStream("/data/" + n);')).toEqual(['n']);
  });

  it('gets a new value below the guard', async () => {
    expect(await java(`${JG}n = m;\nnew FileInputStream("/data/" + n);`)).toEqual(['m']);
    expect(await java(`${JG}if (req.isSecure()) { n = m; }\nnew FileInputStream("/data/" + n);`)).toEqual(['m']);
    expect(await java(`${JG}n += m;\nnew FileInputStream("/data/" + n);`)).toEqual(['m']);
  });

  it('is decoded below the guard', async () => {
    expect(await java(`${JG}String d = URLDecoder.decode(n, "UTF-8");\nnew FileInputStream("/data/" + d);`)).toEqual(['d']);
  });

  it('has the name of a guarded value in another method', async () => {
    const other = `void other(HttpServletRequest req) throws IOException {
  String n = req.getHeader("n");
  new FileInputStream("/data/" + n);
}`;
    const code = `import java.io.*;
import javax.servlet.http.*;
public class T extends HttpServlet {
  protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
    String n = req.getParameter("n");
    if (n.contains("..")) { return; }
    new FileInputStream("/data/" + n);
  }
${indent(other, '  ')}
}
`;
    const flows = ((await analyze(code, 'T.java', 'java')).taint.flows ?? []).filter(f => f.sink_type === 'path_traversal');
    expect([...new Set(flows.map(f => f.sink_line))]).toEqual([11]);
  });
});

describe('#1867 Java: checked values stay quiet', () => {
  it.each<[string, string, string?]>([
    ['the checked value alone', `${JG}File f = new File("/data/" + n);\nnew FileInputStream(f);`],
    ['a value made of it', `${JG}String p = "/data/" + n.trim() + ".txt";\nnew FileInputStream(p);`],
    ['next to a fixed text and a number', `${JG}int k = Integer.parseInt(m);\nnew FileInputStream("/data/" + n + k);`],
    ['next to a number converted in the call', `${JG}new FileInputStream("/data/" + n + Integer.parseInt(m));`],
    ['two guards', `${JG}if (m.contains("..")) { throw new IOException("bad"); }\nnew FileInputStream("/data/" + n + m);`],
    ['two guards, call on several lines', `${JG}if (m.contains("..")) { return; }\nnew FileInputStream(\n    "/data/" + n +\n    "/" + m);`],
    ['one guard for both', `if (n.contains("..") || m.contains("..")) { return; }\nnew FileInputStream("/data/" + n + m);`],
    ['a null check before the second guard', `${JG}if (m == null || m.contains("..")) { return; }\nnew FileInputStream("/data/" + n + m);`],
    ['the second guard inside a null check', `${JG}if (m != null) {\n  if (m.contains("..")) { return; }\n}\nnew FileInputStream("/data/" + n + m);`],
    ['the sink inside the second check', `${JG}if (!m.contains("..")) {\n  new FileInputStream("/data/" + n + m);\n}`],
    ['an allow-list for the second value', `${JG}if (!m.matches("[a-z]+")) { return; }\nnew FileInputStream("/data/" + n + m);`],
    ['a fixed text for the second value', `${JG}m = "report";\nnew FileInputStream("/data/" + n + m);`],
    ['a default below the guard', `${JG}if (n.isEmpty()) { n = "index"; }\nnew FileInputStream("/data/" + n);`],
    ['a choice after a check', `${JG}String k = m.contains("..") ? "" : m;\nnew FileInputStream("/data/" + n + k);`],
    ['a helper that rejects', `${JG}check(m);\nnew FileInputStream("/data/" + n + m);`,
      'private void check(String s) throws IOException {\n  if (s.contains("..")) { throw new IOException("bad"); }\n}'],
    ['a helper that answers', `${JG}if (!isSafe(m)) { return; }\nnew FileInputStream("/data/" + n + m);`,
      'private boolean isSafe(String s) {\n  return !s.contains("..");\n}'],
    ['a helper that reads the checked value', `${JG}open(n);`,
      'private void open(String n) throws IOException {\n  new FileInputStream("/data/" + n);\n}'],
    ['a field set below the guard', `${JG}this.last = n;\nopen();`,
      'private String last;\nprivate void open() throws IOException {\n  new FileInputStream("/data/" + last);\n}'],
    ['in a try block', `try {\n  if (n.contains("..")) { return; }\n  new FileInputStream("/data/" + n);\n} finally {\n  log("done");\n}`],
    ['in a lambda below the guard', `${JG}Runnable r = () -> {\n  new File("/data/" + n).delete();\n};\nr.run();`],
    ['the second value as the content', `${JG}Files.write(Paths.get("/data/" + n), m.getBytes());`],
    ['in a loop below the guard', `${JG}for (int i = 0; i < 3; i++) {\n  new FileInputStream("/data/" + n + i);\n}`],
  ])('%s', async (_name, body, members) => {
    expect(await java(body, members)).toEqual([]);
  });

  it.each<[string, string]>([
    ['next to a path that the operator sets', `${JG}File base = new File(System.getProperty("app.home"));
new FileInputStream(new File(base, n));`],
    ['next to a canonical path in its directory', `${JG}File f = new File("/data", m).getCanonicalFile();
if (!f.getPath().startsWith("/data/")) { return; }
new FileInputStream(new File(f, n));`],
    ['a cleaned path that is checked', `String clean = Paths.get(n).normalize().toString();
if (clean.contains("..")) { return; }
new FileInputStream("/data/" + clean);`],
  ])('the read is quiet: %s', async (_name, body) => {
    const code = javaFile(body);
    const read = code.split('\n').findIndex(l => l.includes('new FileInputStream')) + 1;
    const flows = (await analyze(code, 'T.java', 'java')).taint.flows ?? [];
    expect(flows.filter(f => f.sink_type === 'path_traversal' && f.sink_line === read)).toEqual([]);
  });

  it('a parameter next to a checked one is no request value', async () => {
    expect(await reported(`import java.io.*;
public class T {
  File open(String dir, String name) {
    if (name.contains("..")) { throw new IllegalArgumentException("bad"); }
    return new File(dir, name);
  }
}
`, 'java')).toEqual([]);
  });
});

describe('#1867 Python: a second value next to a guarded one is reported', () => {
  it.each<[string, string, string[], string?]>([
    ['in the same command', `${PG}subprocess.run('ls ' + n + ' ' + m, shell=True)`, ['m']],
    ['first in the command', `${PG}subprocess.run('ls ' + m + ' ' + n, shell=True)`, ['m']],
    ['in an f-string', `${PG}os.system(f'ls {n} {m}')`, ['m']],
    ['through a joined name', `${PG}cmd = 'ls ' + n + m\nos.system(cmd + n)`, ['m']],
    ['read in the call', `${PG}os.system('ls ' + n + request.args.get('k'))`, ['<inline>']],
    ['read with an index in the call', `${PG}os.system('ls ' + n + request.args['k'])`, ['<inline>']],
    ['on a line below in the call', `${PG}subprocess.run(\n    'ls ' + n +\n    ' ' + m, shell=True)`, ['m']],
    ['on a line above in the call', `${PG}subprocess.run(\n    'ls ' + m +\n    ' ' + n, shell=True)`, ['m']],
    ['with the checked name only in a string', `${PG}os.system('ls n ' + m)`, ['m']],
    ['with the checked name only in a comment', `${PG}os.system('ls ' + m)  # like n`, ['m']],
    ['in evaluated code', `${PG}eval(n + m)`, ['m']],
    ['checked on one way only', `${PG}if request.is_json:\n    if not re.fullmatch(r'[a-z]+', m):\n        return 'bad'\nos.system('ls ' + n + m)`, ['m']],
    ['a new value for the name', `${PG}n = m\nos.system('ls ' + n)`, ['m']],
    ['a new value inside an if', `${PG}if request.is_json:\n    n = m\nos.system('ls ' + n)`, ['m']],
    ['a decoded value', `${PG}n = unquote(n)\nos.system('ls ' + n)`, ['n']],
  ])('%s', async (_name, body, want, before) => {
    expect(await python(body, before)).toEqual(want);
  });

  it('has the name of a guarded value in another function', async () => {
    expect(await reported(`import os, re
from flask import Flask, request
app = Flask(__name__)
@app.route('/x')
def x():
    n = request.args.get('n')
${indent(PG, '    ')}    os.system('ls ' + n)
    return 'ok'
@app.route('/y')
def y():
    n = request.args.get('k')
    os.system('ls ' + n)
    return 'ok'
`, 'python')).toEqual(['n']);
  });

  it('is a parameter of the route', async () => {
    expect(await reported(`import os, re
from flask import Flask, request
app = Flask(__name__)
@app.route('/x/<k>')
def x(k):
    n = request.args.get('n')
    if not re.fullmatch(r'[a-z]+', n):
        return 'bad'
    os.system('ls ' + n + k)
    return 'ok'
`, 'python')).toEqual(['k']);
  });
});

describe('#1867 Python: checked values stay quiet', () => {
  it.each<[string, string, string?]>([
    ['the checked value alone', `${PG}subprocess.run('ls ' + n, shell=True)`],
    ['a value made of it above the guard', `cmd = 'ls ' + n\n${PG}os.system(cmd)`],
    ['next to a number', `${PG}k = int(m)\nos.system('ls ' + n + str(k))`],
    ['next to a quoted value', `${PG}os.system('ls ' + n + ' ' + shlex.quote(m))`],
    ['next to a quoted value on another line', `${PG}subprocess.run(\n    'ls ' + n +\n    ' ' + shlex.quote(m), shell=True)`],
    ['two guards', `${PG}if not re.fullmatch(r'[a-z]+', m):\n    abort(400)\nos.system('ls ' + n + m)`],
    ['two guards, the second raises', `${PG}if not m or not re.fullmatch(r'[a-z]+', m):\n    raise ValueError('bad')\nos.system('ls ' + n + m)`],
    ['two guards, call on several lines', `${PG}if not re.fullmatch(r'[a-z]+', m):\n    return 'bad'\nsubprocess.run(\n    'ls ' + n +\n    ' ' + m, shell=True)`],
    ['an optional second value', `${PG}if m and not re.fullmatch(r'[a-z]+', m):\n    return 'bad'\nos.system('ls ' + n + m)`],
    ['a fixed list for the second value', `${PG}if m not in ALLOWED:\n    return 'bad'\nos.system('ls ' + n + m)`],
    ['a fixed text for the second value', `${PG}m = 'x'\nos.system('ls ' + n + m)`],
    ['a default below the guard', `${PG}if n == 'all':\n    n = ''\nos.system('ls ' + n)`],
    ['a choice after a check', `${PG}k = m if m in ALLOWED else 'a'\nos.system('ls ' + n + k)`],
    ['a helper that rejects', `${PG}check(m)\nos.system('ls ' + n + m)`,
      "def check(s):\n    if not re.fullmatch(r'[a-z]+', s):\n        raise ValueError('bad')\n"],
    ['a helper that answers', `${PG}if not is_safe(m):\n    return 'bad'\nos.system('ls ' + n + m)`,
      "def is_safe(s):\n    return re.fullmatch(r'[a-z]+', s) is not None\n"],
    ['the second value outside the command', `${PG}subprocess.run('ls ' + n, shell=True, cwd=m)`],
  ])('%s', async (_name, body, before) => {
    expect(await python(body, before)).toEqual([]);
  });
});
