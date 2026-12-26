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

// --- Ordinary upload, download, export and command code ----------------------

const spring = (body: string, params = '', members = ''): Promise<string[]> => reported(`import java.io.*;
import java.nio.file.*;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.util.StringUtils;
@RestController
public class T {
  enum Kind { CSV, PDF }
  private final Path root = Paths.get("/data");
  private ItemRepository repo;
  @PostMapping("/up")
  public String up(@RequestParam MultipartFile file, @RequestParam String m${params}) throws IOException {
    String n = file.getOriginalFilename();
    if (n.contains("..")) { throw new IllegalArgumentException("bad"); }
${indent(body, '    ')}
    return "ok";
  }
${indent(members, '  ')}
}
`, 'java');

describe('#1867 Java: the content of an upload is not part of its path', () => {
  it.each<[string, string, string?]>([
    ['stream in the call', 'Files.copy(file.getInputStream(), root.resolve(n));'],
    ['stream in a local', 'InputStream in = file.getInputStream();\nFiles.copy(in, root.resolve(n));'],
    ['try with resources', 'try (InputStream in = file.getInputStream()) {\n  Files.copy(in, root.resolve(n), StandardCopyOption.REPLACE_EXISTING);\n}'],
    ['wrapped stream', 'Files.copy(new BufferedInputStream(file.getInputStream()), root.resolve(n));'],
    ['bytes as a stream', 'byte[] data = file.getBytes();\nFiles.copy(new ByteArrayInputStream(data), root.resolve(n));'],
    ['text of a parameter as a stream', 'Files.copy(new ByteArrayInputStream(m.getBytes()), root.resolve(n));'],
    ['bytes', 'Files.write(root.resolve(n), file.getBytes());'],
    ['charset of a writer', 'new PrintWriter(new OutputStreamWriter(new FileOutputStream("/data/" + n), m));'],
    ['body of the request', 'Files.copy(req.getInputStream(), root.resolve(n));', ', HttpServletRequest req'],
  ])('%s', async (_name, body, params) => {
    expect(await spring(body, params)).toEqual([]);
  });

  it('a cleaned name is guarded and written in a loop over the files', async () => {
    expect(await reported(`import java.io.*;
import java.nio.file.*;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.util.StringUtils;
@RestController
public class T {
  @PostMapping("/up")
  public String up(@RequestParam MultipartFile[] files) throws IOException {
    for (MultipartFile f : files) {
      String n = StringUtils.cleanPath(f.getOriginalFilename());
      if (n.contains("..")) { throw new IllegalArgumentException("bad"); }
      Files.copy(f.getInputStream(), Paths.get("/data").resolve(n));
    }
    return "ok";
  }
}
`, 'java')).toEqual([]);
  });

  it.each<[string, string, string[]]>([
    ['a second name in the target', 'Files.copy(file.getInputStream(), root.resolve(n).resolve(m));', ['m']],
    ['a second name in the target, stream in a local', 'try (InputStream in = file.getInputStream()) {\n  Files.copy(in, root.resolve(n).resolve(m));\n}', ['m']],
    ['a raw path to copy from', 'Files.copy(Paths.get(m), root.resolve(n));', ['m']],
    ['a name from its re-encoded bytes', 'String k = new String(m.getBytes("ISO-8859-1"), "UTF-8");\nFiles.copy(file.getInputStream(), root.resolve(n + k));', ['m']],
  ])('is reported: %s', async (_name, body, want) => {
    expect(await spring(body)).toEqual(want);
  });
});

describe('#1867 Java: a second value that no longer is the text of the request', () => {
  it.each<[string, string, string?]>([
    ['enum constant', 'new FileInputStream("/data/" + Kind.valueOf(m) + n);'],
    ['enum parameter', 'new FileInputStream("/data/" + kind.name() + n);', ', @RequestParam Kind kind'],
    ['number parameter', 'new FileInputStream("/data/" + id + n);', ', @PathVariable Long id'],
    ['switch expression with fixed results', 'String k = switch (m) { case "a" -> "x"; default -> "y"; };\nnew FileInputStream("/data/" + k + n);'],
    ['switch expression, value under its label', 'String k = switch (m) { case "a", "b" -> m; default -> { yield "y"; } };\nnew FileInputStream("/data/" + k + n);'],
    ['switch statement that admits two texts', 'switch (m) {\n  case "a":\n  case "b":\n    break;\n  default:\n    throw new IllegalArgumentException();\n}\nnew FileInputStream("/data/" + m + n);'],
    ['file extension', 'new FileInputStream("/data/" + n + "." + FilenameUtils.getExtension(m));'],
    ['only the name of a file object, in no path', 'new FileInputStream("/data/" + n);\nlog.info(new File(m).getName());'],
    ['record found by it', 'new FileInputStream(repo.findById(m).getPath() + n);'],
    ['digest', 'new FileInputStream("/data/" + n + DigestUtils.sha256Hex(m));'],
    ['date', 'new FileInputStream("/data/" + n + LocalDate.parse(m));'],
    ['only listed characters left', 'new FileInputStream("/data/" + n + m.replaceAll("[^a-zA-Z0-9]", ""));'],
    ['the checked name read again', 'new FileInputStream("/data/" + n + file.getOriginalFilename());'],
    ['copied inside its check', 'String k;\nif (m.matches("[a-z]+")) { k = m; } else { k = "x"; }\nnew FileInputStream("/data/" + n + k);'],
    ['both checked in a loop', 'for (String s : List.of(n, m)) {\n  if (s.contains("..")) { return "bad"; }\n}\nnew FileInputStream("/data/" + n + m);'],
  ])('stays quiet: %s', async (_name, body, params) => {
    expect(await spring(body, params)).toEqual([]);
  });

  it.each<[string, string, string?]>([
    ['String.valueOf', 'new FileInputStream("/data/" + n + String.valueOf(m));'],
    ['last part of a path, which can be ..', 'new FileInputStream("/data/" + n + "/" + FilenameUtils.getName(m));'],
    ['name of a file object', 'new FileInputStream("/data/" + n + "/" + new File(m).getName());'],
    ['default of a lookup', 'new FileInputStream("/data/" + n + dirs.getOrDefault("k", m));'],
    ['switch expression with the raw value', 'String k = switch (m) { case "a" -> "x"; default -> m; };\nnew FileInputStream("/data/" + k + n);'],
    ['switch statement without a default', 'String k = m;\nswitch (m) {\n  case "a": k = "x"; break;\n}\nnew FileInputStream("/data/" + k + n);'],
    ['copied in the arm that failed the check', 'String k;\nif (m.isEmpty()) { k = "x"; } else { k = m; }\nnew FileInputStream("/data/" + n + k);'],
    ['a finder of this class', 'new FileInputStream("/data/" + n + findById(m));', 'private String findById(String s) { return s; }'],
    ['separators are left', 'new FileInputStream("/data/" + n + m.replaceAll("[^a-z/.]", ""));'],
    ['a loop that only breaks', 'for (String s : List.of(n, m)) {\n  if (s.contains("..")) { break; }\n}\nnew FileInputStream("/data/" + n + m);'],
  ])('is reported: %s', async (_name, body, members) => {
    // The engine calls the value `m`, or `k` when it was copied.
    expect([['m'], ['k']]).toContainEqual(await spring(body, '', members));
  });
});

describe('#1867 Python: a second value that no longer is the text of the request', () => {
  it.each<[string, string, string?]>([
    ['content of the upload as input', `${PG}subprocess.run('conv ' + n, shell=True, input=request.files['f'].read())`],
    ['stream of the upload as input', `${PG}f = request.files['f']\nsubprocess.run('conv ' + n, shell=True, stdin=f.stream)`],
    ['fixed table in the call', `${PG}os.system('ls ' + {'a': '-l'}.get(m, '-l') + n)`],
    ['secure_filename', `${PG}os.system('ls ' + n + secure_filename(m))`],
    ['record found by it', `${PG}os.system('ls ' + n + Item.query.filter_by(id=m).first().path)`],
    ['row found by it', `${PG}row = db.execute('SELECT d FROM t WHERE id = ?', (m,)).fetchone()\nos.system('ls ' + n + row[0])`],
    ['number read by the framework', `${PG}k = request.args.get('k', 1, type=int)\nos.system('ls ' + n + str(k))`],
    ['numbers of a split', `${PG}w, h = map(int, m.split('x'))\nos.system(f'ls {n} {w} {h}')`],
    ['date', `${PG}os.system('ls ' + n + datetime.strptime(m, '%Y').strftime('%Y'))`],
    ['only listed characters left', `${PG}os.system('ls ' + n + re.sub(r'[^a-z0-9]+', '', m))`],
    ['match with fixed texts', `${PG}match m:\n    case 'a' | 'b':\n        k = m\n    case _:\n        k = ''\nos.system('ls ' + n + k)`],
    ['quoted one by one', `${PG}k = ' '.join(shlex.quote(x) for x in request.args.getlist('k'))\nos.system('ls ' + n + k)`],
    ['both checked in a loop', `${PG}for v in (n, m):\n    if not re.fullmatch(r'[a-z]+', v):\n        return 'bad'\nos.system('ls ' + n + m)`],
    ['both checked with any', `${PG}if any(not re.fullmatch(r'[a-z]+', v) for v in (n, m)):\n    return 'bad'\nos.system('ls ' + n + m)`],
    ['compiled pattern', `${PG}if not SAFE.fullmatch(m):\n    return 'bad'\nos.system('ls ' + n + m)`, "SAFE = re.compile(r'[a-z]+')\n"],
  ])('stays quiet: %s', async (_name, body, before) => {
    expect(await python(body, before)).toEqual([]);
  });

  it.each<[string, string, string[], string?]>([
    ['default of a lookup', `${PG}os.system('ls ' + n + {'a': '-l'}.get('k', m))`, ['m']],
    ['basename in a command', `${PG}os.system('ls ' + n + os.path.basename(m))`, ['m']],
    ['answer of a host it names', `${PG}k = requests.get(m).text\nos.system('ls ' + n + k)`, ['m']],
    ['match with the raw value', `${PG}match m:\n    case 'a':\n        k = ''\n    case _:\n        k = m\nos.system('ls ' + n + k)`, ['m']],
    ['pattern that tests the start only', `${PG}if not SAFE.match(m):\n    return 'bad'\nos.system('ls ' + n + m)`, ['m'], "SAFE = re.compile(r'[a-z]+')\n"],
    ['joined one by one', `${PG}k = ' '.join(x for x in request.args.getlist('k'))\nos.system('ls ' + n + k)`, ['k']],
  ])('is reported: %s', async (_name, body, want, before) => {
    expect(await python(body, before)).toEqual(want);
  });
});
