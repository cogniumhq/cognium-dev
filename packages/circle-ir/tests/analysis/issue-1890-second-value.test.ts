/**
 * cognium-dev#1890: what a second value beside a checked one can still hold.
 * The last part of a path can be `..`, but not once other text stands beside it.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

/** The names or reads of the values reported for a path or a command. */
async function reported(code: string, language: 'java' | 'python'): Promise<boolean> {
  const ir = await analyze(code, language === 'java' ? 'src/A.java' : 'app.py', language);
  return (ir.taint.flows ?? []).some((f) => /^(?:path_traversal|command_injection)$/.test(f.sink_type));
}

const indent = (body: string, by: string): string => body.split('\n').map((l) => by + l).join('\n');

const java = (body: string, members = ''): Promise<boolean> => reported(`import java.io.*;
import java.nio.file.*;
import java.util.*;
import org.apache.commons.io.FilenameUtils;
public class A extends HttpServlet {
  enum Kind { CSV, PDF }
  private Properties props;
${members}
  protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
    String n = req.getParameter("n");
    String m = req.getParameter("m");
    if (n.contains("..")) { throw new IllegalArgumentException(); }
${indent(body, '    ')}
  }
}
`, 'java');

const python = (body: string, read = "request.args.get('m')"): Promise<boolean> => reported(`import os, re, string
from flask import Flask, request
app = Flask(__name__)
ALLOWED = {'a', 'b'}
META = [';', '|', 'i', 'd']
MOVED = ['a']
MOVED = [';']
@app.route('/x')
def x():
    n = request.args.get('n')
    m = ${read}
    if not re.fullmatch(r'[a-z]+', n):
        return 'bad'
${indent(body, '    ')}
    return 'ok'
`, 'python');

const open = (path: string): string => `new FileInputStream(${path});`;
const TEXT = '  static class Text { static Text valueOf(String s) { return new Text(s); } }';

describe('#1890 Java: a second value that can still be `..` or the raw text', () => {
  it.each<[string, string, string?]>([
    ['part of a split in a local', `String d = m.split("/")[1];\n${open('"/data/" + d + "/" + n')}`],
    ['part of a split', open('"/data/" + m.split("/")[1] + "/" + n')],
    ['default of a property', open('"/data/" + props.getProperty(m, m) + "/" + n')],
    ['default of a property in a local', `String d = props.getProperty("k", m);\n${open('"/data/" + d + "/" + n')}`],
    ['`valueOf` of a class of the file', open('"/data/" + Text.valueOf(m).toString() + "/" + n'), TEXT],
    ['`valueOf` of a class that is named as a text', open('"/data/" + Text.valueOf(m).toString() + "/" + n')],
    ['`valueOf` of a class with a package', open('"/data/" + org.acme.Text.valueOf(m) + "/" + n')],
    ['listed characters with a dot', open('"/data/" + n + "/" + m.replaceAll("[^a-z.]", "")')],
    ['a dot put in', open('"/data/" + n + "/" + m.replaceAll("[^a-z]", ".")')],
    ['a range that has the separator in it', open('"/data/" + n + "/x" + m.replaceAll("[^.-9]", "")')],
    ['last part, also with a directory below it', open('"/data/" + n + "/" + new File(m).getName() + "/x.txt"')],
    ['last part in a local', `String k = FilenameUtils.getName(m);\n${open('"/data/" + n + "/" + k')}`],
    ['last part behind a value that can end with a separator', open('"/data/" + n + FilenameUtils.getName(m)')],
    ['last part with only a dot beside it, and more below', open('"/data/" + n + "/." + FilenameUtils.getName(m) + "/x"')],
    ['last part, then a dot and the checked value', open('"/data/" + FilenameUtils.getName(m) + "." + n')],
    ['the same with `File`', open('"/data/" + new File(m).getName() + "." + n')],
    ['the same with `Path`', open('"/data/" + Paths.get(m).getFileName() + "." + n')],
    ['the same in a format', open('String.format("/data/%s.%s", FilenameUtils.getName(m), n)')],
    ['the checked value, then a dot and the last part', open('"/data/" + n + "." + FilenameUtils.getName(m)')],
    ['the checked value, then a dot and a part of a split', open('"/data/" + n + "." + m.split("/")[1]')],
    ['last part in a format', open('String.format("/data/%s/%s", n, FilenameUtils.getName(m))')],
    ['last part in a format, text beside the other value', open('String.format("/data/x_%s/%s", n, FilenameUtils.getName(m))')],
    ['last part as an argument', open('new File(new File("/data", n), FilenameUtils.getName(m))')],
    ['name without its extension', open('"/data/" + n + "/" + FilenameUtils.getBaseName(m)')],
    ['name with its package', open('"/data/" + n + "/" + org.apache.commons.io.FilenameUtils.getName(m)')],
    ['text beside a raw value', open('"/data/" + n + "_" + m')],
    ['text beside the last part, a raw value further on', open('"/data/" + n + "_" + FilenameUtils.getName(m) + m')],
  ])('is reported: %s', async (_name, body, members) => {
    expect(await java(body, members)).toBe(true);
  });

  it.each<[string, string]>([
    ['last part behind a text', open('"/data/" + n + "/f_" + FilenameUtils.getName(m)')],
    ['last part before a text', open('"/data/" + n + "/" + FilenameUtils.getName(m) + ".pdf"')],
    ['last part with its package, before a text', open('"/data/" + n + "/" + org.apache.commons.io.FilenameUtils.getName(m) + ".pdf"')],
    ['last part behind a character', open(`"/data/" + n + '-' + new File(m).getName()`)],
    ['last part in a local behind a text', `String k = new File(m).getName();\nString o = n + "_" + k;\n${open('"/data/" + o')}`],
    ['last part in a format with text beside it', open('String.format("/data/%s/%s.pdf", n, FilenameUtils.getName(m))')],
    ['last part, checked as well', `String k = FilenameUtils.getName(m);\nif (k.contains("..")) { return; }\n${open('"/data/" + n + "/" + k')}`],
    ['extension with its package', open('"/data/" + n + "." + org.apache.commons.io.FilenameUtils.getExtension(m)')],
    ['extension behind a dot', open('"/data/" + n + "." + FilenameUtils.getExtension(m)')],
    ['last part behind a dot and a text', open('"/data/" + n + "/.x" + FilenameUtils.getName(m)')],
    ['listed characters with a dot, before a text', open('"/data/" + n + "/" + m.replaceAll("[^\\\\w.-]", "_") + ".txt"')],
    ['listed characters without a dot', open('"/data/" + n + "/" + m.replaceAll("[^\\\\w-]", "_")')],
    ['constant of an enum of the file', open('"/data/" + n + "/" + Kind.valueOf(m)')],
    ['constant of an enum from elsewhere', open('"/data/" + n + "/" + ReportKind.valueOf(m).name()')],
    ['property without a default', open('"/data/" + n + "/" + props.getProperty(m)')],
    ['property with a fixed default in a local', `String d = props.getProperty(m, "x");\n${open('"/data/" + n + "/" + d')}`],
    ['property with a fixed default', open('"/data/" + n + "/" + props.getProperty(m, "x")')],
  ])('stays quiet: %s', async (_name, body) => {
    expect(await java(body)).toBe(false);
  });
});

describe('#1890 Python: a check with a generator', () => {
  const RUN = "os.system('ls ' + n + m)";
  const unless = (check: string): string => `if not ${check}:\n    return 'bad'\n${RUN}`;
  it.each<[string, string, string?]>([
    ['equal to one of a fixed list', unless('any(m == a for a in ALLOWED)')],
    ['equal to one of a fixed list, the other way round', unless("any(a == m for a in ('a', 'b'))")],
    ['every character is a letter or a digit', unless('all(c.isalnum() for c in m)')],
    ['every character, with a default', unless('all(c.isalnum() for c in m)'), "request.args.get('m', '')"],
    ['every character, from the form', unless('all(c.isalnum() for c in m)'), "request.form['m']"],
    ['every character is listed', unless("all(c in ('a', 'b') for c in m)")],
    ['every character is a digit or listed', unless('all(c.isdigit() or c in ALLOWED for c in m)')],
    ['every character, with some more', unless("all(c.isalnum() or c == '-' or c in ('_', '.') for c in m)")],
    ['no character is another one', unless("not any(not c.isalnum() and c != '_' for c in m)")],
    ['every character matches a class', unless("all(re.fullmatch(r'[a-z0-9_-]', c) for c in m)")],
  ])('stays quiet: %s', async (_name, body, read) => {
    expect(await python(body, read)).toBe(false);
  });

  it.each<[string, string, string?]>([
    ['equal to one of a list from the request', unless("any(m == a for a in request.args.getlist('a'))")],
    ['not equal to one of them', unless('any(m != a for a in ALLOWED)')],
    ['starts with one of them', unless('any(m.startswith(a) for a in ALLOWED)')],
    ['only some of them are compared', unless('any(m == a for a in ALLOWED if a)')],
    ['another value is compared', unless('any(n == a for a in ALLOWED)')],
    ['some character is a letter', unless('any(c.isalnum() for c in m)')],
    ['a character is not one of two', unless("all(c != ';' for c in m)")],
    ['only some characters are tested', unless('all(c.isalnum() for c in m if c != "$")')],
    ['only the first ones are tested', unless('all(c.isalnum() for c in m[:3])')],
    ['characters are letters or anything', unless('all(c.isalnum() or c for c in m)')],
    ['a character for the shell counts as well', unless("all(c.isalnum() or c == ';' for c in m)")],
    ['a space counts as well', unless("all(c.isalnum() or c == ' ' for c in m)")],
    ['a line break counts as well', unless("all(c.isalnum() or c == '\\n' for c in m)")],
    ['a character for the shell is listed', unless("all(c in ('a', ';') for c in m)")],
    ['a character for the shell is listed in the file', unless('all(c in META for c in m)')],
    ['the list of the file is assigned twice', unless('all(c in MOVED for c in m)')],
    ['the list comes from elsewhere', unless('all(c in SHARED for c in m)')],
    ['a character for the shell is let through', unless("not any(not c.isalnum() and c != ';' for c in m)")],
    ['a character for the shell is in the class', unless("all(re.fullmatch(r'[a-z;]', c) for c in m)")],
    ['the keys of a parsed body are tested', "if not all(k.isalnum() for k in m):\n    return 'bad'\nos.system('ls ' + n + m['x'])", 'request.get_json()'],
    ['a value of a parsed body is tested', "if not all(k.isalnum() for k in m):\n    return 'bad'\nos.system('ls ' + n + m['x'])", "request.json['m']"],
  ])('is reported: %s', async (_name, body, read) => {
    expect(await python(body, read)).toBe(true);
  });

  // `'..' in n` checks the first value, so only `m` can be the one reported.
  it.each([
    ['a dot counts as well', "if not all(c.isalnum() or c == '.' for c in m):\n    return 'bad'\nopen('/data/' + n + '/' + m + '/x')", true],
    ['a listed dot', "if not all(c in ('a', '.') for c in m):\n    return 'bad'\nopen('/data/' + n + '/' + m)", true],
    ['a dot in the class', "if not all(re.fullmatch(r'[a-z.]', c) for c in m):\n    return 'bad'\nopen('/data/' + n + '/' + m)", true],
    ['letters only', "if not all(c.isalnum() for c in m):\n    return 'bad'\nopen('/data/' + n + '/' + m)", false],
    ['listed letters', "if not all(c in ('a', 'b') for c in m):\n    return 'bad'\nopen('/data/' + n + '/' + m)", false],
    ['a class without a dot', "if not all(re.fullmatch(r'[a-z]', c) for c in m):\n    return 'bad'\nopen('/data/' + n + '/' + m)", false],
  ])('%s, in a path: %s', async (_name, body, open) => {
    expect(await python(`if '..' in n:\n    return 'bad'\n${body}`)).toBe(open);
  });
});
