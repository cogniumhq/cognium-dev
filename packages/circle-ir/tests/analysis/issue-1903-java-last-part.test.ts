/**
 * cognium-dev #1903: a file opened by the last part of a name is not a path
 * traversal. The part has no separator; it can be `..`, but `/data/..` is a
 * directory and opening it fails. Calls that delete, list, move or walk do harm
 * there, and a second, raw value in the path counts as before.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

const LAST_PARTS = {
  'FilenameUtils.getName': 'FilenameUtils.getName(m)',
  'File.getName': 'new File(m).getName()',
  'Paths.get().getFileName': 'Paths.get(m).getFileName().toString()',
  'Path.of().getFileName': 'Path.of(m).getFileName().toString()',
};

async function reports(body: string): Promise<boolean> {
  const code = [
    'import java.io.*;',
    'import java.net.URLDecoder;',
    'import java.nio.file.*;',
    'import javax.servlet.http.*;',
    'import org.apache.commons.io.FilenameUtils;',
    'public class Download extends HttpServlet {',
    '  private File kept;',
    '  private static File last;',
    '  protected void doGet(HttpServletRequest req, HttpServletResponse res) throws Exception {',
    '    String m = req.getParameter("m");',
    '    String n = req.getParameter("n");',
    ...body.split('\n').map(line => `    ${line}`),
    '  }',
    '}',
    '',
  ].join('\n');
  const result = await analyze(code, 'Download.java', 'java');
  return (result.taint.flows ?? []).some(f => f.sink_type === 'path_traversal');
}

/** The statement with the part written in place, and through a local. */
const bothWays = (statement: string, part: string): string[] =>
  [statement.replaceAll('PART', part), `String v = ${part};\n${statement.replaceAll('PART', 'v')}`];

describe('#1903: Java, a file opened by the last part of a name', () => {
  beforeAll(async () => { await initAnalyzer(); });

  const QUIET = [
    'new FileInputStream(new File("/data", PART));',
    'new FileInputStream("/data/" + PART);',
    'new FileInputStream("/data/" + PART + ".txt");',
    'new FileInputStream(String.format("/data/%s", PART));',
    'new FileOutputStream("/data/" + PART);',
    'Files.readAllBytes(Paths.get("/data", PART));',
    'Files.newInputStream(Paths.get("/data").resolve(PART));',
    'Path p = Paths.get("/data", PART);\nFiles.readAllBytes(p);',
    'File f = new File("/data", PART);\nif (f.exists()) return;\nnew FileOutputStream(f);',
    'new File("/data/" + PART + ".txt").delete();',
    'File f = new File("/data", PART).getCanonicalFile();\nif (!f.getPath().startsWith("/data/")) return;\nnew FileInputStream(f);',
    'File f = new File("/data", PART).getCanonicalFile();\nif (!f.getPath().startsWith(new File("/data").getCanonicalPath())) return;\nnew FileInputStream(f);',
    'new FileInputStream(new File("/data", PART).getCanonicalFile());',
    'File f = new File("/data", PART).getCanonicalFile();\nif (!f.getPath().startsWith("/data/")) return;\nf.delete();',
    'new FileInputStream(new File(System.getProperty("java.io.tmpdir"), PART));',
    'File f = new File("/data", PART);\nFiles.copy(f.toPath(), res.getOutputStream());',
    'File f = new File("/data", PART);\nif (!f.exists()) { res.sendError(404, f.getPath()); return; }\nnew FileInputStream(f);',
    // checked first
    'File f = new File("/data", PART);\nif (f.isFile()) f.delete();',
    'Path p = Paths.get("/data", PART);\nif (!Files.isRegularFile(p)) return;\nFiles.delete(p);',
    'String w = PART;\nif (w.equals("..")) return;\nnew File("/data", w).delete();',
    'String w = PART;\nif (Objects.equals(w, "..")) return;\nnew File("/data", w).delete();',
    'String w = PART;\nif (w.equals("..")) return;\nString t = w;\nnew File("/data", t).delete();',
    'String w = PART;\nif (w.equals("..")) return;\nnew File("/data", w.toLowerCase()).delete();',
    'String w = PART;\nif (w.equals("..")) return;\nnew File(String.join("/", "/data", w)).delete();',
    'String w = PART;\nif (w.equals("..")) return;\nnew File("/data/".concat(w)).delete();',
    'String w = PART;\nString v = w.equals("..") ? "x" : w;\nnew File("/data", v).delete();',
    'String w = PART;\nif (n != null) { if (w.equals("..")) return; } else { if ("..".equals(w)) return; }\nnew File("/data", w).delete();',
    'String w = PART;\nString v = w + ".pdf";\nnew File("/data", v).delete();',
    'String w = PART;\nnew File("/data", String.format("%s.pdf", w)).delete();',
    // an allow-list holds for what is left after a trim, too
    'String w = PART;\nif (w.equals("..")) return;\nif (!w.matches("[a-z]+")) return;\nnew File("/data", w.trim()).delete();',
    'String w = PART;\nswitch (w) { case "..": return; default: new File("/data", w).delete(); }',
    'String w = PART;\nif ("..".equals(w) || w.isEmpty()) return;\nnew File("/data", w).delete();',
    'String w = PART;\nif (!w.matches("\\\\w+\\\\.pdf")) return;\nnew File("/data", w).delete();',
  ];
  const REPORTED = [
    // another, raw value in the path
    'new FileInputStream("/data/" + PART + "/" + n);',
    'new FileInputStream("/data/" + PART + "." + n);',
    'new FileInputStream("/data/" + n + "/" + PART);',
    'new FileInputStream(new File(n, PART));',
    'new FileInputStream(String.format("/data/%s/%s", PART, n));',
    'new FileInputStream("/data/" + PART); new FileInputStream("/data/" + n);',
    'String w = PART;\nif (n != null) w = n;\nnew FileInputStream("/data/" + w);',
    // the raw value, or the part decoded once more
    'String w = PART;\nnew FileInputStream("/data/" + m);',
    'new FileInputStream("/data/" + URLDecoder.decode(PART, "UTF-8"));',
    // `..` does harm
    'new File("/data/" + PART).delete();',
    'Files.delete(Paths.get("/data", PART));',
    'Path p = Paths.get("/data", PART);\nFiles.readAllBytes(p);\nFiles.delete(p);',
    'new File("/data", PART).listFiles();',
    'new File("/data", PART).getCanonicalFile().delete();',
    'Files.walk(Paths.get("/data", PART));',
    'Files.move(Paths.get("/data", PART), Paths.get("/tmp/x"));',
    'new FileInputStream(new File(new File("/data", PART), "a.txt"));',
    'new ProcessBuilder("rm", "-r", ".").directory(new File("/data", PART)).start();',
    'String d = "/data/" + PART;\nd += "/a.txt";\nnew FileInputStream(d);',
    'File f = new File("/data", PART);\nif (f.isDirectory()) f.delete();',
    // `"x..".substring(1)`: the text made from the name is not the one that was compared
    ...['w.trim()', 'w.substring(1)', 'w.replace("x", "")', 'w + "."', 'w.split(",")[0]', '"." + w', 'w + w', 'w.concat(".")',
      'String.join("", w, ".")', 'String.format(".%s", w)', '(" " + w).strip()', 'new StringBuilder(w).append(".").toString()',
      'FilenameUtils.getBaseName(w)', '(w + ".pdf").replace(".pdf", "")',
    ].map(x => `String w = PART;\nif (w.equals("..")) return;\nnew File("/data", ${x}).delete();`),
    'String w = PART;\nif (w.equals("..")) return;\nw += ".";\nnew File("/data", w).delete();',
    'String w = PART;\nif (w.equals("..")) return;\nString p = "/data/" + w;\nnew File(p.trim()).delete();',
    'String w = PART;\nif (w.equals("..")) return;\nString p = "/data/x" + w;\nnew File(p.substring(0, 6) + p.substring(7)).delete();',
    'String w = PART;\nif (w.equals("..")) return;\nStringBuilder b = new StringBuilder(w);\nb.deleteCharAt(0);\nnew File("/data", b.toString()).delete();',
    'String w = PART;\nString v = w.equals("..") ? "x" : w;\nnew File("/data", v.trim()).delete();',
    'String w = PART;\nif (n != null) { if (w.equals("..")) return; }\nnew File("/data", w).delete();',
    'String w = PART;\nswitch (w) { case "..": case "a.txt": new File("/data", w).delete(); }',
    // the comparison does not keep `..` out
    'String w = PART;\nif (!w.equals("..")) { log(w); }\nnew File("/data", w).delete();',
    'String w = PART;\nif (w.equals("..") && n == null) return;\nnew File("/data", w).delete();',
    'String w = PART;\nif (w.equals("..")) { new File("/data", w).delete(); }',
    'String w = PART;\nif (w.equalsIgnoreCase("..")) { new File("/data", w).listFiles(); }',
    'String w = PART;\nif (w.matches("\\\\.+")) { new File("/data", w).delete(); }',
  ];
  // Who uses the path is not seen here. A local made with the JDK's own call is taken for a file name.
  const PASSED_ON = [
    'this.kept = new File("/data", PART);',
    'wipe(new File("/data", PART));',
  ];

  for (const [name, part] of Object.entries(LAST_PARTS)) {
    it.each(QUIET)(`${name}, quiet: %s`, async statement => {
      for (const body of bothWays(statement, part)) expect(await reports(body), body).toBe(false);
    });
    it.each(REPORTED)(`${name}, reported: %s`, async statement => {
      for (const body of bothWays(statement, part)) expect(await reports(body), body).toBe(true);
    });
    it.each(PASSED_ON)(`${name}, passed on: %s`, async statement => {
      const [inPlace, throughLocal] = bothWays(statement, part);
      expect(await reports(inPlace!), inPlace).toBe(true);
      expect(await reports(throughLocal!), throughLocal).toBe(name === 'FilenameUtils.getName');
    });
  }

  it.each([
    'last = new File("/data", FilenameUtils.getName(m));',
    'File[] all = { new File("/data", FilenameUtils.getName(m)) };\nwipe(all);',
    'Files.deleteIfExists(Paths.get("/data", Paths.get(m).getFileName().toString()));',
    'Files.walkFileTree(Paths.get("/data", new File(m).getName()), new SimpleFileVisitor<Path>() {});',
    'Paths.get("/data", new File(m).getName()).toFile().delete();',
    'wipe("/data/" + new File(m).getName());',
    'req.getSession().setAttribute("f", "/data/" + new File(m).getName());',
  ])('reported: %s', async body => {
    expect(await reports(body)).toBe(true);
  });

  it('reports a part cut off after the last slash: Windows reads `\\` as well', async () => {
    expect(await reports('new FileInputStream("/data/" + m.substring(m.lastIndexOf(\'/\') + 1));')).toBe(true);
  });

  // The raw name is in the path only on a way on which it is not null.
  it.each([
    ['n != null', 'v', 'n', false],
    ['n == null', 'n', 'v', false],
    ['n != null', 'n', 'v', true],
    ['n == null', 'v', 'n', true],
    ['m == null', 'n', 'v', true],
    ['n == null || m.isEmpty()', 'n', 'v', true],
    ['n != null && m.isEmpty()', 'v', 'n', true],
  ])('if (%s) %s, else %s — reported: %s', async (cond, yes, no, want) => {
    const body = `String v = FilenameUtils.getName(m);\nString t;\nif (${cond}) { t = ${yes}; } else { t = ${no}; }\nnew FileInputStream("/data/" + t);`;
    expect(await reports(body), body).toBe(want);
  });
});
