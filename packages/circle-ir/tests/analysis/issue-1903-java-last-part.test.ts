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
    // who uses the path is not seen here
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
  }

  it('reports a part cut off after the last slash: Windows reads `\\` as well', async () => {
    expect(await reports('new FileInputStream("/data/" + m.substring(m.lastIndexOf(\'/\') + 1));')).toBe(true);
  });
});
