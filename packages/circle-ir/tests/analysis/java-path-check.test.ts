/** A path checked by a helper before use (java-path-check.ts). */
import { describe, it, expect } from 'vitest';
import { analyze, analyzeProject } from '../../src/analyzer.js';

const PASSES = '    if (p.normalize().startsWith(root)) {\n      return;\n    }\n    throw new SecurityException("outside: " + p);';
const REJECTS = '    if (!p.toAbsolutePath().normalize().startsWith(root.normalize())) throw new SecurityException("outside");';
const helper = (body: string, params = 'Path root, Path p'): string =>
  `  public static void checkInside(${params}) {\n${body}\n  }`;
const USE = [
  '    Path target = root.resolve(entry.getName());',
  '    checkInside(root, target);',
  '    Files.copy(zip, target);',
].join('\n');
const unzip = (use: string): string =>
  `  public void unzip(ZipInputStream zip, Path root) throws Exception {\n    ZipEntry entry = zip.getNextEntry();\n${use}\n  }`;
const imports = 'import java.nio.file.*;\nimport java.util.zip.*;\n';
const cls = (name: string, body: string, extra = '', pkg = 'app'): string => `package ${pkg};\n${imports}${extra}public class ${name} {\n${body}\n}\n`;

async function own(body: string, use = USE): Promise<string[]> {
  const code = cls('Zips', `${unzip(use)}\n${helper(body)}`);
  const r = await analyze(code, 'Zips.java', 'java');
  const lines = code.split('\n');
  return (r.taint.flows ?? []).filter(f => f.sink_type === 'path_traversal' && !f.sanitized).map(f => lines[f.sink_line - 1].trim());
}

describe('Java path check helper in the same file', () => {
  it.each([['pass and return, else throw', PASSES], ['reject by throwing', REJECTS]])('credits a helper that does: %s', async (_n, body) => {
    expect(await own(body)).toEqual([]);
  });
  it.each([
    ['only logs', '    if (!p.normalize().startsWith(root)) System.out.println("outside");'],
    ['compares without normalizing', '    if (p.startsWith(root)) return;\n    throw new SecurityException("outside");'],
    ['accepts more than the directory', '    if (p.normalize().startsWith(root) || relaxed) return;\n    throw new SecurityException("outside");'],
    ['returns before the test', '    if (relaxed) return;\n    if (!p.normalize().startsWith(root)) throw new SecurityException("outside");'],
    ['tests only under a condition', '    if (strict) {\n      if (!p.normalize().startsWith(root)) throw new SecurityException("outside");\n    }'],
    ['swallows its own exception', '    try {\n      if (!p.normalize().startsWith(root)) throw new SecurityException("outside");\n    } catch (Exception e) { }'],
  ])('does not credit a helper that %s', async (_n, body) => {
    expect((await own(body)).length).toBeGreaterThan(0);
  });
  it.each([
    ['the use before the check', USE.split('\n').filter((_, i) => i !== 1).concat('    checkInside(root, target);').join('\n')],
    ['a check of another path', USE.replace('checkInside(root, target)', 'checkInside(root, other)')],
    ['a check against another directory', USE.replace('checkInside(root, target)', 'checkInside(temp, target)')],
    ['a check in one branch', USE.replace('checkInside(root, target);', 'if (strict) {\n      checkInside(root, target);\n    }').replace('Path target = root', 'Path target = zip == null ? null : root')],
    ['a check under a condition without braces', USE.replace('    checkInside', '    if (strict)\n      checkInside')],
    ['a check in a braced branch', USE.replace('checkInside(root, target);', 'if (strict) {\n      checkInside(root, target);\n    }')],
    ['a check in an else', USE.replace('checkInside(root, target);', 'if (lax) {\n      count++;\n    } else {\n      checkInside(root, target);\n    }')],
    ['a check in a loop', USE.replace('checkInside(root, target);', 'while (more()) {\n      checkInside(root, target);\n    }')],
    ['a check in a lambda', USE.replace('checkInside(root, target);', 'Runnable check = () -> {\n      checkInside(root, target);\n    };')],
    ['a check whose exception is caught', USE.replace('checkInside(root, target);', 'try {\n      checkInside(root, target);\n    } catch (SecurityException e) {\n      log.warn("outside");\n    }')],
    ['a path from outside a try that swallows', '    Path target = root;\n    try {\n      target = root.resolve(entry.getName());\n      checkInside(root, target);\n    } catch (IllegalStateException e) {\n      log();\n    }\n    Files.copy(zip, target);'],
    ['a path from outside a loop that is left early', '    Path target = root;\n    for (int i = 0; i < 2; i++) {\n      target = root.resolve(entry.getName());\n      if (strict) break;\n      checkInside(root, target);\n    }\n    Files.copy(zip, target);'],
    ['a path built again after the check', USE.replace('    Files.copy', '    target = root.resolve(entry.getName());\n    Files.copy')],
    ['another path beside it', `${USE}\n    Files.move(root.resolve(entry.getName()), target);`],
  ])('reports %s', async (_n, use) => {
    expect((await own(PASSES, use)).length).toBeGreaterThan(0);
  });
});

describe('Java path check helper in another file', () => {
  const guard = (body: string): { filePath: string; code: string; language: 'java' } =>
    ({ filePath: 'src/PathGuard.java', code: cls('PathGuard', helper(body), '', 'app.util'), language: 'java' });
  async function project(body: string, extra: string, call: string): Promise<string[]> {
    const code = cls('Zips', unzip(USE.replace('checkInside', call)), extra);
    const r = await analyzeProject([{ filePath: 'src/Zips.java', code, language: 'java' }, guard(body)]);
    const zips = r.files.find(f => f.file === 'src/Zips.java')!;
    return (zips.analysis.taint.flows ?? []).filter(f => f.sink_type === 'path_traversal').map(f => code.split('\n')[f.sink_line - 1].trim());
  }
  it.each([
    ['import app.util.PathGuard;\n', 'PathGuard.checkInside'],
    ['import static app.util.PathGuard.checkInside;\n', 'checkInside'],
    ['', 'app.util.PathGuard.checkInside'],
  ])('credits it through %s', async (extra, call) => {
    expect(await project(PASSES, extra, call)).toEqual([]);
  });
  it('does not credit a class of that name from another package', async () => {
    expect((await project(PASSES, 'import lib.PathGuard;\n', 'PathGuard.checkInside')).length).toBeGreaterThan(0);
  });
  it('does not credit a helper that only logs', async () => {
    expect((await project('    System.out.println(p.normalize().startsWith(root));', 'import app.util.PathGuard;\n', 'PathGuard.checkInside')).length).toBeGreaterThan(0);
  });
});
