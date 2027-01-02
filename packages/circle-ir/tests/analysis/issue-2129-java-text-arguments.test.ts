/**
 * #2129: a request value that goes into the call of a helper inside a JDK text
 * call (`run(String.format("ls %s", n))`) is followed into the helper.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';
import { javaTextArgumentCode } from '../../src/analysis/java-text-arguments.js';

const program = (argument: string): string => `import javax.servlet.http.*;
import java.text.MessageFormat;
import java.util.*;
public class A extends HttpServlet {
  public void doGet(HttpServletRequest q, HttpServletResponse r) throws Exception {
    String n = q.getParameter("n");
    run(${argument});
  }
  private void run(String cmd) throws Exception {
    Runtime.getRuntime().exec(cmd);
  }
  private String deco(String x) { return check(x); }
}
`;

async function commandsOf(argument: string): Promise<string[]> {
  const ir = await analyze(program(argument), 'src/main/java/A.java', 'java');
  return (ir.taint.flows ?? []).filter(f => f.sink_type === 'command_injection').map(f => `${f.source_type} ${f.source_line} -> ${f.sink_line}`);
}

/** The names left in the code of an argument. */
const namesIn = (argument: string): string[] | null => {
  const code = javaTextArgumentCode(argument);
  return code === null ? null : [...new Set(code.match(/(?<![\w.])[a-z]\w*(?!\w|\s*\()/g) ?? [])].filter(n => n !== 'new');
};

describe('#2129 Java: a value inside a JDK text call, handed to a helper', () => {
  beforeAll(async () => { await initAnalyzer(); });

  it.each([
    'String.format("ls %s", n)',
    'String.format(Locale.ROOT, "ls %s", n)',
    'String.format("ls %d %s", 1, n.trim())',
    'String.valueOf(n)',
    'String.join(" ", "ls", n)',
    '"ls %s".formatted(n)',
    '"ls ".concat(n)',
    'Objects.requireNonNull(n)',
    'Objects.toString(n, "")',
    'MessageFormat.format("ls {0}", n)',
    'new StringBuilder("ls ").append(n).toString()',
    '"ls " + String.valueOf(n)',
  ])('follows %s', async argument => {
    expect(await commandsOf(argument)).toEqual(['http_param 6 -> 10']);
  });

  it.each([
    'String.format("ls %s", "n")',
    'String.format("ls %d", n)',
    '"ls %05d%n".formatted(n)',
    'String.valueOf(n.length())',
    'String.format("ls %s", deco(n))',
    'String.format("ls %s", Integer.parseInt(n))',
    'String.format("ls %s", CODES.get(n))',
    'deco(n)',
  ])('leaves out %s', async argument => {
    expect(await commandsOf(argument)).toEqual([]);
  });

  it('reads through the calls of the JDK and no others', () => {
    expect(namesIn('String.format(pattern, a, b.trim(), clean(c), d.size(), e.name())')).toEqual(['pattern', 'a', 'b']);
    expect(namesIn('String.valueOf((a + b).length())')).toEqual(['a', 'b']);
    expect(namesIn('new StringBuilder(a).append(find(b, String.valueOf(c))).toString()')).toEqual(['a']);
    expect(namesIn('String.format("%s (%s", a, \')\')')).toEqual(['a']);
    expect(namesIn('String.format("%1$-5s", a)')).toEqual(['a']);
    expect(namesIn('String.format("%1$5.2f%%", a)')).toBeNull();
    expect(namesIn('MyString.format("%s", a)')).toBeNull();
    expect(namesIn('a + b')).toBeNull();
    expect(namesIn('String.valueOf(a')).toBeNull();
  });

  it('adds no escape for a call that leaves the file', async () => {
    const code = `public class A {
  public void doGet(javax.servlet.http.HttpServletRequest q) {
    String n = q.getParameter("n");
    audit.keep(String.format("got %s", n));
  }
}
`;
    const ir = await analyze(code, 'src/main/java/A.java', 'java');
    expect(ir.taint.flows ?? []).toEqual([]);
  });

  it('reads a long argument in little time', () => {
    for (const text of [
      `String.valueOf(${'a.b('.repeat(20000)}${')'.repeat(20000)})`,
      `String.valueOf(a)${' + "x"'.repeat(30000)}`,
      `String.valueOf("${' '.repeat(100000)}").formatted(a)`,
      `String.format("${'%'.repeat(100000)}", a)`,
      `${'"'.repeat(50000)}.formatted(a)`,
    ]) {
      const start = performance.now();
      javaTextArgumentCode(text);
      expect(performance.now() - start, text.slice(0, 30)).toBeLessThan(1000);
    }
  });
});
