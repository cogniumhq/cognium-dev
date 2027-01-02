/**
 * #2131: `String.format(Locale, format, args)` and its relatives: the format is
 * the second argument.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

async function analysed(statement: string) {
  return analyze(`import javax.servlet.http.*;
import java.util.*;
public class A extends HttpServlet {
  static final String FMT = "x %s";
  Locale locale;
  public void doGet(HttpServletRequest q, HttpServletResponse r) throws Exception {
    String n = q.getParameter("n");
    Locale chosen = q.getLocale();
    String userLocale = "x %s " + n;
    ${statement}
  }
}
`, 'src/main/java/A.java', 'java');
}

async function formatsIn(expression: string): Promise<boolean[]> {
  const found: boolean[] = [];
  for (const use of ['Object s = @;', 'keep(@);', 'String s = @; keep(s);']) {
    const ir = await analysed(use.replace('@', () => expression));
    found.push((ir.taint.flows ?? []).some(f => f.sink_type === 'format_string'));
  }
  return found;
}

describe('#2131 Java: a format after a Locale', () => {
  beforeAll(async () => { await initAnalyzer(); });

  it.each([
    'String.format(Locale.ROOT, "x %s", n)',
    'String.format(java.util.Locale.US, "x %s", n)',
    'String.format(Locale.getDefault(), "x " + "%s", n)',
    'String.format(Locale.forLanguageTag("de"), "x %s", n)',
    'String.format(new Locale("de"), "x %s", n)',
    'String.format((Locale) null, "x %s", n)',
    'String.format(null, "x %s", n)',
    'String.format(locale, "x %s", n)',
    'String.format(this.locale, "x %s", n)',
    'String.format(chosen, "x %s", n)',
    'String.format(q.getLocale(), "x %s", n)',
    'String.format(Locale.US, FMT, n)',
    'System.out.printf(Locale.US, "x %s", n)',
    'r.getWriter().format(locale, "x %s", n)',
  ])('is fixed in %s', async expression => {
    expect(await formatsIn(expression)).toEqual([false, false, false]);
  });

  it.each([
    'String.format(Locale.US, n)',
    'String.format(Locale.US, n, 1)',
    'String.format(locale, "x " + n, 1)',
    'String.format(chosen, n, 1)',
    'System.out.printf(Locale.US, n)',
    'String.format(n)',
    'String.format(n, "x")',
    'String.format(userLocale, "x")',
    'System.out.printf(n, FMT)',
  ])('comes from the request in %s', async expression => {
    expect(await formatsIn(expression)).toEqual([true, true, true]);
  });

  it('keeps the page sink of a writer', async () => {
    const ir = await analysed('r.getWriter().printf(Locale.US, "<b>%s</b>", n);');
    expect((ir.taint.flows ?? []).map(f => f.sink_type)).toEqual(['xss']);
  });

  it('leaves a request format of a page writer to the page sink', async () => {
    const types = async (statement: string) => ((await analysed(statement)).taint.flows ?? []).map(f => f.sink_type);
    expect(await types('r.getWriter().format(Locale.US, n, 1);')).toEqual(['xss']);
    expect(await types('String bar = org.apache.commons.lang.StringEscapeUtils.escapeHtml(n);\n    r.getWriter().format(Locale.US, bar, 1);')).toEqual([]);
  });

  it('names the argument that is the format', async () => {
    const positions = async (statement: string) => (await analysed(statement)).taint.sinks
      .filter(s => s.type === 'format_string').map(s => s.argPositions);
    expect(await positions('String.format(Locale.US, n, 1);')).toEqual([[1]]);
    expect(await positions('String.format(n, 1);')).toEqual([[0]]);
    expect(await positions('java.text.MessageFormat.format(n, Locale.US);')).toEqual([[0]]);
  });
});
