/**
 * cognium-dev#1993 — the cross-file phase had a default wall-clock limit, so
 * the same scan could return fewer findings on a busy machine.
 */
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { analyzeProject, initAnalyzer, type AnalyzerOptions } from '../../src/analyzer.js';

/** `N` controllers, each handing a request parameter to its own DAO. */
const N = 6;
const FILES = Array.from({ length: N }, (_, i) => [
  {
    filePath: `src/C${i}.java`, language: 'java' as const,
    code: [
      'import javax.servlet.http.*;',
      `public class C${i} extends HttpServlet {`,
      `  private D${i} dao = new D${i}();`,
      '  public void doGet(HttpServletRequest req, HttpServletResponse res) throws Exception {',
      '    String id = req.getParameter("id");',
      `    dao.find${i}(id);`,
      '  }',
      '}',
    ].join('\n'),
  },
  {
    filePath: `src/D${i}.java`, language: 'java' as const,
    code: [
      'import java.sql.*;',
      `public class D${i} {`,
      '  private Statement st;',
      `  public void find${i}(String id) throws Exception {`,
      `    st.executeQuery("SELECT * FROM t WHERE id = '" + id + "'");`,
      '  }',
      '}',
    ].join('\n'),
  },
]).flat();

const scan = (options: AnalyzerOptions = {}) => analyzeProject(FILES, options);
const answer = (r: Awaited<ReturnType<typeof scan>>) => ({ paths: r.taint_paths, findings: r.findings });

/** Every reading of the clock is `ms` later than the one before. */
function slowClock(ms: number): void {
  let now = 0;
  vi.spyOn(Date, 'now').mockImplementation(() => (now += ms));
}

describe('#1993 the cross-file phase gives the same answer on a busy machine', () => {
  beforeAll(async () => { await initAnalyzer(); });
  afterEach(() => { vi.restoreAllMocks(); });

  it('has no time limit unless the caller sets one', async () => {
    const idle = await scan();
    expect(new Set(idle.taint_paths.map(p => p.source.file)).size).toBe(N);
    slowClock(600_000);
    const busy = await scan();
    expect(busy.cross_file_budget_exceeded).toBeUndefined();
    expect(answer(busy)).toEqual(answer(idle));
  });

  it('still stops at a time limit the caller sets', async () => {
    slowClock(600_000);
    const r = await scan({ crossFileBudgetMs: 300_000 });
    expect(r.cross_file_budget_exceeded).toBe(true);
    expect(r.taint_paths.length).toBeLessThan(N);
  });

  it('crossFileWorkBudget cuts at the same place whatever the clock says', async () => {
    const full = await scan();
    // The first walk reaches half of the files.
    const idle = await scan({ crossFileWorkBudget: N });
    expect(idle.cross_file_budget_exceeded).toBe(true);
    expect(idle.taint_paths.length).toBeGreaterThan(0);
    expect(idle.taint_paths.length).toBeLessThan(full.taint_paths.length);
    slowClock(600_000);
    expect(answer(await scan({ crossFileWorkBudget: N }))).toEqual(answer(idle));
  });

  it('a work budget the project fits in changes nothing', async () => {
    const r = await scan({ crossFileWorkBudget: 8 * FILES.length });
    expect(r.cross_file_budget_exceeded).toBeUndefined();
    expect(answer(r)).toEqual(answer(await scan()));
  });
});
