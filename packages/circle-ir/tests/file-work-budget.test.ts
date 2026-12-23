/**
 * cognium-dev#1328 — a deterministic per-file work budget. `fileTimeoutMs`
 * is wall-clock, so where it cuts a file depends on host load;
 * `fileWorkBudget` counts work, so the same input is cut at the same place
 * on every run.
 */
import { describe, it, expect, beforeAll, vi } from 'vitest';
import { initAnalyzer, analyze, analyzeProject, AnalysisWorkBudgetError } from '../src/analyzer.js';
import * as publicApi from '../src/index.js';

const JAVA = `
package app;
public class A {
  public void run(javax.servlet.http.HttpServletRequest req, java.sql.Statement st) throws Exception {
    String id = req.getParameter("id");
    st.executeQuery("SELECT * FROM t WHERE id = " + id);
  }
}
`;

const BIG_BASH = Array.from({ length: 2000 }, (_, i) => `v${i}=$(echo "$x${i}" | grep foo)`).join('\n');

const strip = (x: unknown) =>
  JSON.stringify(x, (k, v) => (k === 'timestamp' || k === 'analyzed_at' || k === 'elapsed_ms' ? undefined : v));

async function budgetError(code: string, file: string, lang: 'java' | 'bash', budget: number): Promise<AnalysisWorkBudgetError | undefined> {
  try {
    await analyze(code, file, lang, { fileWorkBudget: budget });
  } catch (e) {
    if (e instanceof AnalysisWorkBudgetError) return e;
    throw e;
  }
  return undefined;
}

describe('fileWorkBudget', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('is exported from the public entry', () => {
    expect(publicApi.AnalysisWorkBudgetError).toBe(AnalysisWorkBudgetError);
  });

  it('leaves the output unchanged when unset, 0, or large enough', async () => {
    const a = await analyze(JAVA, 'A.java', 'java');
    const b = await analyze(JAVA, 'A.java', 'java', { fileWorkBudget: 0 });
    const c = await analyze(JAVA, 'A.java', 'java', { fileWorkBudget: 1e12 });
    expect(strip(b)).toBe(strip(a));
    expect(strip(c)).toBe(strip(a));
    expect(a.taint.flows.length).toBeGreaterThan(0);
  });

  it('stops a file once the charged work passes the budget', async () => {
    const err = await budgetError(BIG_BASH, 'big.sh', 'bash', 1000);
    expect(err).toBeInstanceOf(AnalysisWorkBudgetError);
    expect(err!.file).toBe('big.sh');
    expect(err!.budget).toBe(1000);
    expect(err!.work).toBeGreaterThan(1000);
    // The parse alone charges more than 1000 units for this file.
    expect(err!.phase).toBe('parse');
  });

  it('cuts at the same phase with the same work on every run, whatever the clock says', async () => {
    // Find a budget that stops the file inside the pass pipeline, then show
    // that the cut does not move when the clock is slowed down.
    const first = await budgetError(JAVA, 'A.java', 'java', 1);
    expect(first).toBeDefined();
    const perPhase = first!.work;
    const budget = perPhase * 20;
    const runs: string[] = [];
    for (let i = 0; i < 3; i++) {
      const e = await budgetError(JAVA, 'A.java', 'java', budget);
      runs.push(`${e?.phase}:${e?.work}`);
    }
    let t = 0;
    const spy = vi.spyOn(Date, 'now').mockImplementation(() => (t += 50_000));
    try {
      const e = await budgetError(JAVA, 'A.java', 'java', budget);
      runs.push(`${e?.phase}:${e?.work}`);
    } finally {
      spy.mockRestore();
    }
    expect(new Set(runs).size).toBe(1);
    expect(runs[0]).not.toBe('undefined:undefined');
  });

  it('gives identical analyzeProject output across runs, and lists the skipped file', async () => {
    const files = [
      { code: JAVA, filePath: 'app/A.java', language: 'java' as const },
      { code: BIG_BASH, filePath: 'big.sh', language: 'bash' as const },
    ];
    // Enough for the small Java file, not for the large script.
    const small = (await budgetError(JAVA, 'A.java', 'java', 1))!.work;
    const options = { fileWorkBudget: small * 200 };
    const a = await analyzeProject(files, options);
    const b = await analyzeProject(files, options);
    expect(strip(b)).toBe(strip(a));
    expect(a.files.map(f => f.file)).toEqual(['app/A.java']);
    expect(a.work_budget_files).toHaveLength(1);
    expect(a.work_budget_files![0]).toMatchObject({ file: 'big.sh', budget: small * 200 });
    expect(a.timed_out_files).toBeUndefined();
    expect(a.failed_files).toBeUndefined();
  });
});
