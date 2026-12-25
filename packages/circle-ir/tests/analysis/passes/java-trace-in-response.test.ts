import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../../src/analyzer.js';

describe('info-disclosure-stacktrace: Java stack trace text in a response', () => {
  beforeAll(async () => { await initAnalyzer(); });

  const lines = async (inCatch: string, annotation = '@GetMapping("/x")', after = 'return ok();'): Promise<number[]> => {
    const code = `class A {\n  ${annotation}\n  Object handle(Model model) {\n    String error = "";\n    Object result = null;\n    try { work(); } catch (Exception e) {\n      ${inCatch}\n    }\n    ${after}\n  }\n}\n`;
    const { findings } = await analyze(code, 'src/A.java', 'java');
    return (findings ?? []).filter((f) => f.rule_id === 'info-disclosure-stacktrace').map((f) => f.line);
  };

  it('reports it in a return, in the model, and through a variable', async () => {
    expect(await lines('return failed(ExceptionUtils.getStackTrace(e));')).toEqual([7]);
    expect(await lines('return failed(Throwables.getStackTraceAsString(e));', '@POST')).toEqual([7]);
    expect(await lines('model.addAttribute("trace", ExceptionUtils.getStackTrace(e));')).toEqual([7]);
    expect(await lines('error = ExceptionUtils.getStackTrace(e);', '@GetMapping("/x")', 'return failed(error);')).toEqual([7]);
    expect(await lines('String t = ExceptionUtils.getStackTrace(e);\n      result = failed().output(t).build();', '@GetMapping("/x")', 'return result;')).toEqual([7]);
  });

  it('leaves a logged trace and a method that is no web handler alone', async () => {
    expect(await lines('log.error(ExceptionUtils.getStackTrace(e));')).toEqual([]);
    expect(await lines('String t = ExceptionUtils.getStackTrace(e);\n      log.error(t);')).toEqual([]);
    expect(await lines('String t = ExceptionUtils.getStackTrace(e);\n      log.error(t);', '@GetMapping("/x")', 'return failed("t error");')).toEqual([]);
    expect(await lines('return failed(ExceptionUtils.getStackTrace(e));', '@Override')).toEqual([]);
  });
});
