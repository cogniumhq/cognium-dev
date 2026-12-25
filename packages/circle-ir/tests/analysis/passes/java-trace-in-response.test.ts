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

  it('ends where the trace is saved, hashed or replaced', async () => {
    const T = 'ExceptionUtils.getStackTrace(e)';
    const get = '@GetMapping("/x")';
    expect(await lines(`String id = store.save(${T});\n      return failed(id);`)).toEqual([]);
    expect(await lines(`String h = DigestUtils.sha256Hex(${T});\n      return failed(h);`)).toEqual([]);
    expect(await lines(`return failed(store.save(${T}));`)).toEqual([]);
    expect(await lines(`Entry entry = audit.record(${T});\n      return failed(entry.getId());`)).toEqual([]);
    expect(await lines(`Entry entry = new Entry(${T});\n      return failed(entry.getId());`)).toEqual([]);
    expect(await lines(`log.error(${T}); return failed();`)).toEqual([]);
    expect(await lines(`error = ${T};\n      log.error(error);\n      error = "failed";`, get, 'return failed(error);')).toEqual([]);
    expect(await lines(`// return failed(${T});\n      return failed();`)).toEqual([]);
  });

  it('keeps following a trace that is part of the text', async () => {
    const T = 'ExceptionUtils.getStackTrace(e)';
    expect(await lines(`String m = "Failed; see: " + ${T};\n      return failed(m);`)).toEqual([7]);
    expect(await lines(`log.error("x"); return failed(${T});`)).toEqual([7]);
    expect(await lines(`return new JsonResponse<>(Status.ERROR, e.getMessage(),\n          ${T}).build();`)).toEqual([7]);
    expect(await lines(`error += ${T};`, '@GetMapping("/x")', 'return failed(error);')).toEqual([7]);
    expect(await lines(`return ResponseEntity.status(500).body(${T}.trim());`)).toEqual([7]);
  });
});
