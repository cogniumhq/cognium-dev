/**
 * cognium-dev #1659 — false positives on mature OSS oracle slices.
 *
 * Three independent precision bugs:
 *   1. JS `setImmediate` / `setTimeout` / `setInterval` are CWE-94 sinks
 *      only for a string first argument. A function literal, a declared
 *      function, or an identifier the file invokes as a function is a
 *      callback (`setImmediate(done, err)`).
 *   2. `spring4shell` must consult a pom.xml / Gradle file when one is
 *      available and stay silent on a Spring version already fixed for
 *      CVE-2022-22965.
 *   3. A primitive or boxed-numeric `@PathVariable` / `@RequestParam`
 *      cannot carry XSS markup. Identical (rule, file, line) findings
 *      collapse to one.
 *
 * Each suppression has a true-positive lock one shape away.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze, analyzeProject } from '../../src/analyzer.js';
import { generateFindings } from '../../src/analysis/findings.js';

beforeAll(async () => {
  await initAnalyzer();
});

const codeInj = (r: Awaited<ReturnType<typeof analyze>>) =>
  (r.taint.flows ?? []).filter(f => f.sink_type === 'code_injection');

const xssFlows = (r: Awaited<ReturnType<typeof analyze>>) =>
  (r.taint.flows ?? []).filter(f => f.sink_type === 'xss');

const s4s = (r: Awaited<ReturnType<typeof analyze>>) =>
  (r.findings ?? []).filter(f => f.rule_id === 'spring4shell');

describe('#1659 JS timer callbacks are not code injection', () => {
  it('does not fire on setImmediate of an invoked continuation identifier', async () => {
    const code = `
function dispatch(req, res, done) {
  function next(err) {
    if (err) return setImmediate(done, err);
    done();
  }
  if (++req.sync > 100) return setImmediate(next, req.url);
  next();
}
`;
    const r = await analyze(code, 'dispatch.js', 'javascript');
    expect((r.taint.sinks ?? []).filter(s => s.method === 'setImmediate')).toEqual([]);
    expect(codeInj(r)).toEqual([]);
    const findings = generateFindings(r.taint.sources, r.taint.sinks, r.dfg, 'dispatch.js', code, 'javascript', r.taint.sanitizers, r.types, r.taint.flows);
    expect(findings.filter(f => f.type === 'code_injection')).toEqual([]);
  });

  it('does not fire on setTimeout / setInterval of a called callback identifier', async () => {
    const timeout = `
function later(cb, req) {
  cb();
  setTimeout(cb, 0);
}
`;
    const interval = `
function poll(handler) {
  handler();
  setInterval(handler, 50);
}
`;
    const t = await analyze(timeout, 'later.js', 'javascript');
    const i = await analyze(interval, 'poll.js', 'javascript');
    expect((t.taint.sinks ?? []).filter(s => s.method === 'setTimeout' && s.type === 'code_injection')).toEqual([]);
    expect((i.taint.sinks ?? []).filter(s => s.method === 'setInterval' && s.type === 'code_injection')).toEqual([]);
  });

  it('STILL fires when a tainted string reaches setTimeout', async () => {
    const code = `
function handle(req) {
  const userStr = req.query.code;
  setTimeout(userStr, 0);
}
`;
    const r = await analyze(code, 'eval-timeout.js', 'javascript');
    expect((r.taint.sinks ?? []).some(s => s.method === 'setTimeout' && s.type === 'code_injection')).toBe(true);
    expect(codeInj(r).length).toBeGreaterThanOrEqual(1);
  });

  it('STILL fires when the tainted name only appears inside a longer call or as a property call', async () => {
    // `encode(` is not a call of `code`; `obj.next()` is not a call of the local `next`.
    const substring = `
function handle(req, res) {
  const code = req.query.code;
  res.send(encode(req.query.name));
  setTimeout(code, 0);
}
`;
    const property = `
function handle(req, res, obj) {
  const next = req.query.code;
  obj.next();
  setTimeout(next, 0);
}
`;
    for (const [code, file] of [[substring, 'substring.js'], [property, 'property.js']] as const) {
      const r = await analyze(code, file, 'javascript');
      expect((r.taint.sinks ?? []).some(s => s.method === 'setTimeout' && s.type === 'code_injection')).toBe(true);
      expect(codeInj(r).length).toBeGreaterThanOrEqual(1);
    }
  });

  it('STILL fires for an unresolved identifier that may hold a string', async () => {
    const code = `function schedule(userCode) { setTimeout(userCode, 0); }`;
    const r = await analyze(code, 'unresolved.js', 'javascript');
    const findings = generateFindings(r.taint.sources, r.taint.sinks, r.dfg, 'unresolved.js', code, 'javascript', r.taint.sanitizers, r.types, r.taint.flows);
    expect(findings.some(f => f.type === 'code_injection')).toBe(true);
  });
});

const pojoController = `
package demo;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.PostMapping;
@Controller
public class AccountController {
  @PostMapping("/accounts")
  public String create(AccountForm form) { return "ok"; }
}
`;

const bootPom = (version: string) =>
  `<project><parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId><version>${version}</version></parent><properties><java.version>17</java.version></properties></project>`;

describe('#1659 spring4shell checks a declared Spring version', () => {
  it('does not fire when pom.xml pins Spring Boot 4.1.0', async () => {
    const r = await analyze(pojoController, 'AccountController.java', 'java', {
      resources: new Map([['pom.xml', bootPom('4.1.0')]]),
    });
    expect(s4s(r)).toEqual([]);
  });

  it('does not fire when dependencyContext carries a fixed Boot pom', async () => {
    const r = await analyze(pojoController, 'AccountController.java', 'java', {
      dependencyContext: { java: { pomXml: bootPom('3.3.1') } },
    });
    expect(s4s(r)).toEqual([]);
  });

  it('does not fire when build.gradle.kts pins Spring Boot 3', async () => {
    const r = await analyze(pojoController, 'AccountController.java', 'java', {
      resources: new Map([['build.gradle.kts', 'plugins { id("org.springframework.boot") version "3.3.1" }']]),
    });
    expect(s4s(r)).toEqual([]);
  });

  it('STILL fires on Spring Boot 2.5.6 (Framework < 5.3.18)', async () => {
    const r = await analyze(pojoController, 'AccountController.java', 'java', {
      resources: new Map([['pom.xml', bootPom('2.5.6')]]),
    });
    expect(s4s(r).length).toBeGreaterThan(0);
  });

  it('STILL fires when no build file is available', async () => {
    const r = await analyze(pojoController, 'AccountController.java', 'java');
    expect(s4s(r).length).toBeGreaterThan(0);
  });

  const withImport = (name: string) => pojoController.replace(/^import /m, `import ${name};\nimport `);

  it('does not fire on a controller that uses jakarta.servlet (Framework 6 or later)', async () => {
    const r = await analyze(withImport('jakarta.servlet.http.HttpServletRequest'), 'AccountController.java', 'java');
    expect(s4s(r)).toEqual([]);
  });

  it('STILL fires on javax.servlet, and on jakarta.servlet beside a manifest with a vulnerable version', async () => {
    const javax = await analyze(withImport('javax.servlet.http.HttpServletRequest'), 'AccountController.java', 'java');
    expect(s4s(javax).length).toBeGreaterThan(0);
    const pinned = await analyze(withImport('jakarta.servlet.http.HttpServletRequest'), 'AccountController.java', 'java', {
      resources: new Map([['pom.xml', bootPom('2.5.6')]]),
    });
    expect(s4s(pinned).length).toBeGreaterThan(0);
  });

  it.each([
    ['jakarta.servlet.Filter', undefined, 0],
    ['javax.servlet.Filter', undefined, 1],
    ['jakarta.servlet.Filter', 'javax.servlet.Filter', 1],
  ])('analyzeProject takes the servlet API of the project: %s, %s', async (first, second, count) => {
    const other = (name: string, i: number) => ({
      filePath: `F${i}.java`, language: 'java' as const,
      code: `import org.springframework.stereotype.Component;\nimport ${name};\n@Component class F${i} { }\n`,
    });
    const r = await analyzeProject([
      { filePath: 'AccountController.java', code: pojoController, language: 'java' },
      ...[first, second].filter((n): n is string => n !== undefined).map(other),
    ]);
    expect(r.files.flatMap(f => (f.analysis.findings ?? []).filter(x => x.rule_id === 'spring4shell'))).toHaveLength(count);
  });

  it('analyzeProject drops spring4shell on a fixed Boot pom', async () => {
    const r = await analyzeProject(
      [{ filePath: 'AccountController.java', code: pojoController, language: 'java' }],
      { resources: new Map([['pom.xml', bootPom('4.1.0')]]) },
    );
    expect(r.files.flatMap(f => (f.analysis.findings ?? []).filter(x => x.rule_id === 'spring4shell'))).toEqual([]);
  });
});

describe('#1659 numeric @PathVariable / @RequestParam cannot start XSS', () => {
  it('does not treat Integer / int path and query params as XSS sources', async () => {
    const code = `
package demo;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
@Controller
public class RecordController {
  @ModelAttribute("record")
  public Record load(@PathVariable(name = "recordId", required = false) Integer recordId) {
    return recordId == null ? new Record() : repo.find(recordId);
  }

  @GetMapping("/records")
  public String list(@RequestParam(defaultValue = "1") int page, Model model) {
    model.addAttribute("currentPage", page);
    return "records/list";
  }

  @GetMapping("/records/{recordId}")
  public String show(@PathVariable("recordId") int recordId, Model model) {
    model.addAttribute("recordId", recordId);
    return "records/show";
  }
}
`;
    const r = await analyze(code, 'RecordController.java', 'java');
    expect(r.taint.sources.filter(s => s.type === 'http_path' || s.type === 'http_param')).toEqual([]);
    expect(xssFlows(r)).toEqual([]);
    const findings = generateFindings(r.taint.sources, r.taint.sinks, r.dfg, 'RecordController.java', code, 'java', r.taint.sanitizers, r.types, r.taint.flows);
    expect(findings.filter(f => f.type === 'xss')).toEqual([]);
  });

  it('STILL fires XSS when a String @PathVariable is written into HTML', async () => {
    const code = `
package demo;
import org.springframework.web.bind.annotation.*;
@RestController
public class EchoController {
  @GetMapping("/e/{slot}")
  public String echo(@PathVariable String slot) {
    return "<b>" + slot + "</b>";
  }
}
`;
    const r = await analyze(code, 'EchoController.java', 'java');
    expect(xssFlows(r).length).toBeGreaterThanOrEqual(1);
    const findings = generateFindings(r.taint.sources, r.taint.sinks, r.dfg, 'EchoController.java', code, 'java', r.taint.sanitizers, r.types, r.taint.flows);
    expect(findings.some(f => f.type === 'xss')).toBe(true);
  });

  it('STILL fires XSS when a String @RequestParam is written into HTML', async () => {
    const code = `
package demo;
import org.springframework.web.bind.annotation.*;
@RestController
public class SearchController {
  @GetMapping("/q")
  public String search(@RequestParam String q) {
    return "<p>" + q + "</p>";
  }
}
`;
    const r = await analyze(code, 'SearchController.java', 'java');
    expect(xssFlows(r).length).toBeGreaterThanOrEqual(1);
  });
});

describe('#1659 identical (rule, file, line) findings are deduplicated', () => {
  it('keeps one spring4shell finding when two POJO params share a line', async () => {
    const code = `
package demo;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.PostMapping;
@Controller
public class PairController {
  @PostMapping("/pair")
  public String save(LeftForm left, RightForm right) { return "ok"; }
}
`;
    const r = await analyze(code, 'PairController.java', 'java');
    const hits = s4s(r);
    expect(hits.length).toBe(1);
    expect(hits[0]?.line).toBeGreaterThan(0);
  });

  it('generateFindings keeps one xss finding per (rule, file, line)', async () => {
    const code = `
package demo;
import org.springframework.web.bind.annotation.*;
@RestController
public class TwinController {
  @GetMapping("/t")
  public String twin(@RequestParam String q) {
    return "<i>" + q + "</i>";
  }
}
`;
    const r = await analyze(code, 'TwinController.java', 'java');
    const findings = generateFindings(r.taint.sources, r.taint.sinks, r.dfg, 'TwinController.java', code, 'java', r.taint.sanitizers, r.types, r.taint.flows);
    const xss = findings.filter(f => f.type === 'xss');
    const keys = xss.map(f => `${f.type}:${f.sink.file}:${f.line}`);
    expect(new Set(keys).size).toBe(keys.length);
  });
});
