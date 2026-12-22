/**
 * Java: an annotated request parameter Spring binds to a numeric, boolean,
 * enum, UUID or date type carries no text into another file.
 *
 * Spring converts `@RequestParam int n` before the method runs, and a value it
 * cannot convert fails the request. `finder.byName(String.valueOf(n))` then hands
 * the repository a number, not attacker text. The single-file analysis
 * already leaves such a parameter alone; the cross-file flow now does too. A
 * `String` parameter, or a DTO bound from the body, still reaches the query.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyzeProject } from '../../src/analyzer.js';

const controller = (param: string, call: string, extraImports: string[] = []) => ({
  filePath: 'src/main/java/demo/LookupController.java',
  language: 'java' as const,
  code: [
    'package demo;',
    '',
    'import java.util.List;',
    ...extraImports,
    'import org.springframework.web.bind.annotation.*;',
    '',
    '@RestController',
    'public class LookupController {',
    '  private final ItemFinder finder;',
    '',
    '  public LookupController(ItemFinder finder) {',
    '    this.finder = finder;',
    '  }',
    '',
    '  @GetMapping("/lookup")',
    `  public List<?> lookup(${param}) {`,
    `    return ${call};`,
    '  }',
    '}',
  ].join('\n'),
});

const repository = {
  filePath: 'src/main/java/demo/ItemFinder.java',
  language: 'java' as const,
  code: [
    'package demo;',
    '',
    'import java.util.List;',
    'import javax.persistence.EntityManager;',
    'import org.springframework.stereotype.Repository;',
    '',
    '@Repository',
    'public class ItemFinder {',
    '  private EntityManager em;',
    '',
    '  public List<?> byName(String q) {',
    '    String sql = "SELECT * FROM items WHERE name = \'" + q + "\'";',
    '    return em.createNativeQuery(sql).getResultList();',
    '  }',
    '}',
  ].join('\n'),
};

type Project = Awaited<ReturnType<typeof analyzeProject>>;
const sqlPaths = (r: Project) =>
  (r.taint_paths ?? [])
    .filter(p => p.sink.type === 'sql_injection' && p.source.file !== p.sink.file)
    .map(p => `${p.source.line}->${p.sink.line}`);

beforeAll(async () => { await initAnalyzer(); });

describe('Java: typed annotated parameters across files', () => {
  it('a String parameter still reaches the query in the repository', async () => {
    const r = await analyzeProject([controller('@RequestParam String q', 'finder.byName(q)'), repository]);
    expect(sqlPaths(r)).toEqual(['15->13']);
  });

  it('negative: numeric and boolean parameters, primitive and boxed', async () => {
    for (const param of [
      '@RequestParam int n', '@RequestParam long n', '@RequestParam Integer n', '@RequestParam Long n',
      '@RequestParam double n', '@RequestParam boolean n', '@PathVariable("id") int n', '@RequestParam(name = "n", required = false) Integer n',
    ]) {
      const r = await analyzeProject([controller(param, 'finder.byName(String.valueOf(n))'), repository]);
      expect(sqlPaths(r), param).toEqual([]);
    }
  });

  it('negative: UUID, date and time parameters', async () => {
    for (const [param, imp] of [
      ['@RequestParam UUID n', 'import java.util.UUID;'],
      ['@RequestParam LocalDate n', 'import java.time.LocalDate;'],
      ['@RequestParam java.time.Instant n', ''],
    ] as const) {
      const r = await analyzeProject([controller(param, 'finder.byName(n.toString())', imp ? [imp] : []), repository]);
      expect(sqlPaths(r), param).toEqual([]);
    }
  });

  it('negative: an enum parameter of a project enum', async () => {
    const status = {
      filePath: 'src/main/java/demo/Status.java',
      language: 'java' as const,
      code: 'package demo;\n\npublic enum Status { OPEN, CLOSED }\n',
    };
    const r = await analyzeProject([controller('@RequestParam Status n', 'finder.byName(n.name())'), repository, status]);
    expect(sqlPaths(r)).toEqual([]);
  });

  it('a request body DTO still reaches the query', async () => {
    const dto = {
      filePath: 'src/main/java/demo/Filter.java',
      language: 'java' as const,
      code: 'package demo;\n\npublic class Filter {\n  public String name;\n}\n',
    };
    const r = await analyzeProject([controller('@RequestBody Filter f', 'finder.byName(f.name)'), repository, dto]);
    expect(sqlPaths(r)).toEqual(['15->13']);
  });
});
