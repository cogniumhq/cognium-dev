/**
 * require-entry-path: handlers whose registration the classifier does not see.
 *
 * - Java: the mapping is an annotation of the project, made of Spring's.
 * - Go: the handler takes more than the response writer and the request.
 *
 * Each scan has a classified entry point in another file, so the gate's "no
 * entry point at all" guard cannot hide a drop.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyzeProject, initAnalyzer } from '../../src/analyzer.js';
import type { SupportedLanguage } from '../../src/core/parser.js';

const MAIN = 'public class App {\n  public static void main(String[] args) { System.out.println("up"); }\n}\n';
const GO_MAIN = 'package main\n\nimport "net/http"\n\nfunc index(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }\n';

async function sinks(files: Array<[string, string]>, language: SupportedLanguage): Promise<string[]> {
  const result = await analyzeProject(files.map(([filePath, code]) => ({ filePath, code, language })));
  return result.files.flatMap(f => (f.analysis.taint.flows ?? []).map(x => `${f.file}:${x.sink_type}:${x.sink_line}`));
}

beforeAll(async () => {
  await initAnalyzer();
});

describe('require-entry-path: Java handlers with an annotation of the project', () => {
  const controller = (type: string, method: string, param: string) => `import org.springframework.jdbc.core.JdbcTemplate;
${type}
public class Cars {
  private final JdbcTemplate jdbcTemplate;
  ${method}
  public Object find(${param}) {
    return jdbcTemplate.queryForList("select * from cars where id=" + id);
  }
}
`;
  const API_GET = `import org.springframework.web.bind.annotation.*;
@Target(ElementType.METHOD)
@RequestMapping(
    method = {RequestMethod.GET})
public @interface ApiGet {
  String value();
}
`;

  it('keeps the flow of a method the framework fills a parameter of', async () => {
    expect(await sinks([['App.java', MAIN], ['Cars.java', controller('@Api', '@ApiGet("/cars")', '@RequestParam String id')]], 'java'))
      .toContain('Cars.java:sql_injection:7');
  });

  it('keeps the flow under a mapping annotation of the project, also one made of another', async () => {
    const files: Array<[string, string]> = [
      ['App.java', MAIN], ['ApiGet.java', API_GET],
      ['ListGet.java', '@ApiGet("/list")\npublic @interface ListGet {\n}\n'],
    ];
    expect(await sinks([...files, ['Cars.java', controller('', '@ApiGet("/cars")', 'String id')]], 'java')).toContain('Cars.java:sql_injection:7');
    expect(await sinks([...files, ['Cars.java', controller('', '@ListGet', 'String id')]], 'java')).toContain('Cars.java:sql_injection:7');
  });

  it('keeps the flow in a class with a controller annotation of the project', async () => {
    const api = '@RestController\n@RequestMapping\npublic @interface Api {\n}\n';
    expect(await sinks([['App.java', MAIN], ['Api.java', api], ['Cars.java', controller('@Api', '', 'String id')]], 'java'))
      .toContain('Cars.java:sql_injection:7');
  });

  it('still drops a method whose annotation says nothing about the web', async () => {
    const audited = 'import org.springframework.web.bind.annotation.RequestMapping;\n@Retention(RUNTIME)\npublic @interface Audited {\n  Class<?> like() default RequestMapping.class;\n}\n';
    const flows = await sinks([['App.java', MAIN], ['Audited.java', audited], ['Cars.java', controller('', '@Audited', 'String id')]], 'java');
    expect(flows.filter(f => f.includes('sql_injection'))).toEqual([]);
  });

  it('does not read an annotation above another declaration of the file as one of the annotation', async () => {
    const both = '@RestController\nclass Home {\n  int x;\n}\n@interface Audited {\n}\n';
    const flows = await sinks([['App.java', MAIN], ['Audited.java', both], ['Cars.java', controller('@Audited', '', 'String id')]], 'java');
    expect(flows.filter(f => f.includes('sql_injection'))).toEqual([]);
  });
});

describe('require-entry-path: Go handlers with more parameters', () => {
  const handler = (params: string) => `package web

import (
	"database/sql"
	"net/http"
)

var db *sql.DB

func find(${params}) {
	id := r.FormValue("id")
	db.Query("SELECT name FROM users WHERE id = " + id)
}
`;

  it.each([
    'w http.ResponseWriter, r *http.Request, _ httprouter.Params',
    'w http.ResponseWriter, r *http.Request, d *data',
    'ctx context.Context, w http.ResponseWriter, r *http.Request',
  ])('keeps the flow in func(%s)', async params => {
    expect(await sinks([['main.go', GO_MAIN], ['web/find.go', handler(params)]], 'go')).toContain('web/find.go:sql_injection:12');
  });

  it('still drops a function that takes the request alone and is never called', async () => {
    expect(await sinks([['main.go', GO_MAIN], ['web/find.go', handler('r *http.Request, name string')]], 'go')).toEqual([]);
  });
});
