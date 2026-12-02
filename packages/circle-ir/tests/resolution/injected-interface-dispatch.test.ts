/**
 * A call on an injected receiver of an interface type dispatches to the one
 * project class that implements it. Test sources are not on the production
 * classpath, so a class under a test directory is never that class. An
 * interface `default` method is the target when the implementation does not
 * override it.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyzeProject } from '../../src/analyzer.js';

type JavaFile = { filePath: string; language: 'java'; code: string };
const java = (filePath: string, lines: string[]): JavaFile => ({ filePath, language: 'java', code: lines.join('\n') });

const controller = java('src/main/java/demo/ItemController.java', [
  'package demo;',
  '',
  'import java.util.List;',
  'import org.springframework.web.bind.annotation.*;',
  '',
  '@RestController',
  'public class ItemController {',
  '  private final ItemStore store;',
  '',
  '  public ItemController(ItemStore store) {',
  '    this.store = store;',
  '  }',
  '',
  '  @GetMapping("/items")',
  '  public List<?> items(@RequestParam String q) {',
  '    return store.find(q);',
  '  }',
  '}',
]);

const store = (body: string[] = ['  List<?> find(String q);']): JavaFile => java('src/main/java/demo/ItemStore.java', [
  'package demo;',
  '',
  'import java.util.List;',
  '',
  'public interface ItemStore {',
  ...body,
  '}',
]);

/** An implementation whose `find` concatenates the value into SQL. */
const sqlStore = (filePath: string, className: string): JavaFile => java(filePath, [
  'package demo;',
  '',
  'import java.util.List;',
  'import javax.persistence.EntityManager;',
  '',
  `public class ${className} implements ItemStore {`,
  '  private EntityManager em;',
  '',
  '  public List<?> find(String q) {',
  '    return em.createNativeQuery("SELECT * FROM items WHERE name = \'" + q + "\'").getResultList();',
  '  }',
  '}',
]);

type Project = Awaited<ReturnType<typeof analyzeProject>>;
const sqlPaths = (r: Project): string[] =>
  (r.taint_paths ?? [])
    .filter(p => p.sink.type === 'sql_injection' && p.source.file !== p.sink.file)
    .map(p => `${p.source.line}->${p.sink.file}:${p.sink.line}`);

beforeAll(async () => { await initAnalyzer(); });

describe('injected interface dispatch', () => {
  it('negative: the only implementation is a test class', async () => {
    const fake = sqlStore('src/test/java/demo/FakeItemStore.java', 'FakeItemStore');
    expect(sqlPaths(await analyzeProject([controller, store(), fake]))).toEqual([]);
  });

  it('a production implementation beside a test one is the target', async () => {
    const real = sqlStore('src/main/java/demo/JpaItemStore.java', 'JpaItemStore');
    const fake = sqlStore('src/test/java/demo/FakeItemStore.java', 'FakeItemStore');
    for (const files of [[controller, store(), real, fake], [controller, store(), fake, real]]) {
      expect(sqlPaths(await analyzeProject(files))).toEqual(['15->src/main/java/demo/JpaItemStore.java:10']);
    }
  });

  it('an interface default method the implementation inherits is the target', async () => {
    const withDefault = store([
      '  java.sql.Connection connection() throws Exception;',
      '',
      '  default List<?> find(String q) throws Exception {',
      '    java.sql.Statement st = connection().createStatement();',
      '    st.executeQuery("SELECT * FROM items WHERE name = \'" + q + "\'");',
      '    return List.of();',
      '  }',
    ]);
    const impl = java('src/main/java/demo/JdbcItemStore.java', [
      'package demo;',
      '',
      'import java.sql.Connection;',
      '',
      'public class JdbcItemStore implements ItemStore {',
      '  private Connection connection;',
      '',
      '  public Connection connection() {',
      '    return connection;',
      '  }',
      '}',
    ]);
    expect(sqlPaths(await analyzeProject([controller, withDefault, impl]))).toEqual(['15->src/main/java/demo/ItemStore.java:10']);
  });

  it('negative: the implementation overrides the default method with a parameterised query', async () => {
    const withDefault = store([
      '  javax.persistence.EntityManager em();',
      '  java.sql.Connection connection() throws Exception;',
      '',
      '  default List<?> find(String q) throws Exception {',
      '    java.sql.Statement st = connection().createStatement();',
      '    st.executeQuery("SELECT * FROM items WHERE name = \'" + q + "\'");',
      '    return List.of();',
      '  }',
    ]);
    const impl = java('src/main/java/demo/JpaItemStore.java', [
      'package demo;',
      '',
      'import java.util.List;',
      'import javax.persistence.EntityManager;',
      '',
      'public class JpaItemStore implements ItemStore {',
      '  private EntityManager em;',
      '',
      '  public EntityManager em() {',
      '    return em;',
      '  }',
      '',
      '  public java.sql.Connection connection() {',
      '    return null;',
      '  }',
      '',
      '  public List<?> find(String q) {',
      '    return em.createNativeQuery("SELECT * FROM items WHERE name = ?1").setParameter(1, q).getResultList();',
      '  }',
      '}',
    ]);
    expect(sqlPaths(await analyzeProject([controller, withDefault, impl]))).toEqual([]);
  });
});
