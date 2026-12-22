/**
 * Thymeleaf: unescaped output (`th:utext`, `[(...)]`) of request data a
 * handler puts in the model, directly or through a saved entity.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer } from '../../../src/analyzer.js';
import { analyzeTemplates, viewNameOf } from '../../../src/analysis/cross-service/thymeleaf.js';
import { crossService, lines, projectFiles, runProject } from './helpers.js';

beforeAll(async () => {
  await initAnalyzer();
});

describe('Thymeleaf', () => {
  it('a @RequestParam in the model, written with th:utext or [(...)]; th:text, [[...]], escapeXml and constants stay clean', async () => {
    const p = await runProject({
      'src/main/java/web/SearchController.java': lines(
        'package web;',
        '@Controller',
        'public class SearchController {',
        '  @GetMapping("/search")',
        '  public String search(@RequestParam String q, Model model) {',
        '    model.addAttribute("q", q);',
        '    model.addAttribute("title", "Search");',
        '    return "search";',
        '  }',
        '  @GetMapping("/about")',
        '  public ModelAndView about(@RequestParam("who") String who) {',
        '    ModelAndView mav = new ModelAndView("about");',
        '    mav.addObject("who", who);',
        '    return mav;',
        '  }',
        '}',
      ),
      'src/main/resources/templates/search.html': lines(
        '<html xmlns:th="http://www.thymeleaf.org"><body>',
        '<p th:utext="${q}">q</p>',
        '<p th:text="${q}">q</p>',
        '<h1 th:utext="${title}">t</h1>',
        '<p>[[${q}]]</p>',
        '<p th:utext="${#strings.escapeXml(q)}">q</p>',
        '</body></html>',
      ),
      'src/main/resources/templates/about.html': lines(
        '<html xmlns:th="http://www.thymeleaf.org"><body>',
        '<span>[(${who})]</span>',
        '</body></html>',
      ),
    });
    expect(crossService(p)).toEqual([
      'src/main/java/web/SearchController.java:11 -> src/main/resources/templates/about.html:2',
      'src/main/java/web/SearchController.java:5 -> src/main/resources/templates/search.html:2',
    ]);
  });

  it('names a template by its path under templates/', () => {
    expect(viewNameOf('/x/src/main/resources/templates/products/list.html')).toBe('products/list');
    expect(viewNameOf('/x/static/index.html')).toBeNull();
  });

  it('binds fragment parameters and th:each names', () => {
    const origin = { file: 'C.java', line: 3, code: 'c', type: 'http_param' as const, hops: [] };
    const value = { fields: new Map([['body', { whole: origin }]]) };
    const hits = analyzeTemplates([
      { file: '/t/templates/page.html', code: lines(
        '<div th:each="n, s : ${notes}">',
        '  <div th:replace="~{parts :: note(${n})}"></div>',
        '  <i th:utext="${n.title}"></i>',
        '</div>',
      ) },
      { file: '/t/templates/parts.html', code: lines(
        '<div th:fragment="note(item)">',
        '  <p th:utext="${item.body}"></p>',
        '  <p th:text="${item.body}"></p>',
        '</div>',
      ) },
    ], [{ view: 'page', attrs: new Map([['notes', { value, file: 'C.java', line: 9, code: 'model.addAttribute', method: 'list' }]]) }]);
    expect(hits.map(h => `${h.file}:${h.line}`)).toEqual(['/t/templates/parts.html:2']);
    expect(hits[0].steps.map(s => s.line)).toEqual([9, 2]);
  });

  // A saved, form-bound Note whose body a list page writes with th:utext. The list
  // model reaches the unescaped write through the view, the view's includes, or both.
  const NOTE = lines(
    'package notes;',
    '@Entity',
    'public class Note {',
    '  @Id private Long id;',
    '  private String title;',
    '  private String body;',
    '  public String getTitle() { return title; }',
    '  public void setTitle(String title) { this.title = title; }',
    '  public String getBody() { return body; }',
    '  public void setBody(String body) { this.body = body; }',
    '}',
  );
  const REPO = lines('package notes;', 'public interface NoteRepository extends JpaRepository<Note, Long> {', '}');
  const controller = (param: string, viaService: boolean): string => lines(
    'package notes;',
    '@Controller',
    'public class NoteController {',
    viaService ? '  private final NoteService service;' : '  private final NoteRepository repository;',
    viaService ? '  public NoteController(NoteService service) { this.service = service; }' : '  public NoteController(NoteRepository repository) { this.repository = repository; }',
    '  @GetMapping("/notes")',
    '  public String list(Model model) {',
    viaService ? '    model.addAttribute("notes", service.findAll());' : '    model.addAttribute("notes", repository.findAll());',
    '    return "notes/list";',
    '  }',
    '  @PostMapping("/notes")',
    `  public String add(${param}, BindingResult result) {`,
    viaService ? '    service.add(note);' : '    repository.save(note);',
    '    return "redirect:/notes";',
    '  }',
    '}',
  );
  const SERVICE = lines(
    'package notes;',
    '@Service',
    'public class NoteService {',
    '  private final NoteRepository repository;',
    '  public NoteService(NoteRepository repository) { this.repository = repository; }',
    '  public List<Note> findAll() { return repository.findAll(); }',
    '  public Note add(Note note) { return repository.save(note); }',
    '}',
  );
  const T = 'src/main/resources/templates/';
  const J = 'src/main/java/notes/';
  const noteFiles = (param: string, viaService: boolean, templates: Record<string, string>): Record<string, string> => ({
    [`${J}Note.java`]: NOTE,
    [`${J}NoteRepository.java`]: REPO,
    [`${J}NoteController.java`]: controller(param, viaService),
    ...(viaService ? { [`${J}NoteService.java`]: SERVICE } : {}),
    ...Object.fromEntries(Object.entries(templates).map(([f, c]) => [T + f, c])),
  });
  const html = (...body: string[]): string => lines('<html xmlns:th="http://www.thymeleaf.org"><body>', ...body, '</body></html>');
  const LIST_INLINE = html('<ul><li th:each="n : ${notes}">', '<b th:text="${n.title}">t</b>', '<div th:utext="${n.body}">b</div>', '</li></ul>');
  const EXPLICIT = '@Valid @ModelAttribute Note note';
  const IMPLICIT = '@Valid Note note';

  it('reports the saved body in a list page: explicit or implicit model attribute, repository or service', async () => {
    for (const [param, viaService] of [[EXPLICIT, false], [IMPLICIT, false], [EXPLICIT, true], [IMPLICIT, true]] as const) {
      const p = await runProject(noteFiles(param, viaService, { 'notes/list.html': LIST_INLINE }));
      expect(crossService(p).map(x => x.replace(/^.* -> /, '')), `${param} service=${viaService}`).toEqual([`${T}notes/list.html:4`]);
    }
  });

  it('reaches th:utext in a fragment the list page only includes (th:replace with arguments)', async () => {
    const p = await runProject(noteFiles(IMPLICIT, true, {
      'notes/list.html': html('<div th:replace="~{fragments/note-list :: noteList(${notes})}"></div>'),
      'fragments/note-list.html': html(
        '<ul th:fragment="noteList(items)"><li th:each="n : ${items}">',
        '<b th:text="${n.title}">t</b>',
        '<div th:utext="${n.body}">b</div>',
        '</li></ul>',
      ),
    }));
    expect(crossService(p).map(x => x.replace(/^.* -> /, ''))).toEqual([`${T}fragments/note-list.html:4`]);
  });

  it('reaches a per-row fragment the list page includes from inside th:each', async () => {
    const p = await runProject(noteFiles(EXPLICIT, false, {
      'notes/list.html': html('<ul><li th:each="n : ${notes}" th:replace="~{fragments/note-row :: row(${n})}"></li></ul>'),
      'fragments/note-row.html': html('<li th:fragment="row(note)">', '<b th:text="${note.title}">t</b>', '<div th:utext="${note.body}">b</div>', '</li>'),
    }));
    expect(crossService(p).map(x => x.replace(/^.* -> /, ''))).toEqual([`${T}fragments/note-row.html:4`]);
  });

  it('reaches a parameterless fragment: th:replace, and th:include in a th:block inside a parser-level comment', async () => {
    const fragment = html('<div th:fragment="noteList"><ul><li th:each="n : ${notes}">', '<b th:text="${n.title}">t</b>', '<div th:utext="${n.body}">b</div>', '</li></ul></div>');
    for (const include of ['<div th:replace="fragments/note-list :: noteList"></div>', '<!--/*/ <th:block th:include="fragments/note-list :: noteList"></th:block> /*/-->']) {
      const p = await runProject(noteFiles(EXPLICIT, false, { 'notes/list.html': html(include), 'fragments/note-list.html': fragment }));
      expect(crossService(p).map(x => x.replace(/^.* -> /, '')), include).toEqual([`${T}fragments/note-list.html:4`]);
    }
  });

  it('stays silent when the included fragment escapes the saved body', async () => {
    const p = await runProject(noteFiles(EXPLICIT, false, {
      'notes/list.html': html('<div th:replace="~{fragments/note-list :: noteList(${notes})}"></div>'),
      'fragments/note-list.html': html('<ul th:fragment="noteList(items)"><li th:each="n : ${items}">', '<div th:text="${n.body}">b</div>', '</li></ul>'),
    }));
    expect(crossService(p)).toEqual([]);
  });

  it('selects a page that includes a fragment as a template, even with no unescaped output of its own', async () => {
    const { analyzeCrossService } = await import('../../../src/analysis/cross-service/index.js');
    const files = projectFiles(noteFiles(EXPLICIT, false, {
      'notes/list.html': html('<div th:replace="~{fragments/note-list :: noteList(${notes})}"></div>'),
      'fragments/note-list.html': html('<ul th:fragment="noteList(items)"><li th:each="n : ${items}"><div th:utext="${n.body}">b</div></li></ul>'),
      'about.html': html('<p>no includes, no markers</p>'),
    }));
    const r = await analyzeCrossService({ files, analyses: [] });
    expect(r.stats.templates).toBe(2);
  });
});
