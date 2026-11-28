/**
 * Thymeleaf: unescaped output (`th:utext`, `[(...)]`) of request data a
 * handler puts in the model, directly or through a saved entity.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer } from '../../../src/analyzer.js';
import { analyzeTemplates, viewNameOf } from '../../../src/analysis/cross-service/thymeleaf.js';
import { crossService, lines, runProject } from './helpers.js';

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
});
