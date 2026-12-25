/**
 * `dom-unescaped-html` (CWE-79): text from the server written into the page as
 * HTML without an escape, judged from the browser file alone.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../../src/analyzer.js';
import type { SupportedLanguage } from '../../../src/types/index.js';
import { carries } from '../../../src/analysis/passes/dom-unescaped-html-pass.js';

async function lines(code: string, language: SupportedLanguage = 'javascript', file = 'web/list.js'): Promise<number[]> {
  const r = await analyze(code, file, language);
  return (r.findings ?? []).filter((f) => f.rule_id === 'dom-unescaped-html').map((f) => f.line);
}

/** Lines reported as an `xss` flow or by this pass; a line has one of the two, never both. */
async function xssLines(code: string): Promise<number[]> {
  const r = await analyze(code, 'web/list.js', 'javascript');
  const flows = (r.taint.flows ?? []).filter((f) => f.sink_type === 'xss').map((f) => f.sink_line);
  const own = (r.findings ?? []).filter((f) => f.rule_id === 'dom-unescaped-html').map((f) => f.line);
  expect(own.filter((l) => flows.includes(l))).toEqual([]);
  return [...new Set([...flows, ...own])].sort((a, b) => a - b);
}

describe('dom-unescaped-html', () => {
  beforeAll(async () => { await initAnalyzer(); });

  it('knows which expressions carry a value', () => {
    const v = new Set(['row', 'this.rows']);
    for (const e of ['row', "'<b>' + row.name", '`<b>${row.name}</b>`', 'row.name || "x"', 'this.rows[0].name', "t.replace('N', row.name)"]) expect(carries(e, v), e).toBe(true);
    for (const e of ["'row'", 'other.row', 'escapeHtml(row.name)', '`<b>${esc(row.name)}</b>`', 'row.id', 'row.items.length', "row.ok ? 'yes' : 'no'", 'Number(row.price)', 'DOMPurify.sanitize(row.html)', 'this.other']) {
      expect(carries(e, v), e).toBe(false);
    }
  });

  it.each([
    ['jQuery append of a filled template', "const html = '<li>TEXT</li>'\n$.get('comments', function (result) {\n  for (var i = 0; i < result.length; i++) {\n    var c = html.replace('TEXT', result[i].text)\n    $('#list').append(c)\n  }\n})", [5]],
    ['jQuery html()', "$.ajax({ url: 'me', success: function (data) {\n  $('#name').html(data.name)\n} })", [2]],
    ['fetch chain', "fetch('/me').then(r => r.json()).then(data => {\n  el.innerHTML = `<b>${data.name}</b>`\n})", [2]],
    ['awaited response in a loop', "async function f () {\n  const rows = await (await fetch('/rows')).json()\n  for (const row of rows) {\n    el.insertAdjacentHTML('beforeend', '<li>' + row.name + '</li>')\n  }\n}", [4]],
    ['forEach', "$.getJSON('rows').done(function (rows) {\n  rows.forEach(function (row) {\n    out += '<li>' + row.name + '</li>'\n  })\n  box.innerHTML = out\n})", [5]],
  ])('reports a %s', async (_n, code, expected) => {
    expect(await xssLines(code)).toEqual(expected);
  });

  it.each([
    'el.innerHTML = new Handlebars.SafeString(d.name)',
    'el.innerHTML = Handlebars.SafeString(d.name)',
    'el.innerHTML = new nunjucks.runtime.SafeString(d.name)',
  ])('reports a template library call that does not escape: %s', async (write) => {
    expect(await xssLines(`$.get('c', function (d) {\n  ${write}\n})`)).toEqual([2]);
  });

  it.each(['Mustache.render(tpl, d)', 'Mustache.to_html(tpl, d)', 'ejs.render(tpl, d)', "nunjucks.render('row.html', d)", 'nunjucks.renderString(tpl, d)', 'Handlebars.escapeExpression(d.name)'])('leaves the escaping call %s', async (call) => {
    expect(await lines(`$.get('c', function (d) { el.innerHTML = ${call} })`)).toEqual([]);
  });

  it.each([
    ['escaped value', "$.get('c', function (d) { $('#a').html('<b>' + escapeHtml(d.name) + '</b>') })"],
    ['value put in by a template engine', "$.get('c', function (d) { $('#a').html(Mustache.render(tpl, d)) })"],
    ['text()', "$.get('c', function (d) { $('#a').text(d.name) })"],
    ['node built with text()', "$.get('c', function (d) { $('#a').append($('<li>').text(d.name)) })"],
    ['count', "$.get('c', function (d) { $('#a').html('<b>' + d.total + '</b>') })"],
    ['server-rendered fragment', "$.get('part.html', function (d) { $('#a').html(d) })"],
    ['form data', "$.get('c', function (d) { form.append('name', d.name) })"],
    ['node append', "fetch('/c').then(d => { list.append(makeRow(d)) })"],
    ['value from elsewhere', "$.get('c', function (d) { $('#a').html('<b>' + title + '</b>') })"],
    ['name reused for safe text', "$.get('c', function (d) { var t = d.name; t = 'ok'; $('#a').html(t) })"],
  ])('leaves an %s', async (_n, code) => {
    expect(await lines(code)).toEqual([]);
  });

  describe('Angular bypassSecurityTrustHtml', () => {
    const inClass = (body: string): string => `class A {\n${body}\n}`;
    it('reports response data, also through a field', async () => {
      const code = inClass('  load () {\n    this.api.find().subscribe({\n      next: (users) => {\n        this.rows = users\n        for (const user of this.rows) {\n          user.label = this.sanitizer.bypassSecurityTrustHtml(`<b>${user.email}</b>`)\n        }\n      }\n    })\n  }');
      expect(await lines(code, 'typescript', 'web/a.component.ts')).toEqual([7]);
    });
    it('leaves fixed markup', async () => {
      expect(await lines(inClass("  icon () {\n    const svg = '<svg></svg>'\n    return this.sanitizer.bypassSecurityTrustHtml(svg)\n  }"), 'typescript', 'web/a.component.ts')).toEqual([]);
    });
  });

  describe('Thymeleaf th:utext', () => {
    it('reports a property of a model object, not a plain message or key', async () => {
      const page = '<div>\n<p th:utext="${mail.contents}">x</p>\n<p th:utext="${message}">x</p>\n<p th:utext="#{page.title}">x</p>\n<p th:text="${mail.contents}">x</p>\n<p th:utext="${#strings.escapeXml(mail.contents)}">x</p>\n</div>';
      expect(await lines(page, 'html', 'templates/mail.html')).toEqual([2]);
    });
  });

  it('leaves test and minified files', async () => {
    const code = "$.get('c', function (d) { $('#a').html(d.name) })";
    expect(await lines(code, 'javascript', 'test/list.test.js')).toEqual([]);
    expect(await lines(code, 'javascript', 'web/list.min.js')).toEqual([]);
  });
});
