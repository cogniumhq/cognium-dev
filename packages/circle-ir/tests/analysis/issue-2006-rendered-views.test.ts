/**
 * cognium-dev#2006 — `res.render(view, { name: value })` is xss only when the
 * view prints the value raw, or escaped where escaping is not enough.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, analyzeProject, initAnalyzer } from '../../src/analyzer.js';
import { isProjectResourceFile } from '../../src/index.js';
import { generateFindings } from '../../src/analysis/findings.js';
import { VIEW_NOT_READ_TAG } from '../../src/analysis/js-rendered-views.js';

beforeAll(async () => { await initAnalyzer(); });

const app = (call: string, setup = "app.set('view engine', 'ejs');"): string =>
  ["const app = require('express')();", setup, "app.post('/c', (req, res) => {", `  ${call}`, '});', ''].join('\n');
const CALL = "res.render('calc', { out: req.body.eqn });";

/** `safe`: nothing reported. `raw`: reported as before. `unknown`: reported with less confidence. */
async function verdict(views: Record<string, string>, call = CALL, setup?: string): Promise<string> {
  const code = app(call, setup);
  const html = Object.entries(views).filter(([p]) => p.endsWith('.html')).map(([filePath, c]) => ({ filePath, language: 'html' as const, code: c }));
  const resources = new Map(Object.entries(views).filter(([p]) => !p.endsWith('.html')));
  const project = await analyzeProject([{ filePath: 'app.js', language: 'javascript', code }, ...html], { resources });
  const ir = project.files.find(f => f.file === 'app.js')!.analysis;
  const flows = (ir.taint.flows ?? []).filter(f => f.sink_type === 'xss');
  const findings = generateFindings(ir.taint.sources, ir.taint.sinks, ir.dfg, 'app.js', code, 'javascript', ir.taint.sanitizers ?? [], ir.types, ir.taint.flows)
    .filter(f => f.type === 'xss');
  const paths = project.taint_paths.filter(p => p.sink.type === 'xss');
  if (flows.length === 0) {
    expect(findings).toEqual([]);
    expect(paths).toEqual([]);
    return 'safe';
  }
  const lowered = flows.map(f => f.tags?.includes(VIEW_NOT_READ_TAG) === true);
  expect(new Set(lowered).size).toBe(1);
  for (const f of findings) expect(f.severity).toBe(lowered[0] ? 'medium' : 'high');
  for (const p of paths) expect(p.tags?.includes(VIEW_NOT_READ_TAG) === true).toBe(lowered[0]);
  return lowered[0] ? 'unknown' : 'raw';
}

describe('#2006 EJS', () => {
  it.each([
    ['escaped text', '<b><%= out %></b>'],
    ['a quoted attribute', '<input value="<%= out %>">'],
    ['behind the start of a link', '<a href="/p/<%= out %>">x</a>'],
    ['another value raw', '<b><%= out %></b><%- banner %>'],
    ['a test only', '<% if (out) { %>yes<% } %>'],
    ['a name in a string or behind a dot', "<%- t('out') %><%- page.out %>"],
    ['a comment', '<%# <%- out %><p>x</p>'],
  ])('%s is not reported', async (_n, view) => {
    expect(await verdict({ 'views/calc.ejs': view })).toBe('safe');
  });

  it.each([
    ['raw text', '<b><%- out %></b>'],
    ['raw, trimmed', '<b><%- out -%></b>'],
    ['a property', '<%- out.name %>'],
    ['through locals', '<%- locals.out %>'],
    ['a script', '<script>var x = <%= out %>;</script>'],
    ['an event handler', '<a onclick="go(\'<%= out %>\')">x</a>'],
    ['an attribute without quotes', '<input value=<%= out %>>'],
    ['the start of a link', '<a href="<%= out %>">x</a>'],
    ['an alias', '<% const o = out; %><p><%- o %></p>'],
    ['a loop', '<% out.forEach(function (row) { %><%- row.name %><% }) %>'],
    ['a for-of loop in two steps', '<% for (const a of out) { %><% for (const b of a) { %><%- b %><% } %><% } %>'],
    ['another delimiter', '<?- out ?>'],
  ])('%s is reported', async (name, view) => {
    expect(await verdict({ 'views/calc.ejs': view })).toBe(name === 'another delimiter' ? 'unknown' : 'raw');
  });

  it('reads the views a view includes', async () => {
    const page = "<%- include('part/row', { v: out }) %>";
    expect(await verdict({ 'views/calc.ejs': page, 'views/part/row.ejs': '<%= v %>' })).toBe('safe');
    expect(await verdict({ 'views/calc.ejs': page, 'views/part/row.ejs': '<%- v %>' })).toBe('raw');
    expect(await verdict({ 'views/calc.ejs': "<%- include('head') %>", 'views/head.ejs': '<%- out %>' })).toBe('raw');
    expect(await verdict({ 'views/calc.ejs': page })).toBe('unknown');
    expect(await verdict({ 'views/calc.ejs': '<%- include(out) %>' })).toBe('unknown');
    expect(await verdict({ 'views/calc.ejs': "<%- include('calc') %><%= out %>" })).toBe('safe');
  });

  it('views that include each other many times are read once', async () => {
    const views: Record<string, string> = { 'views/calc.ejs': "<%- include('v0') %>", 'views/v40.ejs': '<%- out %><%- include(\'v0\') %>' };
    for (let i = 0; i < 40; i++) views[`views/v${i}.ejs`] = `<%- include('v${i + 1}') %><%- include('v${i + 1}') %>`;
    expect(await verdict(views)).toBe('raw');
    views['views/v40.ejs'] = '<%= out %>';
    expect(await verdict(views)).toBe('safe');
  });

  it('reads the layout around it', async () => {
    const view = '<%= out %>';
    expect(await verdict({ 'views/calc.ejs': view, 'views/layout.ejs': '<%- body %>' })).toBe('safe');
    expect(await verdict({ 'views/calc.ejs': view, 'views/layout.ejs': '<title><%- out %></title><%- body %>' })).toBe('raw');
  });
});

describe('#2006 the other engines', () => {
  it.each([
    ['pug', 'p #{out}', 'safe'],
    ['pug', 'p= out', 'safe'],
    ['pug', "a(href='/p/' + out) x", 'safe'],
    ['pug', 'if out != 1\n  p x', 'safe'],
    ['pug', '//- !{out}\np= out', 'safe'],
    ['pug', 'p !{out}', 'raw'],
    ['pug', 'p!= out', 'raw'],
    ['pug', 'a(href=out) x', 'raw'],
    ['pug', "a(class='b', onclick='go(' + out + ')') x", 'raw'],
    ['pug', 'script.\n  var x = #{out};', 'raw'],
    ['pug', 'each row in out\n  p!= row.name', 'raw'],
    ['pug', 'mixin card(v)\n  p!= v\n+card(out)', 'raw'],
    ['pug', 'extends layout\nblock content\n  p= out', 'unknown'],
    ['hbs', '<b>{{out}}</b>', 'safe'],
    ['hbs', '{{#if out}}<p>x</p>{{{html}}}{{/if}}', 'safe'],
    ['hbs', '{{!-- {{{out}}} --}}{{out}}', 'safe'],
    ['hbs', '<b>{{{out}}}</b>', 'raw'],
    ['hbs', '<b>{{{this.out}}}</b>', 'raw'],
    ['hbs', '<b>{{&out}}</b>', 'raw'],
    ['hbs', '{{#each out}}{{{name}}}{{/each}}', 'raw'],
    ['hbs', '{{markdown out}}', 'raw'],
    ['hbs', '{{> row v=out}}', 'unknown'],
    ['njk', '<b>{{ out }}</b>', 'safe'],
    ['njk', '<b>{{ out | trim | upper }}</b>', 'safe'],
    ['njk', '<b>{{ out | safe }}</b>', 'raw'],
    ['njk', '{% for row in out %}{{ row.name | safe }}{% endfor %}', 'raw'],
    ['njk', '{% set o = out %}{{ o | safe }}', 'raw'],
    ['njk', '{% autoescape false %}{{ out }}{% endautoescape %}', 'raw'],
    ['njk', '{{ markdown(out) }}', 'raw'],
    ['njk', '{% extends "base.njk" %}{{ out }}', 'unknown'],
  ])('%s: %s is %s', async (ext, view, expected) => {
    expect(await verdict({ [`views/calc.${ext}`]: view })).toBe(expected);
  });

  it('escaping that the project switches off', async () => {
    const off = "swig.setDefaults({ autoescape: false }); app.engine('.html', cons.swig);";
    expect(await verdict({ 'views/calc.html': '{{ out }}' }, CALL, off)).toBe('raw');
    expect(await verdict({ 'views/calc.html': '{{ out }}' }, CALL, off.replace('false', 'true'))).toBe('safe');
    expect(await verdict({ 'views/calc.hbs': '{{ out }}' }, CALL, "app.engine('hbs', hbs({ compile: { noEscape: true } }));")).toBe('raw');
    // Lodash prints `<%= x %>` raw.
    expect(await verdict({ 'views/calc.ejs': '<%= out %>' }, CALL, "app.engine('ejs', cons.lodash);")).toBe('raw');
  });

  it('an HTML file with no engine for it is not the view', async () => {
    expect(await verdict({ 'public/calc.html': '{{ out }}' })).toBe('unknown');
  });
});

describe('#2006 the call', () => {
  const views = { 'views/calc.ejs': '<%= out %><%- html %>', 'views/a/b.ejs': '<%- out %>', 'views/a/index.ejs': '<%= out %>' };
  it.each([
    ["res.render('calc', { out: req.body.eqn, html: '<b>x</b>' });", 'safe'],
    ["res.render('calc.ejs', { 'out': req.body.eqn });", 'safe'],
    ["res.render('a', { out: req.body.eqn });", 'safe'],
    ["res.render('calc', { out: 1, html: req.body.eqn });", 'raw'],
    ["res.render('a/b', { out: req.body.eqn });", 'raw'],
    // What is not written out is not judged.
    ["res.render('calc', req.body);", 'raw'],
    ["res.render('calc', { ...req.body });", 'raw'],
    ["res.render('calc', { [req.body.k]: req.body.v });", 'raw'],
    ["res.render(req.app.get('page'), { out: req.body.eqn });", 'unknown'],
    ["res.render('gone', { out: req.body.eqn });", 'unknown'],
  ])('%s is %s', async (call, expected) => {
    expect(await verdict(views, call)).toBe(expected);
  });

  it('every file the name can mean counts', async () => {
    expect(await verdict({ 'a/views/calc.ejs': '<%= out %>', 'b/views/calc.ejs': '<%- out %>' })).toBe('raw');
  });

  it('two calls on one row are judged apart', async () => {
    const call = "if (req.query.a) res.render('calc', { out: req.body.eqn }); else res.render('raw', { out: req.body.eqn });";
    expect(await verdict({ 'views/calc.ejs': '<%= out %>', 'views/raw.ejs': '<%- out %>' }, call)).toBe('raw');
  });
});

describe('#2006 one file', () => {
  const flows = async (resources?: Map<string, string>): Promise<Array<string[] | undefined>> =>
    ((await analyze(app(CALL), 'app.js', 'javascript', resources ? { resources } : {})).taint.flows ?? [])
      .filter(f => f.sink_type === 'xss').map(f => f.tags);

  it('is judged only when the view is handed over, and never lowered', async () => {
    expect((await flows()).length).toBeGreaterThan(0);
    expect((await flows()).every(t => t === undefined)).toBe(true);
    expect((await flows(new Map([['views/other.ejs', 'x']]))).every(t => t === undefined)).toBe(true);
    expect(await flows(new Map([['views/calc.ejs', '<%= out %>']]))).toEqual([]);
    expect((await flows(new Map([['views/calc.ejs', '<%- out %>']]))).length).toBeGreaterThan(0);
  });
});

it('#2006 a view is a resource file the caller should hand over', () => {
  for (const p of ['views/a.ejs', 'views/a.pug', 'a.hbs', 'a.handlebars', 'a.njk', 'views\\a.EJS']) expect(isProjectResourceFile(p), p).toBe(true);
  for (const p of ['a.html', 'a.ejs.bak', 'a.js']) expect(isProjectResourceFile(p), p).toBe(false);
});
