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
    ['a raw print that reads no local', '<%= out %><%- new Date().getFullYear() %>'],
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
    expect(await verdict({ 'views/calc.ejs': view, 'views/docs/layout.ejs': "<%- include(page + '/text') %>" })).toBe('safe');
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

const ITEMS = "res.render('calc', { items: req.body.items });";

describe('#2006 a name bound in one view and printed in another', () => {
  it.each<[string, Record<string, string>, string?]>([
    ['EJS loop', { 'calc.ejs': "<% items.forEach(function(item){ %><%- include('item', {item: item}) %><% }) %>", 'item.ejs': '<li><%- item.html %></li>' }, ITEMS],
    ['EJS for-of', { 'calc.ejs': "<% for (const it of items) { %><%- include('partials/row', { row: it }) %><% } %>", 'partials/row.ejs': '<%- row %>' }, ITEMS],
    ['EJS alias', { 'calc.ejs': "<% var msg = out; %><%- include('p', { m: msg }) %>", 'p.ejs': '<%- m %>' }],
    ['EJS spread', { 'calc.ejs': "<%- include('p', { ...out }) %>", 'p.ejs': '<%- html %>' }],
    ['EJS two in one tag', { 'calc.ejs': "<%- include('a') + include('b') %>", 'a.ejs': 'x', 'b.ejs': '<%- out %>' }],
    ['EJS await', { 'calc.ejs': "<%- await include('p') %>", 'p.ejs': '<%- out %>' }],
    ['EJS partial', { 'calc.ejs': "<%- partial('row') %>", 'row.ejs': '<%- out %>' }],
    ['EJS partial of a list', { 'calc.ejs': "<%- partial('row', items) %>", 'row.ejs': '<%- row.html %>' }, ITEMS],
    ['EJS layout call', { 'calc.ejs': "<% layout('boilerplate') %>", 'boilerplate.ejs': '<h1><%- out %></h1><%- body %>' }],
    ['EJS inside a script', { 'calc.ejs': "<script><%- include('vars') %></script>", 'vars.ejs': "<%- include('q') %>", 'q.ejs': 'var q = "<%= out %>";' }],
    ['Pug mixin', { 'calc.pug': 'include mixins\n+card(out)', 'mixins.pug': 'mixin card(v)\n  div!= v' }],
    ['Pug loop', { 'calc.pug': 'each item in items\n  include _item', '_item.pug': 'li!= item.html' }, ITEMS],
    ['Nunjucks loop', { 'calc.njk': '{% for item in items %}{% include "item.njk" %}{% endfor %}', 'item.njk': '{{ item.html | safe }}' }, ITEMS],
    ['Nunjucks set', { 'calc.njk': '{% set msg = out %}{% include "p.njk" %}', 'p.njk': '{{ msg | safe }}' }],
    ['Handlebars each', { 'calc.hbs': '{{#each items}}{{> item}}{{/each}}', 'partials/item.hbs': '<li>{{{html}}}</li>' }, ITEMS],
    ['Handlebars with', { 'calc.hbs': '{{#with out}}{{> bio}}{{/with}}', 'bio.hbs': '{{{text}}}' }],
    ['Handlebars this', { 'calc.hbs': '{{#each items}}{{> item this}}{{/each}}', 'item.hbs': '{{{html}}}' }, ITEMS],
    ['Handlebars partial block', { 'calc.hbs': '{{#> shell t=out}}x{{/shell}}', 'shell.hbs': '{{{t}}}{{> @partial-block}}' }],
    ['Handlebars else each', { 'calc.hbs': '{{#if a}}x{{else each items}}{{{name}}}{{/if}}' }, ITEMS],
    ['Mustache section', { 'calc.mustache': '{{#items}}{{> item}}{{/items}}', 'item.mustache': '{{{html}}}' }, ITEMS],
  ])('%s', async (_n, files, call) => {
    const views = (edit: (text: string) => string): Record<string, string> => Object.fromEntries(Object.entries(files).map(([p, c]) => [`views/${p}`, edit(c)]));
    expect(await verdict(views(c => c), call)).toBe('raw');
  });

  it.each<[string, Record<string, string>, string?]>([
    ['EJS', { 'calc.ejs': "<% items.forEach(function(item){ %><%- include('item', {item: item}) %><% }) %>", 'item.ejs': '<li><%= item.html %></li>' }, ITEMS],
    ['Pug', { 'calc.pug': 'each item in items\n  include _item', '_item.pug': 'li= item.html' }, ITEMS],
    ['Nunjucks', { 'calc.njk': '{% for item in items %}{% include "item.njk" %}{% endfor %}', 'item.njk': '{{ item.html }}' }, ITEMS],
    ['Handlebars', { 'calc.hbs': '{{#each items}}{{> item}}{{/each}}', 'partials/item.hbs': '<li>{{html}}</li>' }, ITEMS],
  ])('%s: escaped in the other view', async (_n, files, call) => {
    expect(await verdict(Object.fromEntries(Object.entries(files).map(([p, c]) => [`views/${p}`, c])), call)).toBe('safe');
  });

  it('a view beside the one that takes it in goes before another of that name', async () => {
    const views = { 'views/calc.ejs': "<%- include('p') %>", 'views/p.ejs': '<%= out %>', 'views/admin/p.ejs': '<%- out %>' };
    expect(await verdict(views)).toBe('safe');
  });

  it('a name that starts with a slash is looked up from the views folder', async () => {
    const views = { 'views/admin/calc.ejs': "<%- include('/partials/head') %>", 'views/partials/head.ejs': '<%- out %>', 'views/admin/partials/head.ejs': '<b>x</b>' };
    expect(await verdict(views, "res.render('admin/calc', { out: req.body.eqn });")).toBe('raw');
  });

  it('many nested blocks take little time', async () => {
    const start = process.cpuUsage().user;
    expect(await verdict({ 'views/calc.hbs': '{{#if a}}'.repeat(11000) + '{{.}}'.repeat(20000) })).toBe('safe');
    expect((process.cpuUsage().user - start) / 1e6).toBeLessThan(5);
  });

  it('many views of one name, or in a chain, take little time', async () => {
    const same: Record<string, string> = {};
    for (let i = 0; i < 800; i++) same[`d${i}/views/calc.ejs`] = "<%- include('x/calc') %><%= out %>";
    const chain: Record<string, string> = { 'views/calc.ejs': "<%- include('v0') %>" };
    for (let i = 0; i < 2000; i++) chain[`views/layouts/v${i}.ejs`] = `<%- include('v${i + 1}') %><%= out %>`;
    const start = process.cpuUsage().user;
    await verdict(same);
    await verdict(chain);
    expect((process.cpuUsage(undefined).user - start) / 1e6).toBeLessThan(10);
  });
});

describe('#2006 raw prints in other words', () => {
  it.each([
    ['hbs', '<b>{{{out}~}}</b>'],
    ['hbs', '<b>{{~{out}}}</b>'],
    ['hbs', '<script>var d = {{{json this}}};</script>'],
    ['hbs', '{{{lookup . "out"}}}'],
    ['ejs', '<p>use <%% to open</p><%- out %>'],
    ['ejs', '<script>var d = <%- JSON.stringify(locals) %></script>'],
    ['ejs', "<%- locals['out'] %>"],
    ['ejs', "<%- [...out].join('') %>"],
    ['ejs', '<% const all = locals; %><%- all.out %>'],
    ['ejs', '<% const a = []; a.push(out); %><%- a.join() %>'],
    ['ejs', '<%- `<b>${out}</b>` %>'],
    ['pug', 'script\n  | var q = "#{out}";'],
    ['pug', "a(class='b', href  =  out) x"],
    ['pug', "a(href='javascript:' + out) x"],
    ['pug', 'a(\n  href=\n    out\n) x'],
    ['pug', '#{out} x'],
    ['pug', 'case 1\n  when 1: p!= out'],
    ['pug', 'p!= JSON.stringify(this)'],
    ['jade', "a(href='#{out}') x"],
    ['njk', '{{ "}}" + out | safe }}'],
  ])('%s: %s', async (ext, view) => {
    expect(await verdict({ [`views/calc.${ext}`]: view })).toBe('raw');
  });

  it('a layout named in the call', async () => {
    const call = "res.render('calc', { out: req.body.eqn, layout: 'shell' });";
    expect(await verdict({ 'views/calc.ejs': '<%= out %>', 'views/shell.ejs': '<%- out %><%- body %>' }, call)).toBe('raw');
    expect(await verdict({ 'views/calc.ejs': '<%= out %>', 'views/shell.ejs': '<%= out %><%- body %>' }, call)).toBe('safe');
    expect(await verdict({ 'views/calc.ejs': '<%= out %>' }, call)).toBe('unknown');
  });

  it.each([
    "nunjucks.configure('views', { 'autoescape': false, express: app });",
    "nunjucks.configure('views', { autoescape:  false, express: app });",
    "const autoescape = false; nunjucks.configure('views', { autoescape, express: app });",
    "const env = nunjucks.configure('views', { express: app }); env.opts.autoescape = false;",
  ])('escaping switched off by %s', async setup => {
    expect(await verdict({ 'views/calc.njk': '{{ out }}' }, "res.render('calc.njk', { out: req.body.eqn });", setup)).toBe('raw');
  });

  it('escaping switched on, or off for Handlebars', async () => {
    const call = "res.render('calc.njk', { out: req.body.eqn });";
    expect(await verdict({ 'views/calc.njk': '{{ out }}' }, call, "nunjucks.configure('views', { 'autoescape' : true, express: app });")).toBe('safe');
    expect(await verdict({ 'views/calc.hbs': '{{out}}' }, CALL, "app.engine('hbs', exphbs({ compilerOptions: { 'noEscape': true } }));")).toBe('raw');
  });

  it('a file of that name outside the views folder is not the view', async () => {
    const view = '<%= out %>';
    expect(await verdict({ 'views/admin/calc.ejs': view })).toBe('unknown');
    expect(await verdict({ 'node_modules/x/views/calc.ejs': view })).toBe('unknown');
    expect(await verdict({ 'src/pages/calc.ejs': view })).toBe('unknown');
    expect(await verdict({ 'src/pages/calc.ejs': view }, CALL, "app.set('views', path.join(__dirname, 'src', 'pages'));")).toBe('safe');
    // It cannot show that the call is safe, but it may still be the view that prints the value raw.
    const configured = "app.set('views', config.viewDir);";
    expect(await verdict({ 'src/pages/calc.ejs': '<%- out %>' }, CALL, configured)).toBe('raw');
    expect(await verdict({ 'src/pages/calc.ejs': '<%- out %>', 'mail/templates/calc.ejs': view }, CALL, configured)).toBe('raw');
    expect(await verdict({ 'views/calc.ejs': view, 'views/admin/calc.ejs': '<%- out %>' })).toBe('safe');
    const nunjucks = "nunjucks.configure('tpl', { autoescape: true, express: app });";
    const call = "res.render('calc.njk', { out: req.body.eqn });";
    expect(await verdict({ 'tpl/calc.njk': '{{ out | safe }}' }, call, nunjucks)).toBe('raw');
    expect(await verdict({ 'tpl/calc.njk': '{{ out }}' }, call, nunjucks)).toBe('safe');
    expect(await verdict({ 'apps/admin/views/calc.ejs': view }, CALL, "app.set('view engine', 'liquid');")).toBe('raw');
  });
});

describe('#2006 found in review', () => {
  const shell = (text: string): Record<string, string> => ({ 'views/calc.ejs': '<%= out %>', 'views/shared/shell.ejs': text });
  it.each<[string, string, Record<string, string>, string?]>([
    ['a function of the view, called in another tag', 'raw', { 'views/calc.ejs': '<% function show(v){ %><b><%- v %></b><% } %><% show(out) %>' }],
    ['an arrow function', 'raw', { 'views/calc.ejs': '<% const show = (v) => { %><b><%- v %></b><% } %><p></p><% show(out) %>' }],
    ['a method', 'raw', { 'views/calc.ejs': '<% const h = { show(v) { %><%- v %><% } }; %><% h.show(out) %>' }],
    ['a function handed to a loop', 'raw', { 'views/calc.ejs': '<% function row(v){ %><%- v.html %><% } %><% out.forEach(row) %>' }],
    ['a function that prints escaped', 'safe', { 'views/calc.ejs': '<% function show(v){ %><b><%= v %></b><% } %><% show(out) %><%- banner %>' }],
    ['a test of two values', 'safe', { 'views/calc.ejs': '<% if (banner) { %><%- banner %><% } else if (out && banner) { %>x<% } %>' }],
    ['Swig include with a value', 'raw', { 'views/calc.swig': '{% include "p.swig" with out %}', 'views/p.swig': '{{ html|safe }}' }],
    ['Swig include with an object', 'raw', { 'views/calc.swig': '{% include "p.swig" with {v: out} only %}', 'views/p.swig': '{{ v|safe }}' }],
    ['Swig include, escaped', 'safe', { 'views/calc.swig': '{% include "p.swig" with {v: out} only %}', 'views/p.swig': '{{ v }}' }],
    ['a layout named in the setup', 'raw', shell('<title><%- out %></title><%- body %>'), "app.set('view engine', 'ejs'); app.set('layout', 'shared/shell');"],
    ['the same layout without the value', 'safe', shell('<%- body %>'), "app.set('view engine', 'ejs'); app.set('layout', 'shared/shell');"],
    ['defaultLayout', 'raw', { 'views/calc.hbs': '{{out}}', 'views/shared/shell.hbs': '{{{out}}}{{{body}}}' }, "app.engine('hbs', exphbs({ defaultLayout: 'shell', layoutsDir: 'views/shared' }));"],
    ['EJS with its own escape', 'raw', { 'views/calc.ejs': '<%= out %>' }, "app.engine('ejs', (p, d, cb) => ejs.renderFile(p, d, { escape: s => s }, cb));"],
    ['EJS view options', 'raw', { 'views/calc.ejs': '[?- out ?]' }, "app.set('view engine', 'ejs'); app.set('view options', { openDelimiter: '[', delimiter: '?', closeDelimiter: ']' });"],
  ])('%s is %s', async (_n, expected, views, setup) => {
    expect(await verdict(views, CALL, setup)).toBe(expected);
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
    ["res.render(req.app.get('page'), { out: req.body.eqn });", 'raw'],
    ["res.render(req.query.page, { out: req.body.eqn });", 'raw'],
    ["res.render('gone', { out: req.body.eqn });", 'unknown'],
  ])('%s is %s', async (call, expected) => {
    expect(await verdict(views, call)).toBe(expected);
  });

  it.each([
    ['hbs', 'case', '{{{case}}}'], ['hbs', 'set', '{{{set}}}'], ['njk', 'loop', '{{ loop | safe }}'], ['ejs', 'each', '<%- each %>'], ['pug', 'loop', 'p!= loop'],
  ])('%s: a value named %s', async (ext, name, view) => {
    expect(await verdict({ [`views/calc.${ext}`]: view }, `res.render('calc', { '${name}': req.body.eqn });`)).toBe('raw');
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
