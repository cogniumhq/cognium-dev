/**
 * `template-escaping-off` (CWE-79): one finding where a template engine is
 * used without escaping. Each engine has the switch that is reported and the
 * near-identical code that is not.
 */

import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../../src/analyzer.js';
import { pythonEscapingOff } from '../../../src/analysis/passes/template-escaping-off-pass.js';
import type { SupportedLanguage } from '../../../src/index.js';

beforeAll(async () => { await initAnalyzer(); });

async function lines(code: string, file: string, lang: SupportedLanguage): Promise<number[]> {
  const r = await analyze(code, file, lang);
  return (r.findings ?? []).filter(f => f.rule_id === 'template-escaping-off').map(f => f.line).sort((a, b) => a - b);
}

describe('Go: text/template into the response', () => {
  const go = (rows: string[], imports = '"net/http"; "text/template"; "bytes"', top = '') =>
    ['package main', `import (${imports})`, top, 'func show(w http.ResponseWriter, r *http.Request) {', ...rows.map(x => `\t${x}`), '}', ''].join('\n');
  const parse = 't, _ := template.ParseFiles("views/top.gtpl")';

  it.each([
    ['a template read from a file', [parse, 't.Execute(w, p)'], 6],
    ['a template of a set', ['t := template.Must(template.ParseGlob("views/*"))', 't.ExecuteTemplate(w, "top", p)'], 6],
    ['a chain', ['template.Must(template.New("p").Parse("<b>{{.}}</b>")).Execute(w, p)'], 5],
    ['a buffer that is written to the response', [parse, 'var buf bytes.Buffer', 't.Execute(&buf, p)', 'w.Write(buf.Bytes())'], 7],
    ['another branch sets a plain content type', ['if r.Method == "HEAD" {', '\tw.Header().Set("Content-Type", "text/plain")', '}', parse, 't.Execute(w, p)'], 9],
    ['a set element', [parse, 't.Execute(w, Page{Name: name, Size: 3})'], 6],
  ])('%s is reported', async (_n, rows, line) => {
    expect(await lines(go(rows), 'a.go', 'go')).toEqual([line]);
  });

  it.each([
    ['no data', [parse, 't.Execute(w, nil)']],
    ['fixed data', [parse, 't.Execute(w, Page{Name: "home", Size: 3})']],
    ['a buffer that goes to a file', [parse, 'var buf bytes.Buffer', 't.Execute(&buf, p)', 'os.WriteFile("a", buf.Bytes(), 0600)']],
    ['a plain content type', ['w.Header().Set("Content-Type", "text/plain")', parse, 't.Execute(w, p)']],
    ['a template of another format', ['t, _ := template.ParseFiles("views/main.css.tmpl")', 't.Execute(w, p)']],
    ['each value escaped in the template', ['t := template.Must(template.New("p").Parse("<b>{{.Name | html}}</b>"))', 't.Execute(w, p)']],
    ['a text without markup', ['t := template.Must(template.New("p").Parse("hello {{.Name}}"))', 't.Execute(w, p)']],
    ['another Execute', ['cmd.Execute(w, p)', 'template.HTMLEscapeString("a")']],
  ])('%s is not', async (_n, rows) => {
    expect(await lines(go(rows), 'a.go', 'go')).toEqual([]);
  });

  it('html/template escapes; with both imported the one that made the template decides', async () => {
    const rows = [parse, 't.Execute(w, p)'];
    expect(await lines(go(rows, '"net/http"; "html/template"'), 'a.go', 'go')).toEqual([]);
    const both = '"net/http"; "html/template"; text "text/template"';
    expect(await lines(go(rows, both), 'a.go', 'go')).toEqual([]);
    expect(await lines(go(['t, _ := text.ParseFiles("a.gtpl")', 't.Execute(w, p)'], both), 'a.go', 'go')).toEqual([6]);
  });

  it('a value followed from the request is reported once, as xss', async () => {
    const code = go(['template.Must(template.New("p").Parse("<b>{{.}}</b>")).Execute(w, r.FormValue("q"))']);
    expect(await lines(code, 'a.go', 'go')).toEqual([]);
    expect((await analyze(code, 'a.go', 'go')).taint.flows?.map(f => [f.sink_type, f.sink_line])).toContainEqual(['xss', 5]);
  });

  it('a value that starts the text can make it a page', async () => {
    expect(await lines(go(['t := template.Must(template.New("p").Parse("{{.Name}} hello"))', 't.Execute(w, p)']), 'a.go', 'go')).toEqual([6]);
  });

  it('a template of the package and of a struct field', async () => {
    expect(await lines(go(['pages.ExecuteTemplate(w, "a.html", p)'], undefined, 'var pages = template.Must(template.ParseGlob("v/*"))'), 'a.go', 'go')).toEqual([5]);
    expect(await lines(go(['s.pages.Execute(w, p)'], undefined, 'type s struct { pages *template.Template }'), 'a.go', 'go')).toEqual([5]);
    expect(await lines(go(['s.pages.Execute(w, p)'], undefined, 'type s struct { pages *Pages }'), 'a.go', 'go')).toEqual([]);
  });
});

describe('Python', () => {
  it.each([
    ['aiohttp_jinja2', 'from aiohttp_jinja2 import setup as setup_jinja\nsetup_jinja(app, loader=x,\n    autoescape=False)\n', 3],
    ['aiohttp_jinja2 as a module', 'import aiohttp_jinja2\naiohttp_jinja2.setup(app, loader=x, autoescape=False)\n', 2],
    ['Starlette', 'from fastapi.templating import Jinja2Templates\nt = Jinja2Templates(directory="t", autoescape=False)\n', 2],
    ['Jinja, a page is read', 'from jinja2 import Environment\nenv = Environment(loader=x, autoescape=False)\nenv.get_template("page.html").render(a=a)\n', 2],
    ['Jinja by its default, in a server', 'import jinja2\nfrom flask import Flask\nenv = jinja2.Environment(loader=x)\nenv.get_template("page.html").render(a=a)\n', 3],
    ['Jinja text template, in a server', 'from flask import Flask\nfrom jinja2 import Template\ndef f():\n    return Template("<p>{{ name }}</p>").render(name=n)\n', 4],
    ['Flask', 'from flask import Flask\napp.jinja_env.autoescape = False\n', 2],
    ['Flask options', 'from flask import Flask\nclass A(Flask):\n    jinja_options = {"autoescape": False}\n', 3],
    ['Django settings', "TEMPLATES = [{\n 'BACKEND': 'django.template.backends.django.DjangoTemplates',\n 'OPTIONS': {'autoescape': False},\n}]\n", 3],
    ['Tornado', 'import tornado.web\napp = tornado.web.Application(routes, autoescape=None)\n', 2],
    ['next to an escaping environment, and it reads a page', 'from jinja2 import Environment\na = Environment(autoescape=True)\nb = Environment(autoescape=False)\nb.get_template("x.html")\n', 3],
  ])('%s is reported', async (_n, code, line) => {
    expect(await lines(code, 'app.py', 'python')).toEqual([line]);
  });

  it.each([
    ['escaping on', 'import aiohttp_jinja2\naiohttp_jinja2.setup(app, loader=x)\n'],
    ['select_autoescape', 'from jinja2 import Environment, select_autoescape\nenv = Environment(autoescape=select_autoescape())\nenv.get_template("a.html")\n'],
    ['a template of file names', 'from jinja2 import Environment\nenv = Environment(autoescape=False, trim_blocks=True)\nenv.from_string("{{ title }}")\n'],
    ['the default in a tool that writes pages', 'from jinja2 import Environment\nenv = Environment(loader=x)\nenv.get_template("report.html")\n'],
    ['a text environment next to one for pages', 'from jinja2 import Environment\npage = Environment(autoescape=True)\ntext = Environment(autoescape=False)\npage.get_template("a.html")\ntext.get_template("a.txt")\n'],
    ['a template of a settings file, in a server', 'from flask import Flask\nfrom jinja2 import Environment\nenv = Environment(loader=x)\nenv.get_template("site.cfg.template")\nHELP = "https://example.org/docs/x.html"\n'],
    ['only the address of a page', 'from flask import Flask\nfrom jinja2 import Environment\nenv = Environment(loader=x)\nHELP = "https://example.org/docs/x.html"\n'],
    ['a value escaped in the text', 'from flask import Flask\nfrom jinja2 import Template\nTemplate("<p>{{ name|e }}</p>")\n'],
    ['the option of a query', 'from flask import Flask\nq.filter(User.name.contains("a", autoescape=False)), "x.html"\n'],
    ['an Environment of another library', 'from flask import Flask\nfrom simpy import Environment\nenv = Environment(autoescape=False), "a.html"\n'],
    ['escaping switched on in the next row', 'from flask import Flask\nfrom jinja2 import Environment\nenv = Environment(loader=x)\nenv.autoescape = True\nenv.get_template("a.html")\n'],
    ['a comment', 'from flask import Flask\n# app.jinja_env.autoescape = False\n'],
  ])('%s is not', async (_n, code) => {
    expect(await lines(code, 'app.py', 'python')).toEqual([]);
  });

  it('lets the last row that sets the escaping decide', async () => {
    const code = 'from flask import Flask\nfrom jinja2 import Environment\nenv = Environment(loader=x)\nenv.autoescape = True\nenv.autoescape = False\nenv.get_template("a.html")\n';
    expect(await lines(code, 'app.py', 'python')).toEqual([3]);
  });

  it('reads calls that are never closed in one go', () => {
    const code = 'from flask import Flask\nfrom jinja2 import Template\n' + 'x = Template("<p\n'.repeat(3000);
    const start = Date.now();
    expect(pythonEscapingOff(code)).toEqual([]);
    expect(Date.now() - start).toBeLessThan(5000);
    // A call after them is still read.
    expect(pythonEscapingOff(`${code}Template("<p>{{ x }}</p>")\n`).map(f => f.line)).toContain(3003);
  });
});

describe('JavaScript', () => {
  it.each([
    ['Nunjucks', "const nunjucks = require('nunjucks');\nnunjucks.configure('views', {\n  autoescape: false,\n  express: app });\nres.render('a.html');\n", 3],
    ['Handlebars', "import Handlebars from 'handlebars';\nconst page = Handlebars.compile('<p>{{a}}</p>', { noEscape: true });\n", 2],
    ['Mustache', "const Mustache = require('mustache');\nconst app = require('express')();\nMustache.escape = (v) => v;\n", 3],
    ['Mustache, function', "const Mustache = require('mustache');\nconst app = require('express')();\nMustache.escape = function (text) { return text; };\n", 3],
    ['EJS', "const ejs = require('ejs');\nejs.renderFile('a.html', d, { escape: s => s });\n", 2],
    ['Eta', "import { Eta } from 'eta';\nimport express from 'express';\nconst eta = new Eta({ views, autoEscape: false });\n", 3],
  ])('%s is reported', async (_n, code, line) => {
    expect(await lines(code, 'app.js', 'javascript')).toEqual([line]);
  });

  it.each([
    ['escaping on', "const nunjucks = require('nunjucks');\nnunjucks.configure('views', { autoescape: true, express: app }); 'a.html';\n"],
    ['no page in the file', "import Handlebars from 'handlebars';\nconst f = Handlebars.compile(formula, { noEscape: true });\n"],
    ['the plain text of a mail', "import Handlebars from 'handlebars';\nconst html = Handlebars.compile('<p>{{a}}</p>');\nconst text = Handlebars.compile(body, { noEscape: true });\n"],
    ['an own escape function', "const Mustache = require('mustache');\nconst app = require('express')();\nMustache.escape = (v) => v.replace(/</g, '&lt;');\n"],
    ['another library', "const app = require('express')();\nother.configure({ autoescape: false });\n"],
  ])('%s is not', async (_n, code) => {
    expect(await lines(code, 'app.js', 'javascript')).toEqual([]);
  });
});

describe('Java', () => {
  const java = (imports: string, row: string) => `${imports}\nclass A {\n  void f() {\n    ${row}\n  }\n}\n`;
  const web = 'import org.springframework.web.bind.annotation.GetMapping;';
  it.each([
    ['FreeMarker', 'import freemarker.template.Configuration;', 'cfg.setAutoEscapingPolicy(Configuration.DISABLE_AUTO_ESCAPING_POLICY);', 'cfg.setAutoEscapingPolicy(Configuration.ENABLE_IF_SUPPORTED_AUTO_ESCAPING_POLICY);'],
    ['Pebble', 'import io.pebbletemplates.pebble.PebbleEngine;', 'new PebbleEngine.Builder().autoEscaping(false).build();', 'new PebbleEngine.Builder().autoEscaping(true).build();'],
    ['Mustache', 'import com.samskivert.mustache.Mustache;', 'Mustache.compiler().escapeHTML(false);', 'Mustache.compiler().escapeHTML(true);'],
    ['Handlebars', 'import com.github.jknack.handlebars.Handlebars;', 'new Handlebars().with(EscapingStrategy.NOOP);', 'new Handlebars().with(EscapingStrategy.HTML_ENTITY);'],
  ])('%s', async (_n, library, off, on) => {
    expect(await lines(java(`${web} ${library}`, off), 'A.java', 'java')).toEqual([4]);
    expect(await lines(java(`${web} ${library}`, on), 'A.java', 'java')).toEqual([]);
    // A generator of source code has no page.
    expect(await lines(java(library, off), 'A.java', 'java')).toEqual([]);
  });
});

describe('a block of a template', () => {
  it('prints a value without escaping', async () => {
    expect(await lines('<html>\n{% autoescape off %}\n<p>{{ user.bio }}</p>\n{% endautoescape %}\n</html>', 't/a.html', 'html')).toEqual([2]);
    expect(await lines('{% autoescape false %}{{ bio|upper }}{% endautoescape %}', 't/a.html', 'html')).toEqual([1]);
  });
  it.each([
    ['escaping on', '{% autoescape on %}{{ bio }}{% endautoescape %}'],
    ['the value outside the block', '{% autoescape off %}<br>{% endautoescape %}{{ bio }}'],
    ['the value escaped', '{% autoescape off %}{{ bio|escape }}{% endautoescape %}'],
    ['a translated text', "{% autoescape false %}{{ _('Go to %(p)s', p=x) }}{% endautoescape %}"],
    ['a comment', '{# {% autoescape off %} #}{{ bio }}'],
  ])('%s is not reported', async (_n, code) => {
    expect(await lines(code, 't/a.html', 'html')).toEqual([]);
  });
});
