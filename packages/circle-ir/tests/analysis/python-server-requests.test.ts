/**
 * Python web servers whose request has no object named `request`, or names its
 * parts in its own way: `http.server`, Tornado, aiohttp, Bottle, Falcon.
 */

import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, analyzeProject, initAnalyzer } from '../../src/analyzer.js';
import { pythonHandlerClasses, pythonServerReads } from '../../src/analysis/python-server-requests.js';

beforeAll(async () => { await initAnalyzer(); });

async function flows(code: string): Promise<string[]> {
  const r = await analyze(code, 'app.py', 'python');
  return [...new Set((r.taint.flows ?? []).map(f => `${f.sink_type}@${f.sink_line}`))].sort();
}

const stdlib = (...rows: string[]): string => [
  'import os, json', 'from http.server import BaseHTTPRequestHandler', 'from urllib.parse import urlparse, parse_qs', '',
  'class H(BaseHTTPRequestHandler):', '    def do_GET(self):', ...rows.map(r => `        ${r}`), ''].join('\n');

describe('http.server', () => {
  it.each([
    ['the path, taken apart by a library', ['q = parse_qs(urlparse(self.path).query)', 'name = q["name"][0]', 'os.system("ls " + name)'], ['command_injection@9']],
    ['the path, split into two names', ['path, query = self.path.split("?", 1)', 'os.system("ls " + query)'], ['command_injection@8']],
    ['the path, split when it can be', ['path, query = self.path.split("?", 1) if "?" in self.path else (self.path, "")', 'os.system("ls " + query)'], ['command_injection@8']],
    ['the body', ['body = self.rfile.read(int(self.headers["Content-Length"]))', 'os.system(body.decode())'], ['command_injection@8']],
    ['a file by the path', ['open(self.path[1:])'], ['path_traversal@7']],
    ['the page', ['name = self.path[1:]', 'self.wfile.write(("<p>" + name).encode())'], ['xss@8']],
    ['the page, by one name after another', ['name = self.path', 'text = "<p>%s</p>" % name', 'self.wfile.write(text.encode())'], ['xss@9']],
    ['a redirect', ['name = self.path[1:]', 'self.send_header("Location", name)'], ['open_redirect@8']],
  ])('%s', async (_n, rows, expected) => {
    expect(await flows(stdlib(...rows))).toEqual(expected);
  });

  it.each([
    ['a page of another type', ['name = self.path', 'self.send_header("Content-Type", "application/json")', 'self.wfile.write(name.encode())']],
    ['a value written as JSON', ['name = self.path', 'self.wfile.write(json.dumps(name))']],
    ['an escaped value', ['import html', 'name = html.escape(self.path)', 'self.wfile.write(("<p>" + name).encode())']],
    ['another header', ['name = self.path', 'self.send_header("X-Path", name)']],
    ['the fixed half of a pair', ['name, page = self.path, "index"', 'os.system("ls " + page)']],
    ['a call that gives several things', ['user, created = store.get(self.path)', 'os.system("ls " + created)']],
  ])('quiet: %s', async (_n, rows) => {
    expect((await flows(stdlib(...rows))).filter(f => !f.startsWith('external'))).toEqual([]);
  });

  it('two content types in one function: the page stays', async () => {
    expect(await flows(stdlib('name = self.path', 'if a:', '    self.send_header("Content-Type", "application/json")', 'else:', '    self.send_header("Content-Type", "text/html")', 'self.wfile.write(name.encode())'))).toEqual(['xss@12']);
  });

  it('`self.path` of any other class is its own field', async () => {
    const other = 'import os\nfrom http.server import BaseHTTPRequestHandler\nclass Store:\n    def show(self):\n        open(self.path)\n        os.system("ls " + self.path)\n';
    expect(await flows(other)).toEqual([]);
    expect(await flows('import os\nclass H(BaseHandler):\n    def do_GET(self):\n        open(self.path)\n')).toEqual([]);
  });

  it('a handler made from one of the same file', () => {
    const code = 'from http import server\nclass Base(server.BaseHTTPRequestHandler):\n    pass\nclass Page(Base):\n    def do_GET(self):\n        pass\nclass Other:\n    pass\n';
    expect(pythonHandlerClasses(code).map(c => c.name)).toEqual(['Base', 'Page']);
    expect(pythonServerReads(code)(5).length).toBeGreaterThan(0);
    expect(pythonServerReads(code)(7)).toEqual([]);
  });
});

describe('other servers', () => {
  it('Tornado', async () => {
    const code = (value: string) => `import os, tornado.web\nclass M(tornado.web.RequestHandler):\n    def get(self):\n        os.system(${value})\n        self.write("<b>" + ${value})\n        self.redirect(${value})\n`;
    for (const read of ['self.get_argument("a")', 'self.get_query_argument("a")', 'self.get_body_argument("a")', 'self.get_arguments("a")[0]']) {
      expect(await flows(code(read))).toEqual(['command_injection@4', 'open_redirect@6', 'xss@5']);
    }
    expect(await flows(code('self.settings["a"]'))).toEqual([]);
    expect(await flows('import tornado.web\nclass M(tornado.web.RequestHandler):\n    def get(self):\n        self.write({"a": self.get_argument("a")})\n')).toEqual([]);
  });

  it('aiohttp: the page only when it says it is one; reading the request sends nothing', async () => {
    const code = (type: string) => `import os\nfrom aiohttp import web\nasync def a(request):\n    data = await request.post()\n    os.system(data["x"])\n    text = await request.text()\n    os.system(text)\n    return web.Response(text="<b>" + request.query["q"]${type})\n`;
    expect(await flows(code(', content_type="text/html"'))).toEqual(['command_injection@5', 'command_injection@7', 'xss@8']);
    expect(await flows(code(''))).toEqual(['command_injection@5', 'command_injection@7']);
  });

  it('Starlette and Sanic pages', async () => {
    expect(await flows('from starlette.responses import HTMLResponse\nasync def a(request):\n    b = await request.body()\n    return HTMLResponse("<b>" + request.query_params["q"])\n')).toEqual(['xss@4']);
    expect(await flows('from starlette.responses import HTMLResponse\nfrom html import escape\nasync def a(request):\n    return HTMLResponse("<b>" + escape(request.query_params["q"]))\n')).toEqual([]);
    expect(await flows('from sanic.response import html\nasync def a(request):\n    return html("<b>" + request.args.get("q"))\n')).toEqual(['xss@3']);
  });

  it('Bottle and Falcon', async () => {
    expect(await flows('import os\nfrom bottle import request\ndef a():\n    os.system(request.forms.get("q"))\n    os.system(request.query.q)\n')).toEqual(['command_injection@4', 'command_injection@5']);
    expect(await flows('import os\nclass R:\n    def on_get(self, req, resp):\n        os.system(req.get_param("q"))\n        os.system(req.media["q"])\n')).toEqual(['command_injection@4', 'command_injection@5']);
    // `req` of a client: no responder, no request from outside.
    expect(await flows('import os\ndef send(req):\n    os.system(req.params["q"])\n')).not.toContain('http_param@3');
  });
});

describe('in a project', () => {
  async function found(files: Record<string, string>): Promise<string[]> {
    const r = await analyzeProject(Object.entries(files).map(([filePath, code]) => ({ filePath, code, language: 'python' as const })));
    return [...new Set(r.files.flatMap(f => (f.analysis.taint.flows ?? []).map(x => `${x.sink_type}@${f.file}:${x.sink_line}`)))].sort();
  }
  const main = 'import argparse\ndef main():\n    pass\n';

  it('handlers no decorator names are reached', async () => {
    expect(await found({ 'main.py': main, 'h.py': stdlib('os.system("ls " + self.path)') })).toEqual(['command_injection@h.py:7']);
    expect(await found({ 'main.py': main, 'v.py': 'import os\nfrom aiohttp import web\nasync def a(request):\n    os.system(request.query["q"])\n' })).toEqual(['command_injection@v.py:4']);
    // In a Flask project the routes say who calls a function with a `request`.
    const route = 'from flask import Flask\napp = Flask(__name__)\n@app.route("/")\ndef a():\n    return "a"\n';
    expect(await found({ 'main.py': route, 'v.py': 'import os\ndef helper(request):\n    os.system(request.args["q"])\n' })).toEqual([]);
  });

  it('values bound beside a fixed query are no part of its text', async () => {
    const view = 'from flask import request, Flask\nfrom dao import add\napp = Flask(__name__)\n@app.route("/a")\ndef a():\n    t = request.form["t"]\n    add(conn, t)\n';
    const bound = 'def add(cur, title):\n    q = "INSERT INTO c (t) VALUES (%s)"\n    cur.execute(q, (title,))\n';
    expect(await found({ 'views.py': view, 'dao.py': bound })).toEqual([]);
    expect(await found({ 'views.py': view, 'dao.py': bound.replace('(%s)"', '(\'%s\')" % title').replace('(title,)', '(1,)') })).toEqual(['sql_injection@dao.py:3']);
  });
});
