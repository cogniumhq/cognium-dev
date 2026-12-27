/**
 * #1778, Go part: an encoder on an assignment stopped the taint for every sink
 * type, so `v := html.EscapeString(name)` hid the SQL injection through `v`,
 * while the same call written in the query was reported. And the URL encoders
 * of Go and Java are credited for the sink types their output is harmless in.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => {
  await initAnalyzer();
});

const IGNORED = new Set(['external_taint_escape', 'format_string', 'log_injection']);
async function types(code: string, language: 'go' | 'java'): Promise<string[]> {
  const r = await analyze(code, language === 'go' ? 'a.go' : 'A.java', language, {});
  return [...new Set((r.taint.flows ?? []).filter((f) => !f.sanitized && !IGNORED.has(f.sink_type)).map((f) => f.sink_type))].sort();
}

const go = (body: string): string => `package main

import (
	"database/sql"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
)

func h(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	${body.replaceAll('\n', '\n\t')}
}
`;
const java = (body: string): string => `import java.net.URLEncoder;
import javax.servlet.http.*;
public class A extends HttpServlet {
  protected void doGet(HttpServletRequest request, HttpServletResponse response) throws Exception {
    String name = request.getParameter("name");
    ${body}
  }
}
`;

const SQL = `db.Query("SELECT * FROM t WHERE n = '" + v + "'")`;
const CMD = 'exec.Command("sh", "-c", "ls "+v).Run()';

describe('#1778: Go, a sanitizer for another sink type does not hide the flow', () => {
  it.each([
    ['html.EscapeString into SQL', `v := html.EscapeString(name)\n${SQL}`, 'sql_injection'],
    ['html.EscapeString into a command', `v := html.EscapeString(name)\n${CMD}`, 'command_injection'],
    ['html.EscapeString into a path', 'v := html.EscapeString(name)\nos.Open("/a/" + v)', 'path_traversal'],
    ['template.HTMLEscapeString into SQL', `v := template.HTMLEscapeString(name)\n${SQL}`, 'sql_injection'],
    ['a policy into SQL', `v := policy.Sanitize(name)\n${SQL}`, 'sql_injection'],
    ['filepath.Base into a command', `v := filepath.Base(name)\n${CMD}`, 'command_injection'],
    ['filepath.Clean into SQL', `v := filepath.Clean(name)\n${SQL}`, 'sql_injection'],
    ['url.PathEscape into a command', `v := url.PathEscape(name)\n${CMD}`, 'command_injection'],
    ['url.PathEscape of a directory', 'os.RemoveAll(filepath.Join("/data", url.PathEscape(name)))', 'path_traversal'],
    ['url.QueryEscape as a program', 'exec.Command(url.QueryEscape(name)).Run()', 'command_injection'],
    ['url.QueryEscape as a column', 'db.Query("SELECT * FROM t WHERE id = " + url.QueryEscape(name))', 'sql_injection'],
    ['url.QueryEscape as the host', 'http.Get("http://" + url.QueryEscape(name) + "/api")', 'ssrf'],
    ['the same through a local', 'v := url.QueryEscape(name)\nhttp.Get("http://" + v + "/api")', 'ssrf'],
    ['the same with Sprintf', 'v := url.QueryEscape(name)\nhttp.Get(fmt.Sprintf("http://%s/api", v))', 'ssrf'],
    ['the same with an address in a local', 'u := "http://" + url.QueryEscape(name)\nhttp.Get(u)', 'ssrf'],
    ['url.PathEscape right behind the host', 'http.Get("https://api.example.com" + url.PathEscape(name))', 'ssrf'],
    ['url.QueryEscape as the whole address', 'http.Get(url.QueryEscape(name))', 'ssrf'],
    ['a scheme that is a value', 'http.Get(fmt.Sprintf("%s://%s/x", scheme, url.PathEscape(name)))', 'ssrf'],
    ['a host in a list of parts', 'http.Get(strings.Join([]string{"http://", url.QueryEscape(name), "/api"}, ""))', 'ssrf'],
    ['a host in a URL structure', 'http.Get((&url.URL{Scheme: "http", Host: url.QueryEscape(name)}).String())', 'ssrf'],
    ['numbered values in the format', 'http.Get(fmt.Sprintf("http://%[1]s/api/%s", url.QueryEscape(name), "x"))', 'ssrf'],
    ['a scheme in a value of the format', 'http.Get(fmt.Sprintf("%s/%s", "http:/", url.QueryEscape(name)))', 'ssrf'],
    ['a raw host beside an encoded path', 'http.Get("http://" + r.FormValue("host") + "/" + url.PathEscape(name))', 'ssrf'],
    ['a raw address in a derived local', 'b := r.FormValue("b")\nu := strings.TrimRight(b, "/")\nhttp.Get(u + "/users/" + url.PathEscape(name))', 'ssrf'],
    ['a parsed raw address', 'b := r.FormValue("b")\nu, _ := url.Parse(b)\nhttp.Get(u.String() + "/" + url.PathEscape(name))', 'ssrf'],
    ['a raw address in a format', 'u := "http://" + r.FormValue("b")\nhttp.Get(fmt.Sprintf("%s/users/%s", u, url.PathEscape(name)))', 'ssrf'],
    ['a raw address out of the body', 'body, _ := io.ReadAll(r.Body)\nvar in Input\njson.Unmarshal(body, &in)\nhttp.Get(in.Callback + "/users/" + url.PathEscape(name))', 'ssrf'],
    ['the same through a pointer', 'body, _ := io.ReadAll(r.Body)\nin := new(Input)\njson.Unmarshal(body, in)\nhttp.Get(in.Callback + "/users/" + url.PathEscape(name))', 'ssrf'],
    ['fasthttp and the whole address', 'fasthttp.Get(nil, url.QueryEscape(name))', 'ssrf'],
    ['fasthttp and the start of the address', 'fasthttp.GetTimeout(nil, prefix+url.QueryEscape(name), time.Second)', 'ssrf'],
    ['two encoders', `a := html.EscapeString(name)\nv := filepath.Base(a)\n${SQL}`, 'sql_injection'],
    ['a local after the encoder', `a := html.EscapeString(name)\nv := "x" + a\n${SQL}`, 'sql_injection'],
  ])('reports %s', async (_name, body, type) => {
    expect(await types(go(body), 'go')).toContain(type);
  });

  it.each([
    ['html.EscapeString into a page', 'v := html.EscapeString(name)\nfmt.Fprint(w, v)'],
    ['html.EscapeString into a page, through another local', 'v := html.EscapeString(name)\nb := "<b>" + v\nfmt.Fprint(w, b)'],
    ['filepath.Base into a path', 'v := filepath.Base(name)\nos.Open("/a/" + v)'],
    ['a number', `n, err := strconv.Atoi(name)\nif err != nil {\n\treturn\n}\ndb.Query(fmt.Sprintf("SELECT %d", n))`],
    ['a parsed id', `v, err := uuid.Parse(name)\nif err != nil {\n\treturn\n}\ndb.Query("SELECT '" + v.String() + "'")`],
    ['url.QueryEscape into the query of a request', 'v := url.QueryEscape(name)\nhttp.Get("https://api.example.com/?q=" + v)'],
    ['the same in place', 'http.Get("https://api.example.com/?q=" + url.QueryEscape(name))'],
    ['url.PathEscape into the path of a request', 'http.Get("https://api.example.com/" + url.PathEscape(name))'],
    ['an address held in a local', 'u := "https://api.example.com/?q=" + url.QueryEscape(name)\nhttp.Get(u)'],
    ['a base address that is not a text', 'v := url.QueryEscape(name)\nhttp.Get(base + "/search?q=" + v)'],
    ['a base address in place', 'http.Get(base + "/search?q=" + url.QueryEscape(name))'],
    ['a base address and the encoder alone', 'v := url.PathEscape(name)\nhttp.Get(base + v)'],
    ['Sprintf', 'v := url.PathEscape(name)\nreq, _ := http.NewRequest("GET", fmt.Sprintf("%s/users/%s", base, v), nil)\nclient.Do(req)'],
    ['url.JoinPath', 'u, _ := url.JoinPath(base, "users", url.PathEscape(name))\nhttp.Get(u)'],
    ['a path made by strings.Replace', 'p := strings.Replace("/pet/{petId}", "{petId}", url.PathEscape(name), -1)\nhttp.Get(base + p)'],
    ['a function of the program', 'u := endpoint("users", url.PathEscape(name))\nhttp.Get(u)'],
    ['a key of a cache', 'v := url.QueryEscape(name)\nif _, ok := cache.Get(v); ok {\n\treturn\n}\nhttp.Get("https://api.example.com/items/" + v)'],
    ['a key with a prefix', 'v := url.QueryEscape(name)\nkey := "user:" + v\nrdb.Get(r.Context(), key)\nhttp.Get(base + "/users/" + v)'],
    ['a request with the context of the incoming one', 'req, _ := http.NewRequestWithContext(r.Context(), "GET", base+"/users/"+url.PathEscape(name), nil)\nclient.Do(req)'],
    ['a trimmed base address', 'u := strings.TrimRight(base, "/")\nhttp.Get(u + "/users/" + url.PathEscape(name))'],
    ['fasthttp and the path', 'fasthttp.Get(nil, "http://api.internal/"+url.PathEscape(name))'],
    ['Sprintf in place', 'http.Get(fmt.Sprintf("https://api.example.com/users/%s", url.PathEscape(name)))'],
  ])('is quiet about %s', async (_name, body) => {
    expect(await types(go(body), 'go')).toEqual([]);
  });
});

describe('#1778: Java, URLEncoder.encode leaves no line break, but a program or a column name', () => {
  const ENCODED = 'URLEncoder.encode(name, "UTF-8")';
  it('is quiet about a header, in place and through a local', async () => {
    const sink = 'response.setHeader("X-Name", v);';
    expect(await types(java(`String v = name;\n    ${sink}`), 'java')).toContain('crlf');
    expect(await types(java(sink.replace(/\bv\b/, ENCODED)), 'java')).toEqual([]);
    expect(await types(java(`String v = ${ENCODED};\n    ${sink}`), 'java')).toEqual([]);
  });

  it.each([
    ['command_injection', `Runtime.getRuntime().exec(${ENCODED});`],
    ['command_injection', `if (name.length() > 100) name = ${ENCODED};\n    Runtime.getRuntime().exec("grep " + name);`],
    ['sql_injection', `conn.createStatement().executeQuery("SELECT * FROM t WHERE id = " + ${ENCODED});`],
  ])('reports %s: %s', async (type, body) => {
    expect(await types(java(body), 'java')).toContain(type);
  });
});
