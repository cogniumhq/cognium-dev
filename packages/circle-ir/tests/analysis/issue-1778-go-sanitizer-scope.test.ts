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
    ['url.QueryEscape into SQL', `v := url.QueryEscape(name)\n${SQL}`],
    ['url.QueryEscape in a query', `db.Query("SELECT * FROM t WHERE n = '" + url.QueryEscape(name) + "'")`],
  ])('is quiet about %s', async (_name, body) => {
    expect(await types(go(body), 'go')).toEqual([]);
  });
});

describe('#1778: Java, URLEncoder.encode answers the same in place and through a local', () => {
  const ENCODED = 'URLEncoder.encode(name, "UTF-8")';
  it.each([
    ['a command', 'Runtime.getRuntime().exec("ls " + v);'],
    ['a query', `conn.createStatement().executeQuery("SELECT * FROM t WHERE n = '" + v + "'");`],
  ])('is quiet about %s', async (_name, sink) => {
    expect(await types(java(`String v = ${ENCODED};\n    ${sink}`), 'java')).toEqual([]);
    expect(await types(java(sink.replace(/\bv\b/, ENCODED)), 'java')).toEqual([]);
    expect(await types(java(`String v = name;\n    ${sink}`), 'java')).toHaveLength(1);
  });
});
