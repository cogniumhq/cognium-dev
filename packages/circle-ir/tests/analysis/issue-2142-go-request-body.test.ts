/**
 * #2142: a request value in the body or a header of a request to a fixed
 * address was reported as `ssrf`, because `client.Do(req)` gets the whole
 * request. Only the address says where the request goes.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => {
  await initAnalyzer();
});

const go = (body: string, more = ''): string => `package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"example.com/app/config"
	settings "example.com/app/other/v2"
)

const api = "https://api.example.com"

var login = api + "/login"
var moved = api + "/moved"

func setMoved(u string) { moved = u }

func h(w http.ResponseWriter, r *http.Request) {
	n := r.FormValue("n")
	${body.replaceAll('\n', '\n\t')}
}
${more}`;

async function ssrf(body: string, more?: string): Promise<number> {
  const r = await analyze(go(body, more), 'a.go', 'go', {});
  return (r.taint.flows ?? []).filter((f) => f.sink_type === 'ssrf' && !f.sanitized).length;
}

const make = (address: string): string => `req, err := http.NewRequest("POST", ${address}, strings.NewReader(n))`;
const DO = 'client.Do(req)';

describe('#2142: Go, a value in the body of a request to a fixed address', () => {
  it.each([
    ['http.Post', 'http.Post("https://a.b/c", "text/plain", strings.NewReader(n))'],
    ['http.NewRequest', `${make('"https://a.b/c"')}\n${DO}`],
    ['a raw text', `${make('`https://a.b/c`')}\n${DO}`],
    ['http.NewRequestWithContext', `req, _ := http.NewRequestWithContext(r.Context(), "POST", "https://a.b/c", strings.NewReader(n))\n${DO}`],
    ['JSON', `d, _ := json.Marshal(map[string]string{"c": n})\nreq, _ := http.NewRequest("POST", "https://a.b/c", bytes.NewBuffer(d))\nhttp.DefaultClient.Do(req)`],
    ['a local address', `u := "https://a.b"\nu += "/c"\n${make('u')}\n${DO}`],
    ['an address set in both branches', `var u string\nif r.Method == "GET" {\n\tu = "https://a.b/c"\n} else {\n\tu = "https://a.b/d"\n}\n${make('u')}\n${DO}`],
    ['a constant of the file', `${make('api+"/login"')}\n${DO}`],
    ['a variable of the file', `${make('login')}\n${DO}`],
    ['a setting of a package', `${make('config.Endpoint')}\n${DO}`],
    ['a setting of a renamed package', `${make('strings.TrimRight(settings.Base, "/")+"/x"')}\n${DO}`],
    ['Sprintf of fixed parts', `${make('fmt.Sprintf("%s/v1/%d", config.Base, 3)')}\n${DO}`],
    ['headers, the query and a context', `${make('"https://a.b/c"')}\nif req == nil {\n\treturn\n}\nq := req.URL.Query()\nq.Set("a", "b")\nreq.URL.RawQuery = q.Encode()\nreq.Header.Set("Accept", "text/html")\nreq = req.WithContext(r.Context())\n${DO}`],
    ['a context in the call', `${make('"https://a.b/c"')}\nclient.Do(req.WithContext(r.Context()))`],
    ['a function that sets headers', `${make('"https://a.b/c"')}\nsign(req)\n${DO}`, 'func sign(q *http.Request) { q.Header.Set("A", "b") }\n'],
  ])('%s is not reported', async (_name, body, more?: string) => {
    expect(await ssrf(body, more)).toBe(0);
  });
});

describe('#2142: an address with the value in it, or one that is not seen, stays reported', () => {
  it.each([
    ['http.Post', 'http.Post(n, "text/plain", nil)'],
    ['the whole address', `${make('n')}\n${DO}`],
    ['the host', `${make('"https://"+n+"/x"')}\n${DO}`],
    ['a local', `u := "https://" + n\n${make('u')}\n${DO}`],
    ['one of two values of a local', `u := "https://a.b"\nif n != "" {\n\tu = n\n}\n${make('u')}\n${DO}`],
    ['Sprintf', `${make('fmt.Sprintf("https://%s/x", n)')}\n${DO}`],
    ['a local filled by its address', `var u string\njson.Unmarshal([]byte(n), &u)\n${make('u')}\n${DO}`],
    ['a field of a local', `in := parse(n)\n${make('in.URL')}\n${DO}`],
    ['a call', `${make('pick(n)')}\n${DO}`],
    ['a variable that the file changes', `${make('moved')}\n${DO}`],
    ['a second request of that name', `${make('"https://a.b/c"')}\nif n != "" {\n\treq, err = http.NewRequest("GET", n, nil)\n}\n${DO}`],
    ['a host set later', `${make('"https://a.b/c"')}\nreq.URL.Host = n\n${DO}`],
    ['an address set later', `${make('"https://a.b/c"')}\nreq.URL = other\n${DO}`],
    ['an address handed on', `${make('"https://a.b/c"')}\nmove(req.URL)\n${DO}`],
    ['a host set through another name', `${make('"https://a.b/c"')}\nq := req\nq.URL.Host = n\n${DO}`],
    ['a host set in a function of the file', `${make('"https://a.b/c"')}\nmove(req, n)\n${DO}`, 'func move(q *http.Request, n string) { q.URL.Host = n }\n'],
    ['a request made elsewhere', `req := build(n)\n${DO}`],
    ['a fixed and an open one on a row', `${make('"https://a.b/c"')}\nb, _ := http.NewRequest("GET", n, nil)\nclient.Do(req); client.Do(b)`],
  ])('%s', async (_name, body, more?: string) => {
    expect(await ssrf(body, more)).toBeGreaterThan(0);
  });

  it('a parameter of the function', async () => {
    const code = go('send(n, n)', `func send(u string, b string) {\n\treq, _ := http.NewRequest("POST", u, strings.NewReader(b))\n\t${DO}\n}\n`);
    const r = await analyze(code, 'a.go', 'go', {});
    expect((r.taint.sinks ?? []).filter((s) => s.type === 'ssrf')).toHaveLength(1);
  });
});
