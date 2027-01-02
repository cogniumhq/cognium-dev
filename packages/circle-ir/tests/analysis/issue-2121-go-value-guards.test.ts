/**
 * #2121 — Go: a value that is checked against fixed values or a strict pattern
 * is not reported below the check, and everything less than that still is.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => {
  await initAnalyzer();
});

const SQL = 'db.Query("SELECT * FROM t WHERE a = \'" + v + "\'")';
const SHELL = 'exec.Command("sh", "-c", "ls "+v).Run()';
const FILE = 'os.ReadFile("/data/" + v)';
const FETCH = 'http.Get("https://" + v + "/x")';
const PAGE = 'fmt.Fprintf(w, "<b>%s</b>", v)';
const STOP = '{\n\t\treturn\n\t}';

const file = (body: string): string => `package main
import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"github.com/google/uuid"
)
var word = regexp.MustCompile("^[a-z0-9_-]+$")
var raw = regexp.MustCompile(\`^\\w{1,20}$\`)
var dotted = regexp.MustCompile(\`^[\\w./-]+$\`)
var either = regexp.MustCompile("^(?:asc|desc)$")
var loose = regexp.MustCompile("[a-z]+")
var open = regexp.MustCompile("^[a-z]+")
var any = regexp.MustCompile("^.*$")
var not = regexp.MustCompile("^[^;]+$")
var ends = regexp.MustCompile("^asc|desc$")
var lines = regexp.MustCompile("(?m)^[a-z]+$")
var spaces = regexp.MustCompile("^[a-z ]+$")
var allowed = map[string]bool{"a": true}
var formats = map[string]struct{}{"a": {}}
var names = []string{"a", "b"}
var db *sql.DB
func Run(w http.ResponseWriter, r *http.Request) {
	v := r.FormValue("c")
	u := r.FormValue("u")
	${body}
}
`;

async function types(body: string): Promise<string[]> {
  const flows = (await analyze(file(body), 'main.go', 'go')).taint.flows ?? [];
  return [...new Set(flows.map(f => f.sink_type))].filter(t => t !== 'external_taint_escape').sort();
}

describe('#2121 Go checks that are credited', () => {
  const CHECKS: [string, string][] = [
    ['a compiled pattern', `if !word.MatchString(v) ${STOP}`],
    ['a raw pattern', `if !raw.MatchString(v) ${STOP}`],
    ['a pattern of fixed words', `if !either.MatchString(v) ${STOP}`],
    ['a pattern written in place', `if !regexp.MustCompile("^[a-z]+$").MatchString(v) ${STOP}`],
    ['a pattern on the bytes', `if !word.Match([]byte(v)) ${STOP}`],
    ['regexp.MatchString in the header', `if ok, _ := regexp.MatchString("^[a-z]+$", v); !ok ${STOP}`],
    ['regexp.MatchString on the line above', `ok, _ := regexp.MatchString("^[a-z]+$", v)\n\tif !ok ${STOP}`],
    ['a map of allowed values', `if !allowed[v] ${STOP}`],
    ['a look-up in the header', `if _, ok := formats[v]; !ok ${STOP}`],
    ['a look-up on the line above', `_, ok := formats[v]\n\tif !ok ${STOP}`],
    ['a list', `if !slices.Contains(names, v) ${STOP}`],
    ['a list written in place', `if !slices.Contains([]string{"a", "b"}, v) ${STOP}`],
    ['a local list', `kinds := []string{"a", "b"}\n\tif !slices.Contains(kinds, v) ${STOP}`],
    ['comparisons', `if v != "a" && v != "b" ${STOP}`],
    ['negated comparisons', `if !(v == "a" || v == "b") ${STOP}`],
    ['a switch', 'switch v {\n\tcase "a", "b":\n\tcase "c":\n\tdefault:\n\t\treturn\n\t}'],
    ['a parsed number', `if _, err := strconv.Atoi(v); err != nil ${STOP}`],
    ['a parsed id', `if _, err := uuid.Parse(v); err != nil ${STOP}`],
    ['one reason of several', `if r.Method != "POST" || !word.MatchString(v) ${STOP}`],
    ['a check that lets an empty value pass', `if v != "" && !word.MatchString(v) ${STOP}`],
    ['an answer before the return', 'if !word.MatchString(v) {\n\t\thttp.Error(w, "bad", 400)\n\t\treturn\n\t}'],
    ['a log.Fatal', 'if !word.MatchString(v) {\n\t\tlog.Fatalf("bad")\n\t}'],
  ];

  it.each(CHECKS)('%s', async (_, check) => {
    for (const sink of [SQL, SHELL, FILE, PAGE]) expect([sink, await types(`${check}\n\t${sink}`)]).toEqual([sink, []]);
  });

  it('inside the block of the check written the other way round', async () => {
    for (const check of ['word.MatchString(v)', 'allowed[v]', 'v == "a" || v == "b"', 'u != "" && slices.Contains(names, v)', '_, ok := formats[v]; ok']) {
      expect([check, await types(`if ${check} {\n\t\t${SQL}\n\t}`)]).toEqual([check, []]);
    }
    expect(await types(`if !word.MatchString(v) {\n\t\thttp.Error(w, "bad", 400)\n\t} else {\n\t\t${SQL}\n\t}`)).toEqual([]);
    expect(await types(`switch v {\n\tcase "a", "b":\n\t\t${SQL}\n\t}`)).toEqual([]);
  });

  it('follows the value into a name made of it', async () => {
    expect(await types(`if !word.MatchString(v) ${STOP}\n\tq := "SELECT * FROM " + v\n\tdb.Query(q)`)).toEqual([]);
  });

  it('is not confused by what stands beside the value', async () => {
    const check = `if !word.MatchString(v) ${STOP}`;
    for (const sink of [
      'rows, err := db.QueryContext(r.Context(), "SELECT * FROM " + v)\n\t_, _ = rows, err',
      'db.Query(fmt.Sprintf("SELECT * FROM %s", strings.ToLower(v)))',
      'if _, err := db.Exec("DELETE FROM " + v); err != nil {\n\t\treturn\n\t}',
      'if v != "" && u == "x" {\n\t\tdb.Query("SELECT * FROM " + v)\n\t}',
      'func() {\n\t\tdb.Query("SELECT * FROM " + v)\n\t}()',
    ]) expect([sink, await types(`${check}\n\t${sink}`)]).toEqual([sink, []]);
  });

  it('covers a statement over several lines', async () => {
    expect(await types(`if !word.MatchString(v) ${STOP}\n\tdb.Query(\n\t\t"SELECT * FROM "+v,\n\t)`)).toEqual([]);
  });

  it('clears two values that are both checked', async () => {
    expect(await types(`if !word.MatchString(v) || !allowed[u] ${STOP}\n\tdb.Query("SELECT " + v + " FROM " + u)`)).toEqual([]);
  });
});

describe('#2121 Go checks that are not enough', () => {
  it.each([
    ['a pattern without anchors', `if !loose.MatchString(v) ${STOP}`],
    ['a pattern with one anchor', `if !open.MatchString(v) ${STOP}`],
    ['a pattern of anything', `if !any.MatchString(v) ${STOP}`],
    ['a pattern that only leaves something out', `if !not.MatchString(v) ${STOP}`],
    ['alternatives with one anchor each', `if !ends.MatchString(v) ${STOP}`],
    ['anchors that stand for lines', `if !lines.MatchString(v) ${STOP}`],
    ['a pattern that admits spaces', `if !spaces.MatchString(v) ${STOP}`],
    ['a pattern from elsewhere', `re := regexp.MustCompile(os.Getenv("RE"))\n\tif !re.MatchString(v) ${STOP}`],
    ['a block that goes on', 'if !word.MatchString(v) {\n\t\tlog.Println("odd")\n\t}'],
    ['a block that returns sometimes', 'if !word.MatchString(v) {\n\t\tif u == "" {\n\t\t\treturn\n\t\t}\n\t}'],
    ['the wrong way round', `if word.MatchString(v) ${STOP}`],
    ['a check of another value', `if !word.MatchString(u) ${STOP}`],
    ['two conditions that must both fail', `if !word.MatchString(v) && u == "x" ${STOP}`],
    ['comparisons with values that are refused', `if v == "a" || v == "b" ${STOP}`],
    ['comparisons of two values', `if v != "a" && u != "b" ${STOP}`],
    ['a comparison with a variable', `if v != u ${STOP}`],
    ['a list of other values', `kinds := strings.Split(u, ",")\n\tif !slices.Contains(kinds, v) ${STOP}`],
    ['a map filled with values', `seen := map[string]bool{u: true}\n\tif _, ok := seen[v]; !ok ${STOP}`],
    ['a map of no known meaning', `if _, ok := sessions[v]; !ok ${STOP}`],
    ['a switch that goes on', 'switch v {\n\tcase "a", "b":\n\tdefault:\n\t\tlog.Println("odd")\n\t}'],
    ['a switch without a default', 'switch v {\n\tcase "a", "b":\n\t}'],
    ['a switch with a variable case', 'switch v {\n\tcase "a", u:\n\tdefault:\n\t\treturn\n\t}'],
    ['a switch whose default breaks', 'switch v {\n\tcase "a":\n\tdefault:\n\t\tbreak\n\t}'],
    ['a value assigned again', `if !word.MatchString(v) ${STOP}\n\tv = r.FormValue("d")`],
    ['a check inside another block', `if u == "x" {\n\t\tif !word.MatchString(v) {\n\t\t\treturn\n\t\t}\n\t}`],
    ['a check in a closure', `check := func() {\n\t\tif !word.MatchString(v) {\n\t\t\treturn\n\t\t}\n\t}\n\tcheck()`],
    ['a check in a comment', `// if !word.MatchString(v) { return }`],
    ['a check of the error of something else', `_, err := os.Stat(v)\n\tif err != nil ${STOP}`],
    ['a check of an error of another line', `if _, err := strconv.Atoi(u); err != nil ${STOP}`],
  ])('%s', async (_, check) => {
    expect(await types(`${check}\n\t${SQL}`)).toEqual(['sql_injection']);
  });

  it('the line of the check is not below it', async () => {
    expect(await types(`${SQL}\n\tif !word.MatchString(v) ${STOP}`)).toEqual(['sql_injection']);
  });

  it('a value assigned again later in a loop', async () => {
    expect(await types(`if !word.MatchString(v) ${STOP}\n\tfor i := 0; i < 2; i++ {\n\t\t${SQL}\n\t\tv = r.FormValue("d")\n\t}`)).toEqual(['sql_injection']);
  });

  it('another value in the same statement', async () => {
    expect(await types(`if !word.MatchString(v) ${STOP}\n\tdb.Query("SELECT " + v + " FROM " + u)`)).toEqual(['sql_injection']);
    expect(await types(`if !word.MatchString(v) ${STOP}\n\tdb.Query(\n\t\t"SELECT "+v+\n\t\t" FROM "+u,\n\t)`)).toEqual(['sql_injection']);
  });

  it('a value of the sender read in the same statement', async () => {
    const check = `if !word.MatchString(v) ${STOP}`;
    expect(await types(`${check}\n\tdb.Query("SELECT " + v + " FROM " + r.FormValue("d"))`)).toEqual(['sql_injection']);
    expect(await types(`${check}\n\td := r.FormValue(v)\n\tdb.Query("SELECT " + d)`)).toEqual(['sql_injection']);
    expect(await types(`${check}\n\td := r.FormValue("x" + v)\n\tdb.Query("SELECT " + d)`)).toEqual(['sql_injection']);
    expect(await types(`${check}\n\tq := v + r.URL.Query().Get("d")\n\tdb.Query(q)`)).toEqual(['sql_injection']);
    expect(await types(`${check}\n\tdb.Query("SELECT " + v + " FROM " + other(u))`)).toEqual(['sql_injection']);
  });

  it('a check that ends before the use', async () => {
    expect(await types(`if word.MatchString(v) {\n\t\tlog.Println("fine")\n\t}\n\t${SQL}`)).toEqual(['sql_injection']);
    expect(await types(`if word.MatchString(v) {\n\t\tlog.Println("fine")\n\t} else {\n\t\t${SQL}\n\t}`)).toEqual(['sql_injection']);
    expect(await types(`if !word.MatchString(v) ${STOP}\n\tfill(&v)\n\t${SQL}`)).toEqual(['sql_injection']);
  });

  it('a word as the program or the host', async () => {
    const check = `if !word.MatchString(v) ${STOP}`;
    expect(await types(`${check}\n\texec.Command(v).Run()`)).toEqual(['command_injection']);
    expect(await types(`${check}\n\texec.Command("sh", "-c", v+" x").Run()`)).toEqual(['command_injection']);
    expect(await types(`${check}\n\t${FETCH}`)).toEqual(['ssrf']);
    expect(await types(`if !allowed[v] ${STOP}\n\texec.Command("sh", "-c", v).Run()`)).toEqual([]);
  });

  it('a pattern with dots and slashes, for a path', async () => {
    const check = `if !dotted.MatchString(v) ${STOP}`;
    expect(await types(`${check}\n\t${FILE}`)).toEqual(['path_traversal']);
    expect(await types(`${check}\n\tp := "/data/" + v\n\tos.ReadFile(p)`)).toEqual(['path_traversal']);
    expect(await types(`${check}\n\t${SQL}`)).toEqual([]);
  });

  it('an address, for a request', async () => {
    const check = `if net.ParseIP(v) == nil ${STOP}`;
    expect(await types(`${check}\n\t${SHELL}`)).toEqual([]);
    expect(await types(`${check}\n\thttp.Get("http://" + v)`)).toEqual(['ssrf']);
  });
});

describe('#2121 a list that the request fills is no list of allowed values', () => {
  const inFile = async (declarations: string, body: string): Promise<string[]> => {
    const code = file(body).replace('func Run(', () => `${declarations}\nfunc Run(`);
    const flows = (await analyze(code, 'main.go', 'go')).taint.flows ?? [];
    return [...new Set(flows.map(f => f.sink_type))].filter(t => t !== 'external_taint_escape').sort();
  };

  it.each([
    ['m := map[string]bool{}\n\tm[u] = true', 'if !m[v] {\n\t\treturn\n\t}'],
    ['m := map[string]bool{}\n\tm[u] = true', 'if _, ok := m[v]; !ok {\n\t\treturn\n\t}'],
    ['m := map[string]bool{"a": true}\n\tm[strings.TrimSpace(u)] = true', 'if !m[v] {\n\t\treturn\n\t}'],
    ['m := map[string]int{"a": 1}\n\tm[u]++', 'if _, ok := m[v]; !ok {\n\t\treturn\n\t}'],
    ['m := map[string]bool{"a": true}\n\tfill(m, u)', 'if !m[v] {\n\t\treturn\n\t}'],
    ['m := map[string]bool{"a": true}\n\tn := m\n\tn[u] = true', 'if !m[v] {\n\t\treturn\n\t}'],
    ['known := []string{"a"}\n\tknown = append(known, u)', 'if !slices.Contains(known, v) {\n\t\treturn\n\t}'],
    ['allowed[u] = true', 'if !allowed[v] {\n\t\treturn\n\t}'],
    ['allowed[r.FormValue("x")] = true', 'if !allowed[v] {\n\t\treturn\n\t}'],
    ['name := strings.ToLower(u)\n\tallowed[name] = true', 'if _, ok := allowed[v]; !ok {\n\t\treturn\n\t}'],
  ])('%s', async (fill, check) => {
    expect(await types(`${fill}\n\t${check}\n\t${SHELL}`)).toEqual(['command_injection']);
  });

  it('also when another function fills it', async () => {
    const add = 'func Add(w http.ResponseWriter, r *http.Request) {\n\tname := r.FormValue("n")\n\tvalidNames[name] = true\n}';
    const list = 'var validNames = make(map[string]bool)';
    const check = `if !validNames[v] ${STOP}\n\t${SHELL}`;
    expect(await inFile(`${list}\n${add}`, check)).toEqual(['command_injection']);
    expect(await inFile(list, check)).toEqual([]);
  });

  it('keeps the credit for a list the program fills', async () => {
    expect(await types(`m := map[string]bool{}\n\tm["a"] = true\n\tif !m[v] ${STOP}\n\t${SHELL}`)).toEqual([]);
    expect(await types(`m := map[string]bool{"a": true}\n\tlog.Println(len(m))\n\tif !m[v] ${STOP}\n\t${SHELL}`)).toEqual([]);
    const init = 'var allowedTools = map[string]bool{}\nfunc init() {\n\tfor _, t := range names {\n\t\tallowedTools[t] = true\n\t}\n}';
    expect(await inFile(init, `if !allowedTools[v] ${STOP}\n\t${SHELL}`)).toEqual([]);
  });
});
