/**
 * #2154 — Go: a request value handed to one parameter of a function is not
 * reported at a sink that reads another parameter.
 *
 * SAST regression fixture: the functions that must be found are vulnerable on purpose.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => {
  await initAnalyzer();
});

/** The flows when a handler calls `func run(label string, cmd string)` with `body`. */
async function flowsOf(body: string, call = 'run(n, "date")', signature = 'label string, cmd string'): Promise<string[]> {
  const code = `package main

import (
	"database/sql"
	"fmt"
	"log"
	"net/http"
	"os/exec"
	"strings"
)

func run(${signature}) {
${body}
}

func handler(w http.ResponseWriter, r *http.Request) {
	n := r.FormValue("n")
	${call}
}
`;
  const ir = await analyze(code, 'main.go', 'go');
  return (ir.taint.flows ?? []).map(f => f.sink_type).filter(t => t === 'command_injection' || t === 'sql_injection');
}

const shell = (what: string): string => `exec.Command("sh", "-c", ${what}).Run()`;

describe('#2154: a value for a parameter that the sink does not read', () => {
  it.each([
    shell('cmd'),
    `log.Println(label)\n${shell('cmd')}`,
    `if label == "a" {\n\tcmd = "x"\n}\n${shell('cmd')}`,
    `c := "ls " + cmd\n${shell('c')}`,
    `if err := ${shell('cmd')}; err != nil {\n\tlog.Println(label, err)\n}`,
    `go func() {\n\tlog.Println(label)\n\t${shell('cmd')}\n}()`,
    `parts := strings.Split(label, ",")\nlog.Println(parts)\n${shell('cmd')}`,
    'db.Query("SELECT a FROM t WHERE x = "+cmd, label)',
  ])('is not reported: %s', async body => {
    expect(await flowsOf(body)).toEqual([]);
    expect(await flowsOf(body, 'run(n, other)')).toEqual([]);
    expect(await flowsOf(body, 'run("a", n)')).toHaveLength(1);
    expect(await flowsOf(body, 'run(n, n)')).toHaveLength(1);
    expect(await flowsOf(body, 'run(n, "ls "+n)')).toHaveLength(1);
  });
});

describe('#2154: a value that the sink may read is reported', () => {
  it.each([
    shell('label'),
    `c := "ls " + label\n${shell('c')}`,
    `cmd = cmd + label\n${shell('cmd')}`,
    `var c string\nc = label\n${shell('c')}`,
    `var c = "ls " + label\n${shell('c')}`,
    `a, b := "ls ", label\n${shell('a + b')}`,
    `var sb strings.Builder\nsb.WriteString(label)\n${shell('sb.String()')}`,
    `var sb strings.Builder\nfmt.Fprintf(&sb, "ls %s", label)\n${shell('sb.String()')}`,
    `for _, p := range strings.Split(label, ",") {\n\t${shell('p')}\n}`,
    `m := map[string]string{}\nm["a"] = label\n${shell('m["a"]')}`,
    'args := []string{"-c"}\nargs = append(args, label)\nexec.Command("sh", args...).Run()',
    `o := &options{}\no.cmd = label\n${shell('o.cmd')}`,
    `o := options{\n\tcmd: label,\n}\n${shell('o.cmd')}`,
    `o := newOptions()\nfill(o, label)\n${shell('o.cmd')}`,
    `p := &cmd\n*p = label\n${shell('*p')}`,
    `f := func() string { return label }\n${shell('f()')}`,
    `ch := make(chan string, 1)\nch <- label\nc := <-ch\n${shell('c')}`,
    `ch := make(chan string, 1)\nch <- label\nselect {\ncase c := <-ch:\n\t${shell('c')}\n}`,
    `var x any = label\nswitch v := x.(type) {\ncase string:\n\t${shell('v')}\n}`,
    `c := ""\nfor i := 0; i < 2; i++ {\n\t${shell('c')}\n\tc = label\n}`,
    'exec.Command(\n\t"sh",\n\t"-c",\n\tlabel,\n).Run()',
    `go func() {\n\t${shell('label')}\n}()`,
    `if ${shell('label')} != nil {\n\treturn\n}`,
    'db.Query("SELECT a FROM t WHERE x = "+label, cmd)',
  ])('%s', async body => {
    expect(await flowsOf(body)).toHaveLength(1);
  });

  it('in the rest of the arguments', async () => {
    const body = 'exec.Command("sh", args...).Run()';
    expect(await flowsOf(body, 'run("a", "-c", n)', 'label string, args ...string')).toHaveLength(1);
    expect(await flowsOf(shell('label'), 'run(n, "a", "b")', 'label string, args ...string')).toHaveLength(1);
  });
});
