/**
 * #2141 — Go: a request value in a local is followed into a function of the
 * file as part of a longer text, and through a second function.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => {
  await initAnalyzer();
});

const file = (body: string, more = ''): string => `package main
import (
	"fmt"
	"net/http"
	"os/exec"
	"strconv"
	"strings"
)
func run(cmd string) {
	exec.Command("sh", "-c", cmd).Run()
}
func two(label string, cmd string) {
	exec.Command("sh", "-c", cmd).Run()
}
func pass(t string) {
	run(t)
}
${more}
func h(w http.ResponseWriter, r *http.Request) {
	n := r.FormValue("n")
	${body}
}
`;

/** The flows into the command, as source and sink lines of text. */
async function commands(body: string, more = ''): Promise<string[]> {
  const code = file(body, more);
  const lines = code.split('\n');
  const flows = ((await analyze(code, 'main.go', 'go')).taint.flows ?? []).filter(f => f.sink_type === 'command_injection');
  return flows.map(f => `${f.source_type}: ${lines[f.source_line - 1]!.trim()} -> ${f.sink_line}`);
}
const FOUND = ['http_param: n := r.FormValue("n") -> 10'];

describe('#2141 a request value in a local, handed to a function', () => {
  it.each([
    'run(n)',
    'run("ls " + n)',
    'run(fmt.Sprintf("ls %s", n))',
    'run(strings.TrimSpace(n))',
    'run(fmt.Sprintf(\n\t\t"ls %s",\n\t\tn,\n\t))',
    'go run("ls " + n)',
    'pass(n)',
    'pass("ls " + n)',
    'c := strings.ToLower(n)\n\trun("ls " + c)',
    'c := "ls "\n\tc += n\n\tpass(c)',
    'n = strings.TrimSpace(n)\n\tpass(n)',
    'if n == "" {\n\t\tn = "."\n\t}\n\trun("ls " + n)',
    'run("ls " + n)\n\trun("cat " + n)',
  ])('%s', async body => {
    expect(await commands(body)).toEqual(FOUND);
  });

  it('through three functions', async () => {
    expect(await commands('start(n)', 'func start(s string) {\n\tpass("ls " + s)\n}')).toEqual(FOUND);
  });

  it.each([
    'run("date")\n\tfmt.Fprint(w, len(n))',
    'two("x" + n, "date")',
    'run("ls " + clean(n))',
    'run("ls " + strconv.Itoa(len(n)))',
    'run("ls " + names[n])',
    'n = "date"\n\trun("ls " + n)',
    'n, err := strconv.Atoi(n)\n\trun(fmt.Sprint(n, err))',
    'if !known(n) {\n\t\treturn\n\t}\n\trun("ls " + n)',
    'c := strings.ToLower(n)\n\tif !known(n) {\n\t\treturn\n\t}\n\trun("ls " + c)',
    'replace(&n)\n\trun("ls " + n)',
    'run("ls " + opts.n)',
  ])('quiet: %s', async body => {
    expect(await commands(body)).toEqual([]);
  });

  it('quiet: the second function gets, or uses, something else', async () => {
    expect(await commands('other(n)', 'func other(s string) {\n\trun("date")\n\tfmt.Println(s)\n}')).toEqual([]);
    expect(await commands('other(n)', 'func other(s string) {\n\ts = "date"\n\trun(s)\n}')).toEqual([]);
    expect(await commands('other(n)', 'func other(s string) {\n\tif !known(s) {\n\t\treturn\n\t}\n\trun(s)\n}')).toEqual([]);
  });
});
