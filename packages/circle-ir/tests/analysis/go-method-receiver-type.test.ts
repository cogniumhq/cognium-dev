/**
 * Go: a method call across files resolves by the receiver's static type.
 *
 * `s.next.Add(v)` calls `Add` of the type of `s.next` — read from the
 * method's receiver and the struct's field — not whichever project method of
 * that name the scan saw first. Two types of one package may each declare
 * `Add`; the result must not depend on file order. When the receiver's type
 * is not known, the call is not followed. A plain call (`add(v)`) names a
 * package function, never a method.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyzeProject } from '../../src/analyzer.js';

type Project = Awaited<ReturnType<typeof analyzeProject>>;
type GoFile = { filePath: string; language: 'go'; code: string };

const go = (filePath: string, lines: string[]): GoFile => ({ filePath, language: 'go', code: lines.join('\n') });

/** `source -> sink file:line` of every command-injection path. */
const cmdPaths = (r: Project): string[] =>
  (r.taint_paths ?? [])
    .filter(p => p.sink.type === 'command_injection')
    .map(p => `${p.source.file}:${p.source.line}->${p.sink.file}:${p.sink.line}`);

const handler = (setup: string, call: string): GoFile => go('svc/handler.go', [
  'package svc',
  '',
  'import "net/http"',
  '',
  'func Handle(w http.ResponseWriter, r *http.Request) {',
  `\t${setup}`,
  `\t${call}`,
  '}',
]);

/** Keeps the value in memory: no sink. */
const notes = go('svc/notes.go', [
  'package svc',
  '',
  'type Notes struct {',
  '\tentries []string',
  '}',
  '',
  'func (n *Notes) Add(v string) {',
  '\tn.entries = append(n.entries, v)',
  '}',
]);

/** Runs what it is given: a command-injection sink. */
const shellFile = go('svc/shell.go', [
  'package svc',
  '',
  'import "os/exec"',
  '',
  'type Shell struct{}',
  '',
  'func (j *Shell) Add(v string) {',
  '\texec.Command("sh", "-c", v).Run()',
  '}',
]);

const front = (fieldType: string, body: string[] = ['\ts.next.Add(v)']): GoFile => go('svc/front.go', [
  'package svc',
  '',
  'type Front struct {',
  `\tnext ${fieldType}`,
  '}',
  '',
  'func (s *Front) Submit(v string) {',
  ...body,
  '}',
]);

const FRONT_CALL = handler('s := &Front{}', 's.Submit(r.URL.Query().Get("v"))');

beforeAll(async () => {
  await initAnalyzer();
});

describe('Go method calls resolve by receiver type', () => {
  it('negative: the field holds the type without a sink, in either file order', async () => {
    const orders: GoFile[][] = [
      [FRONT_CALL, front('*Notes'), notes, shellFile],
      [FRONT_CALL, front('*Notes'), shellFile, notes],
      [shellFile, notes, front('*Notes'), FRONT_CALL],
    ];
    for (const files of orders) expect(cmdPaths(await analyzeProject(files))).toEqual([]);
  });

  it('the field holds the type with the sink, in either file order', async () => {
    for (const files of [[FRONT_CALL, front('*Shell'), notes, shellFile], [FRONT_CALL, front('*Shell'), shellFile, notes]]) {
      expect(cmdPaths(await analyzeProject(files))).toEqual(['svc/handler.go:7->svc/shell.go:8']);
    }
  });

  it('negative: two same-named methods in one file, the receiver typed as the safe one', async () => {
    const both = go('svc/kinds.go', [
      'package svc',
      '',
      'import "os/exec"',
      '',
      'type Shell struct{}',
      '',
      'func (j *Shell) Add(v string) {',
      '\texec.Command("sh", "-c", v).Run()',
      '}',
      '',
      'type Notes struct {',
      '\tentries []string',
      '}',
      '',
      'func (n *Notes) Add(v string) {',
      '\tn.entries = append(n.entries, v)',
      '}',
    ]);
    expect(cmdPaths(await analyzeProject([FRONT_CALL, front('*Notes'), both]))).toEqual([]);
    expect(cmdPaths(await analyzeProject([FRONT_CALL, front('*Shell'), both]))).toEqual(['svc/handler.go:7->svc/kinds.go:8']);
  });

  it('the receiver type read from a parameter, a constructor result and a local', async () => {
    const ctor = go('svc/new.go', ['package svc', '', 'func NewShell() (*Shell, error) {', '\treturn &Shell{}, nil', '}']);
    for (const call of [
      handler('j := &Shell{}', 'j.Add(r.URL.Query().Get("v"))'),
      handler('j, _ := NewShell()', 'j.Add(r.URL.Query().Get("v"))'),
      handler('var j Shell', 'j.Add(r.URL.Query().Get("v"))'),
    ]) {
      expect(cmdPaths(await analyzeProject([call, notes, shellFile, ctor]))).toEqual(['svc/handler.go:7->svc/shell.go:8']);
    }
    const viaParam = go('svc/handler.go', [
      'package svc',
      '',
      'import "net/http"',
      '',
      'func Handle(w http.ResponseWriter, r *http.Request) {',
      '\trun(&Shell{}, r.URL.Query().Get("v"))',
      '}',
    ]);
    const run = go('svc/run.go', ['package svc', '', 'func run(j *Shell, v string) {', '\tj.Add(v)', '}']);
    expect(cmdPaths(await analyzeProject([viaParam, run, notes, shellFile]))).toEqual(['svc/handler.go:6->svc/shell.go:8']);
    const runNotes = go('svc/run.go', ['package svc', '', 'func run(j *Notes, v string) {', '\tj.Add(v)', '}']);
    expect(cmdPaths(await analyzeProject([viaParam, runNotes, notes, shellFile]))).toEqual([]);
  });

  it('an interface field with one implementation calls that implementation', async () => {
    const adder = go('svc/adder.go', ['package svc', '', 'type Adder interface {', '\tAdd(v string)', '}']);
    expect(cmdPaths(await analyzeProject([FRONT_CALL, front('Adder'), adder, shellFile])))
      .toEqual(['svc/handler.go:7->svc/shell.go:8']);
  });

  it('negative: an interface field with two implementations is not followed', async () => {
    const adder = go('svc/adder.go', ['package svc', '', 'type Adder interface {', '\tAdd(v string)', '}']);
    expect(cmdPaths(await analyzeProject([FRONT_CALL, front('Adder'), adder, notes, shellFile]))).toEqual([]);
  });

  it('negative: a receiver whose type is not known is not followed', async () => {
    // The value comes out of a method call; its type is not read.
    const svc = front('*Shell', ['\tnext := s.pick()', '\tnext.Add(v)']);
    expect(cmdPaths(await analyzeProject([FRONT_CALL, svc, shellFile]))).toEqual([]);
  });

  it('negative: a standard library receiver is not a project method of the same name', async () => {
    const buf = handler('var b bytes.Buffer', 'b.WriteString(r.URL.Query().Get("v"))').code
      .replace('import "net/http"', 'import (\n\t"bytes"\n\t"net/http"\n)');
    const writer = go('svc/writer.go', [
      'package svc',
      '',
      'import "os/exec"',
      '',
      'type Writer struct{}',
      '',
      'func (w *Writer) WriteString(v string) {',
      '\texec.Command("sh", "-c", v).Run()',
      '}',
    ]);
    expect(cmdPaths(await analyzeProject([{ filePath: 'svc/handler.go', language: 'go', code: buf }, writer]))).toEqual([]);
  });

  it('negative: a plain call names a package function, not a method of that name', async () => {
    const plain = handler('_ = w', 'Add(r.URL.Query().Get("v"))');
    expect(cmdPaths(await analyzeProject([plain, shellFile]))).toEqual([]);
  });

  it('a method of a type in an imported project package', async () => {
    const h = go('api/handler.go', [
      'package api',
      '',
      'import (',
      '\t"net/http"',
      '',
      '\t"example.com/app/svc"',
      ')',
      '',
      'type API struct {',
      '\tshell *svc.Shell',
      '}',
      '',
      'func (a *API) Handle(w http.ResponseWriter, r *http.Request) {',
      '\ta.shell.Add(r.URL.Query().Get("v"))',
      '}',
    ]);
    expect(cmdPaths(await analyzeProject([h, notes, shellFile]))).toEqual(['api/handler.go:14->svc/shell.go:8']);
  });
});
