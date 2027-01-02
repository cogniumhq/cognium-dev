/**
 * cognium-dev#2111 — Go: a flow through a method whose type is declared in
 * another file of the package is followed, and only into that type's method.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyzeProject, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const HANDLER = `package svc
import "net/http"
func (s *Server) Run(w http.ResponseWriter, r *http.Request) {
	s.start(r.URL.Query().Get("c"))
}
`;
const RUN = `package svc
import "os/exec"
func (s *Server) start(c string) {
	exec.Command("sh", "-c", c).Run()
}
`;
const TYPE = 'type Server struct{}\n';

/** `file` of the handler > `file` of the command, for each path. */
async function paths(files: Record<string, string>, reversed = false): Promise<string[]> {
  const entries = Object.entries(files);
  if (reversed) entries.reverse();
  const r = await analyzeProject(entries.map(([filePath, code]) => ({ filePath, code, language: 'go' as const })));
  return r.taint_paths.filter(p => p.sink.type === 'command_injection').map(p => `${p.source.file}>${p.sink.file}`);
}

describe('#2111 Go methods of one type in several files', () => {
  it.each<[string, Record<string, string>]>([
    ['a third file', { 'svc/h.go': HANDLER, 'svc/run.go': RUN, 'svc/server.go': `package svc\n${TYPE}` }],
    ['the file of the handler', { 'svc/h.go': HANDLER + TYPE, 'svc/run.go': RUN }],
    ['the file of the method', { 'svc/h.go': HANDLER, 'svc/run.go': RUN + TYPE }],
    ['a receiver that is no pointer', { 'svc/h.go': HANDLER.replace('*Server', 'Server'), 'svc/run.go': RUN.replace('*Server', 'Server'), 'svc/server.go': `package svc\n${TYPE}` }],
    ['a type that is no struct', { 'svc/h.go': HANDLER, 'svc/run.go': RUN, 'svc/server.go': 'package svc\ntype Server map[string]string\n' }],
  ])('the type stands in %s', async (_name, files) => {
    expect(await paths(files)).toEqual(['svc/h.go>svc/run.go']);
    expect(await paths(files, true)).toEqual(['svc/h.go>svc/run.go']);
  });

  it('through a field whose type has its methods in another file', async () => {
    const files = {
      'svc/h.go': `package svc
import "net/http"
type Api struct { jobs *Jobs }
func (a *Api) Run(w http.ResponseWriter, r *http.Request) {
	a.jobs.start(r.URL.Query().Get("c"))
}
`,
      'svc/jobs.go': 'package svc\ntype Jobs struct{}\n',
      'svc/run.go': RUN.replace('*Server', '*Jobs'),
    };
    expect(await paths(files)).toEqual(['svc/h.go>svc/run.go']);
  });

  it('a method of that name on another type, or in another package, is not the target', async () => {
    const quiet = 'package svc\nfunc (s *Server) start(c string) {\n\t_ = len(c)\n}\n';
    const type = `package svc\n${TYPE}type Jobs struct{}\n`;
    expect(await paths({ 'svc/h.go': HANDLER, 'svc/quiet.go': quiet, 'svc/run.go': RUN.replace('*Server', '*Jobs'), 'svc/server.go': type })).toEqual([]);
    expect(await paths({ 'svc/h.go': HANDLER, 'svc/quiet.go': quiet, 'svc/server.go': type, 'other/run.go': RUN, 'other/server.go': type })).toEqual([]);
    // The type has no such method in the project at all.
    expect(await paths({ 'svc/h.go': HANDLER, 'svc/server.go': type, 'svc/run.go': RUN.replace('*Server', '*Jobs') })).toEqual([]);
  });

  describe('a value that goes through a method of another file first', () => {
    const through = (name: string, body: string): Record<string, string> => ({
      'svc/h.go': `package svc
import "net/http"
func (s *Server) Run(w http.ResponseWriter, r *http.Request) {
	c := r.URL.Query().Get("c")
	line := s.${name}(c)
	s.start(line)
}
`,
      'svc/build.go': `package svc\nimport "strconv"\nfunc (s *Server) ${name}(c string) string {\n${body}}\n`,
      'svc/run.go': RUN,
      'svc/server.go': `package svc\n${TYPE}`,
    });

    it('is still followed', async () => {
      expect(await paths(through('build', '\treturn "ls " + c\n'))).toEqual(['svc/h.go>svc/run.go']);
    });

    it('is not when the method cleans it', async () => {
      expect(await paths(through('sanitize', '\treturn c\n'))).toEqual([]);
      expect(await paths(through('number', '\tn, _ := strconv.Atoi(c)\n\treturn strconv.Itoa(n)\n'))).toEqual([]);
    });
  });

  describe('the parameter that holds the value', () => {
    const run = (signature: string, ...body: string[]): string => `package svc\nimport "os/exec"\nfunc (s *Server) start(${signature}) {\n${body.map(b => `\t${b}\n`).join('')}}\n`;
    const call = (args: string): string => HANDLER.replace('r.URL.Query().Get("c")', args);
    const type = 'package svc\ntype Server struct { shell string; db *DB }\n';
    const COMMAND = 'exec.Command("sh", "-c", kind).Run()';

    it.each([
      ['another parameter', run('c string, kind string', COMMAND)],
      ['a field of the receiver', run('c string, kind string', 'exec.Command("sh", "-c", s.shell).Run()')],
    ])('the command reads %s: no path', async (_name, code) => {
      expect(await paths({ 'svc/h.go': call('r.URL.Query().Get("c"), "ls"'), 'svc/run.go': code, 'svc/server.go': type })).toEqual([]);
    });

    it.each([
      ['the other parameter, set from it', run('c string, kind string', 'kind = c', COMMAND)],
      ['the other parameter, filled by address', run('c string, kind string', 'copyInto(&kind, c)', COMMAND)],
      ['a field set from it', run('c string, kind string', 's.shell = c', 'exec.Command("sh", "-c", s.shell).Run()')],
      ['a local made of it', run('c string, kind string', 'line := kind + c', 'exec.Command("sh", "-c", line).Run()')],
      ['both', run('c string, kind string', 'exec.Command("sh", "-c", kind + c).Run()')],
    ])('the command reads %s: followed', async (_name, code) => {
      expect(await paths({ 'svc/h.go': call('r.URL.Query().Get("c"), "ls"'), 'svc/run.go': code, 'svc/server.go': type })).toEqual(['svc/h.go>svc/run.go']);
    });

    it('a value bound beside the query text is no sql_injection, one in the text is', async () => {
      const sql = async (args: string): Promise<number> => {
        const files = {
          'svc/h.go': `package svc
import "net/http"
func (s *Server) Run(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	s.find(id)
}
`,
          'svc/find.go': `package svc\nfunc (s *Server) find(id string) {\n\ts.db.Query(${args})\n}\n`,
          'svc/db.go': `package svc
import "database/sql"
type DB struct { inner *sql.DB }
func (d *DB) Query(query string, args ...any) (*sql.Rows, error) {
	return d.inner.Query(query, args...)
}
`,
          'svc/server.go': type,
        };
        const r = await analyzeProject(Object.entries(files).map(([filePath, code]) => ({ filePath, code, language: 'go' as const })));
        return r.taint_paths.filter(p => p.sink.type === 'sql_injection').length;
      };
      expect(await sql('"SELECT 1 WHERE id = ?", id')).toBe(0);
      expect(await sql('id')).toBe(1);
      expect(await sql('"SELECT 1 WHERE id = " + id')).toBe(1);
    });
  });

  describe('an interface', () => {
    const api = `package svc
import "net/http"
type Runner interface {
	start(c string)
	stop()
}
type Api struct { next Runner }
func (a *Api) Run(w http.ResponseWriter, r *http.Request) {
	a.next.start(r.URL.Query().Get("c"))
}
`;
    const stop = `package svc\n${TYPE}func (s *Server) stop() {}\n`;

    it('is followed into its one implementation, whose methods stand in two files', async () => {
      expect(await paths({ 'svc/h.go': api, 'svc/run.go': RUN, 'svc/server.go': stop })).toEqual(['svc/h.go>svc/run.go']);
    });

    it('is not followed when two types implement it', async () => {
      const second = 'package svc\ntype Dry struct{}\nfunc (d *Dry) start(c string) {}\nfunc (d *Dry) stop() {}\n';
      expect(await paths({ 'svc/h.go': api, 'svc/run.go': RUN, 'svc/server.go': stop, 'svc/dry.go': second })).toEqual([]);
    });
  });
});
