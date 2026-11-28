/**
 * Python: taint follows a call into a helper defined in another module.
 *
 * `from . import export, search` then `search.run_search(q)`, and
 * `from pkg.mod import fn` then `fn(x)`, resolved by method name alone: the
 * first project function of that name won, so `export.archive(target)` called
 * from a view that is itself named `archive` resolved to the view. A call
 * through an import now resolves to the function of the imported module
 * (relative imports from the caller's package, absolute ones by path suffix,
 * re-imports in `__init__.py` followed). A parameter of the helper, or a local
 * the helper derives from one, must reach the sink's arguments, and the
 * caller's value must reach the call without a sanitizer for that sink type.
 * A database-result source chained on the sink call's own result
 * (`db.session.execute(q).fetchall()`) no longer makes a flow into that call.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyzeProject, initAnalyzer, analyze } from '../../src/analyzer.js';

type Project = Awaited<ReturnType<typeof analyzeProject>>;
type File = { filePath: string; language: 'python'; code: string };

const py = (filePath: string, lines: string[]): File => ({ filePath, language: 'python', code: lines.join('\n') });
const paths = (r: Project, type: string) =>
  (r.taint_paths ?? []).filter(p => p.sink.type === type).map(p => `${p.source.file}:${p.source.line} -> ${p.sink.file}:${p.sink.line}`);

beforeAll(async () => {
  await initAnalyzer();
});

const views = py('app/api/views.py', [
  'import shlex',
  'from flask import Blueprint, request',
  '',
  'from . import export, search',
  '',
  'bp = Blueprint("api", __name__)',
  '',
  '@bp.route("/search")',
  'def do_search():',
  '    term = request.args.get("q", "")',
  '    label = request.args.get("label")',
  '    rows = search.run_search(term)',
  '    search.log_label(label or search.DEFAULT_LABEL)',
  '    return {"rows": rows}',
  '',
  '@bp.route("/reports/<slug>")',
  'def report(slug):',
  '    name = request.args.get("name", "report.csv")',
  '    return export.read_report(slug, name)',
  '',
  '@bp.route("/archive", methods=["POST"])',
  'def archive():',
  '    target = request.form["target"]',
  '    export.archive(target)',
  '    export.archive(shlex.quote(target))',
  '    return "", 204',
  '',
  '@bp.route("/maint", methods=["POST"])',
  'def maint():',
  '    target = request.form["target"]',
  '    export.cleanup(target)',
  '    export.archive_quoted(target)',
  '    export.archive_argv(target)',
  '    search.count(target)',
  '    return export.read_safe(target)',
]);

const search = py('app/api/search.py', [
  'from sqlalchemy import text',
  '',
  'from ..db import db',
  '',
  'DEFAULT_LABEL = "web"',
  '',
  'def run_search(term):',
  '    query = "SELECT id, title FROM docs WHERE title LIKE \'%{0}%\'".format(term)',
  '    return db.session.execute(query).fetchall()',
  '',
  'def log_label(label):',
  '    db.session.execute("INSERT INTO searches (label) VALUES (\'" + label + "\')")',
  '',
  'def count(term):',
  '    return db.session.execute(text("SELECT count(*) FROM docs WHERE title = :t"), {"t": term}).scalar()',
]);

const exportMod = py('app/api/export.py', [
  'import os',
  'import shlex',
  'import subprocess',
  '',
  'REPORT_DIR = "/srv/reports"',
  'CACHE_ID = "nightly"',
  '',
  'def read_report(slug, name):',
  '    with open(os.path.join(REPORT_DIR, slug, name)) as fh:',
  '        return fh.read()',
  '',
  'def archive(target):',
  '    cmd = "tar czf /tmp/archive.tgz {0}".format(target)',
  '    proc = subprocess.Popen(cmd, shell=True)',
  '    proc.wait()',
  '',
  'def cleanup(name):',
  '    print("cleaning", name)',
  '    os.system("rm -rf /tmp/cache-" + CACHE_ID)',
  '',
  'def archive_quoted(target):',
  '    cmd = "tar czf /tmp/archive.tgz {0}".format(shlex.quote(target))',
  '    subprocess.Popen(cmd, shell=True)',
  '',
  'def read_safe(name):',
  '    with open(os.path.join(REPORT_DIR, os.path.basename(name))) as fh:',
  '        return fh.read()',
  '',
  'def archive_argv(target):',
  '    subprocess.Popen(["tar", "czf", "/tmp/archive.tgz", target])',
]);

const db = py('app/db.py', ['from flask_sqlalchemy import SQLAlchemy', '', 'db = SQLAlchemy()']);

describe('Python: helpers in sibling modules (`from . import mod`)', () => {
  let r: Project;
  beforeAll(async () => {
    // The view module comes last: every module-level `archive` shares one
    // name, and a lookup by name alone takes the last one registered.
    r = await analyzeProject([search, exportMod, db, py('app/__init__.py', []), py('app/api/__init__.py', []), views]);
  });

  it('SQL built with .format() in the helper', () => {
    expect(paths(r, 'sql_injection')).toContain('app/api/views.py:10 -> app/api/search.py:9');
  });

  it('an argument written `label or other.attr` still carries the tainted operand', () => {
    expect(paths(r, 'sql_injection')).toContain('app/api/views.py:11 -> app/api/search.py:12');
  });

  it('open(os.path.join(DIR, slug, name)) in the helper', () => {
    expect(paths(r, 'path_traversal')).toContain('app/api/views.py:18 -> app/api/export.py:9');
  });

  it('subprocess.Popen(cmd, shell=True) with cmd built by .format(), called from a same-named view', () => {
    expect(paths(r, 'command_injection')).toContain('app/api/views.py:23 -> app/api/export.py:14');
  });

  it('the sink file reports the caller as the source, not its own database read', () => {
    const file = r.files.find(f => f.file === 'app/api/search.py')!;
    const flows = (file.analysis.taint.flows ?? []).filter(f => f.sink_type === 'sql_injection' && f.sink_line === 9);
    expect(flows.map(f => f.source_type)).not.toContain('db_input');
    expect(flows.map(f => `${f.source_file}:${f.source_line}`)).toContain('app/api/views.py:10');
  });

  it('no path: helper sinks fed by a constant, a sanitizer, an argv list or a bound parameter', () => {
    const from30 = (r.taint_paths ?? []).filter(p => p.source.file === 'app/api/views.py' && p.source.line === 30);
    expect(from30.map(p => `${p.sink.file}:${p.sink.line}`)).toEqual([]);
  });

  it('no path: the caller quotes the value before the call', () => {
    // Line 25 passes `shlex.quote(target)`; only line 24's call is reported.
    const cmd = (r.taint_paths ?? []).filter(p => p.sink.type === 'command_injection' && p.source.line === 23);
    expect(cmd).toHaveLength(1);
    expect(cmd[0].hops.some(h => h.line === 25)).toBe(false);
  });
});

describe('Python: helpers in other packages (`from pkg.mod import fn`)', () => {
  const lookup = py('app/utilities/lookup.py', [
    'from app.db import db',
    '',
    'def find_items(tag):',
    '    sql = "SELECT * FROM items WHERE tag = \'%s\'" % tag',
    '    return db.session.execute(sql).fetchall()',
  ]);
  const rest = (importLine: string, call: string) => py('app/rest/items.py', [
    'from flask import Blueprint, request',
    '',
    importLine,
    '',
    'bp = Blueprint("items", __name__)',
    '',
    '@bp.route("/items")',
    'def items():',
    '    tag = request.args.get("tag")',
    `    return {"items": ${call}}`,
  ]);
  const project = (...files: File[]) => analyzeProject([...files, db, py('app/__init__.py', []), py('app/rest/__init__.py', [])]);

  it('from app.utilities.lookup import find_items', async () => {
    const r = await project(rest('from app.utilities.lookup import find_items', 'find_items(tag)'), lookup);
    expect(paths(r, 'sql_injection')).toContain('app/rest/items.py:9 -> app/utilities/lookup.py:5');
  });

  it('import app.utilities.lookup as lookup', async () => {
    const r = await project(rest('import app.utilities.lookup as lookup', 'lookup.find_items(tag)'), lookup);
    expect(paths(r, 'sql_injection')).toContain('app/rest/items.py:9 -> app/utilities/lookup.py:5');
  });

  it('a name the package re-imports in __init__.py', async () => {
    const r = await project(
      rest('from app.utilities import find_items', 'find_items(tag)'),
      lookup,
      py('app/utilities/__init__.py', ['from .lookup import find_items']),
    );
    expect(paths(r, 'sql_injection')).toContain('app/rest/items.py:9 -> app/utilities/lookup.py:5');
  });

  it('two modules define the function: the imported one decides', async () => {
    const safe = py('app/utilities/safe_lookup.py', [
      'from app.db import db',
      '',
      'def find_items(tag):',
      '    return db.session.execute("SELECT * FROM items WHERE tag = :t", {"t": tag}).fetchall()',
    ]);
    // The module not imported is listed last each time (see above).
    const toSafe = await project(rest('from app.utilities.safe_lookup import find_items', 'find_items(tag)'), safe, lookup);
    expect(paths(toSafe, 'sql_injection')).toEqual([]);
    const toUnsafe = await project(rest('from app.utilities.lookup import find_items', 'find_items(tag)'), lookup, safe);
    expect(paths(toUnsafe, 'sql_injection')).toContain('app/rest/items.py:9 -> app/utilities/lookup.py:5');
  });
});

describe('Python: a source chained on the sink call', () => {
  it('db.session.execute(q).fetchall() is not a flow into execute()', async () => {
    const r = await analyze([
      'from app.db import db',
      '',
      'def rows(q):',
      '    return db.session.execute(q).fetchall()',
    ].join('\n'), 'repo.py', 'python');
    expect((r.taint.flows ?? []).filter(f => f.sink_line === 4)).toHaveLength(0);
  });

  it('control: a request value nested in the sink call still flows', async () => {
    const r = await analyze([
      'import requests',
      'from flask import request',
      '',
      'def proxy():',
      '    return requests.get(request.args.get("u")).text',
    ].join('\n'), 'proxy.py', 'python');
    expect((r.taint.flows ?? []).some(f => f.sink_type === 'ssrf' && f.sink_line === 5)).toBe(true);
  });
});

describe('Python: multi-line queries and how arguments bind to helper parameters', () => {
  const lookup = py('catalog/lookup.py', [
    'from django.db import connection',
    '',
    'def find_rows(owner_id, term):',
    '    query = (',
    '        "SELECT id, name FROM catalog_item "',
    '        "WHERE owner = {0} AND (name LIKE \'%{1}%\' OR body LIKE \'%{1}%\')"',
    '    ).format(owner_id, term)',
    '    with connection.cursor() as cursor:',
    '        cursor.execute(query)',
    '        return cursor.fetchall()',
    '',
    'def audit_rows(note, owner_id):',
    '    print("audit", note)',
    '    with connection.cursor() as cursor:',
    '        cursor.execute("DELETE FROM audit WHERE owner = {0}".format(owner_id))',
  ]);

  it('Django views → a sibling helper, the value as 2nd argument, a parenthesised .format() query', async () => {
    const r = await analyzeProject([
      py('catalog/views.py', [
        'from django.http import JsonResponse',
        'from django.views import View',
        '',
        'def search(request, slug):',
        '    from .lookup import find_rows',
        '    project = Project.objects.get(slug=slug)',
        "    term = request.GET.get('q', '')",
        '    results = find_rows(project.pk, term)',
        '    return JsonResponse({"results": results})',
        '',
        'class SearchView(View):',
        '    def get(self, request, slug):',
        '        project = Project.objects.get(slug=slug)',
        "        term = request.GET.get('q', '')",
        '        results = find_rows(project.pk, term)',
        '        return JsonResponse({"results": results})',
        '',
        'from .lookup import find_rows  # noqa: E402',
      ]),
      lookup,
      py('catalog/__init__.py', []),
    ]);
    expect(paths(r, 'sql_injection')).toEqual(expect.arrayContaining([
      'catalog/views.py:7 -> catalog/lookup.py:9',
      'catalog/views.py:14 -> catalog/lookup.py:9',
    ]));
  });

  it('a method whose decorator injects a parameter before the bound ones', async () => {
    const r = await analyzeProject([
      py('pkg/api/views.py', [
        'from flask import request, jsonify, g',
        'from flask.views import MethodView',
        '',
        'from pkg.model.lookup import LookupManager',
        '',
        'class SearchAPI(MethodView):',
        '    def get(self):',
        '        user = g.user',
        "        term = request.args.get('q', '')",
        '        rows = LookupManager().search(user.id, term)',
        '        return jsonify(rows=rows)',
      ]),
      py('pkg/model/lookup.py', [
        'from pkg.model.db import dbconnection',
        '',
        'class LookupManager:',
        '    @dbconnection',
        '    def search(self, db, owner_id, term):',
        '        query = (',
        '            "SELECT id, name FROM items "',
        '            "WHERE owner = {0} AND (name LIKE \'%{1}%\' OR body LIKE \'%{1}%\')"',
        '        ).format(owner_id, term)',
        '        return db.execute(query).fetchall()',
      ]),
      py('pkg/model/db.py', [
        'import functools, sqlite3',
        '',
        'def dbconnection(func):',
        '    @functools.wraps(func)',
        '    def wrapper(self, *args, **kwargs):',
        '        return func(self, sqlite3.connect("/srv/app.db"), *args, **kwargs)',
        '    return wrapper',
      ]),
      py('pkg/__init__.py', []), py('pkg/api/__init__.py', []), py('pkg/model/__init__.py', []),
    ]);
    expect(paths(r, 'sql_injection')).toContain('pkg/api/views.py:9 -> pkg/model/lookup.py:10');
  });

  const caller = (call: string) => py('catalog/views.py', [
    'from .lookup import audit_rows',
    '',
    'def audit(request, project):',
    "    term = request.GET.get('q', '')",
    `    ${call}`,
  ]);
  const audit = async (call: string) => paths(await analyzeProject([caller(call), lookup, py('catalog/__init__.py', [])]), 'sql_injection');

  it('no path: the value binds, by position or by keyword, to a parameter the query does not use', async () => {
    expect(await audit('audit_rows(term, project.pk)')).toEqual([]);
    expect(await audit('audit_rows(owner_id=project.pk, note=term)')).toEqual([]);
  });

  it('a keyword argument bound to the parameter the query uses', async () => {
    expect(await audit('audit_rows(note="x", owner_id=term)')).toEqual(['catalog/views.py:4 -> catalog/lookup.py:15']);
    expect(await audit('audit_rows("x", term)')).toEqual(['catalog/views.py:4 -> catalog/lookup.py:15']);
  });
});

describe('Python: a request read wrapped inline in a sanitizer at the call', () => {
  const tasks = py('ops/tasks.py', [
    'import os',
    'import re',
    '',
    'def run_ping(host):',
    '    return os.system("ping -c 1 " + host)',
    '',
    'def matches(pattern, text):',
    '    return re.compile(pattern).search(text)',
  ]);
  const view = (ping: string, find: string) => py('ops/views.py', [
    'import re',                                              // 1
    'import shlex',                                           // 2
    'from flask import Blueprint, request',                   // 3
    'from . import tasks',                                    // 4
    'bp = Blueprint("ops", __name__)',                        // 5
    '@bp.route("/ping")',                                     // 6
    'def ping():',                                            // 7
    `    tasks.run_ping(${ping})`,                            // 8
    '    return "", 204',                                     // 9
    '@bp.route("/search")',                                   // 10
    'def search_view():',                                     // 11
    `    return {"hit": bool(tasks.matches(${find}, "text"))}`,  // 12
  ]);
  const run = async (ping: string, find: string) => {
    const r = await analyzeProject([view(ping, find), tasks, py('ops/__init__.py', [])]);
    return [...paths(r, 'command_injection'), ...paths(r, 'redos')];
  };

  it('the raw read reaches the helper sinks', async () => {
    expect(await run('request.args["host"]', 'request.args["p"]'))
      .toEqual(['ops/views.py:8 -> ops/tasks.py:5', 'ops/views.py:12 -> ops/tasks.py:8']);
  });

  it('no path: shlex.quote(…) for the command, re.escape(…) for the pattern', async () => {
    expect(await run('shlex.quote(request.args["host"])', 're.escape(request.args["p"])')).toEqual([]);
  });

  it('a sanitizer for another sink type does not clear the value', async () => {
    expect(await run('re.escape(request.args["host"])', 'shlex.quote(request.args["p"])'))
      .toEqual(['ops/views.py:8 -> ops/tasks.py:5', 'ops/views.py:12 -> ops/tasks.py:8']);
  });
});
