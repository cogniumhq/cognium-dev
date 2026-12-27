import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const file = (body: string, imports = 'from sqlalchemy import select, delete, func, or_, Select, Table', rest = '') => `${imports}
from flask import request

class Repo:
    def run(self, session):
        name = request.args.get("name")
${body.split('\n').map(l => '        ' + l).join('\n')}

${rest}`;

const sql = async (code: string) =>
  (await analyze(code, 'repo.py', 'python')).taint.sinks.filter(s => s.type === 'sql_injection').length;

describe('Python: statements built with SQLAlchemy', () => {
  it.each([
    ['in the call', 'session.execute(select(User).where(User.name == name))'],
    ['in a name', 'q = select(User).where(User.name == name)\nsession.execute(q).all()'],
    ['in steps', 'q = select(User)\nif name:\n    q = q.where(User.name == name)\nq = q.limit(5)\nsession.execute(q)'],
    ['with conditions around conditions', 'session.execute(select(User).where(or_(User.a == name, func.lower(User.b) == name)).order_by(User.a.desc(), (User.b == name).asc()))'],
    ['with a condition in a name', 'mine = User.owner == name\nsession.execute(select(User).where(mine, User.a.in_([name])))'],
    ['with a class that is also the type of a parameter', 'session.execute(select(User).where((User.a == name).desc()))'],
    ['with a list of conditions that is filled', 'conds = [User.a == 1]\nconds.append(User.b == name)\nsession.execute(select(User).where(*conds))'],
    ['with a table', 'users = Table("users", meta)\nsession.execute(delete(users).where(users.c.name == name))'],
    ['over several lines', 'q = (\n    delete(User)\n    .where(User.name == name)\n)\nsession.execute(q)'],
  ])('is no SQL text: %s', async (_name, body) => {
    expect(await sql(file(body))).toBe(0);
  });

  it('is no SQL text when a method of the file starts it', async () => {
    const rest = '    def _query(self):\n        q = select(User)\n        if self.short:\n            return q.limit(3)\n        return q\n';
    expect(await sql(file('session.execute(self._query().filter_by(name=name))', undefined, rest))).toBe(0);
  });

  it.each([
    ['a string', 'q = "SELECT * FROM t WHERE n = \'" + name + "\'"\nsession.execute(q)'],
    ['a string on one branch', 'q = select(User)\nif name:\n    q = f"SELECT {name}"\nsession.execute(q)'],
    ['text added to it', 'q = select(User)\nq += name\nsession.execute(q)'],
    ['an f-string in the call', 'session.execute(f"SELECT * FROM t WHERE n = \'{name}\'")'],
    ['the statement as a string', 'q = str(select(User)) + name\nsession.execute(q)'],
    ['a helper from another file', 'q = build(name)\nsession.execute(q)'],
    ['a string as the statement', 'session.execute(select("a FROM t WHERE n = \'" + name + "\'"))'],
    ['a string as the condition', 'session.execute(select(User).where("name = \'" + name + "\'"))'],
    ['a request value as a column', 'session.execute(select(User).order_by(name))'],
    ['a request value as what is selected', 'session.execute(select([name]))'],
    ['a text in a name as a column', 'sort = f"{name} desc"\nsession.execute(select(User).order_by(sort))'],
    ['a text among conditions', 'session.execute(select(User).where(or_("n = " + name, User.a == 1)))'],
    ['a text added to a list of conditions', 'conds = [User.a == 1]\nconds.append("n = " + name)\nsession.execute(select(User).where(*conds))'],
    ['a text in a keyword of the older select', 'session.execute(select([User], order_by=name))'],
    ['a text as the condition of a relationship', 'session.execute(select(User).where(User.addr.any("email = " + name)))'],
    ['a text set below a row that starts at the margin', 'q = select(User)\nd = {\n    "a": 1,\n}\nq = "x" + name\nsession.execute(q)'],
    ['a text in brackets', 'session.execute(select(User).where(("n = " + name)))'],
    ['a request value on one branch', 'session.execute(select(User).order_by(name if name else User.a))'],
    ['a condition from another file', 'session.execute(select(User).where(raw_cond(name)))'],
    ['a condition of a method', 'session.execute(select(User).where(self.cond(name)))'],
    ['an attribute of something else', 'session.execute(select(User).order_by(options.sort))'],
    ['a text set below, for the next round', 'q = select(User)\nfor p in name.split():\n    session.execute(q)\n    q = "delete from t where a = " + p'],
    ['a text on the same row', 'q = select(User); q = name\nsession.execute(q)'],
    ['a text behind its condition', 'q = select(User)\nif True: q = name\nsession.execute(q)'],
    ['a text in a list of targets', 'q = select(User)\n[q] = [name]\nsession.execute(q)'],
    ['a name from a loop', 'q = select(User)\nfor q in name.split(";"):\n    session.execute(q)'],
  ])('stays a sink: %s', async (_name, body) => {
    expect(await sql(file(body))).toBeGreaterThan(0);
  });

  describe('what a value is read from', () => {
    const imports = 'from sqlalchemy import select, func\nfrom app.sql import raw_col, build, add';
    const method = '    def build(self):\n        return select(User)\n';

    it.each([
      ['a comparison without a column', 'session.execute(select(User).where(raw_col(name) == 1))', ''],
      ['a comparison of a name without a column', 'c = raw_col(name)\nsession.execute(select(User).where(c == 1))', ''],
      ['a comparison with a method of the model', 'session.execute(select(User).where(User.raw(name) == 1))', ''],
      ['a function of another file that is named like a method', 'session.execute(build(name))', method],
      ['a method that belongs to another class', 'session.execute(self.build(name))', `class Other:\n${method}`],
      ['a method that is a function of the module', 'session.execute(self.build(name))', 'def build():\n    return select(User)\n'],
      ['a method below a decorator', 'session.execute(self.build(name))', `    @wrap(\n        1,\n    )\n${method}`],
      ['a list given to a function', 'conds = []\nadd(conds, name)\nsession.execute(select(User).where(*conds))', ''],
      ['a list filled through its held method', 'conds = []\nput = conds.append\nput("n = " + name)\nsession.execute(select(User).where(*conds))', ''],
      ['a list filled under another name', 'conds = []\nother = conds\nother.append("n = " + name)\nsession.execute(select(User).where(*conds))', ''],
      ['a model that is a request value', 'self.model = name\nsession.execute(select(self.model))', ''],
      ['a model that is set from itself', 'self.model = self.table\nself.table = self.model\nsession.execute(select(self.model).order_by(self.table))', ''],
    ])('stays a sink: %s', async (_name, body, rest) => {
      expect(await sql(file(body, imports, rest))).toBeGreaterThan(0);
    });

    it.each([
      ['a column on the other side', 'session.execute(select(User).where(raw_col(name) == User.a))', ''],
      ['a column by its name', 'c = getattr(User, "a")\nsession.execute(select(User).where(c == name))', ''],
      ['a method of a column', 'session.execute(select(User).where(User.a.lower() == name))', ''],
      ['a method of the class below another with a decorator', 'session.execute(self.make(name))', '    @wrap(\n        1,\n    )\n    def other(self):\n        return 1\n\n    @classmethod\n    def make(cls, n):\n        return select(User).where(User.a == n)\n'],
      ['a function of the module', 'session.execute(make(name))', 'def make(n):\n    return select(User).where(User.a == n)\n'],
      ['a list that is only counted', 'conds = [User.a == name]\nif len(conds) > 1:\n    pass\nsession.execute(select(User).where(*conds))', ''],
      ['a model that is given to the class', 'session.execute(select(self.model).where(self.model.a == name))', '    def __init__(self, model):\n        self.model = model\n'],
    ])('is no SQL text: %s', async (_name, body, rest) => {
      expect(await sql(file(body, imports, rest))).toBe(0);
    });
  });

  it('stays a sink in a file that writes SQL text', async () => {
    const body = 'q = select(User).where(text("name = \'" + name + "\'"))\nsession.execute(q)';
    expect(await sql(file(body, 'from sqlalchemy import select, text'))).toBeGreaterThan(0);
    // The field of `EXTRACT(field FROM …)` is written as it is given.
    expect(await sql(file('session.execute(select(User).where(extract(name, User.born) == 3))', 'from sqlalchemy import select, extract'))).toBeGreaterThan(0);
  });

  it('stays a sink where the names are not those of SQLAlchemy', async () => {
    const body = 'session.execute(select(User).where(t("n = " + name)))';
    expect(await sql(file(body, 'from sqlalchemy import select, text as t'))).toBeGreaterThan(0);
    expect(await sql(file('session.execute(select(User))', 'import sqlalchemy as sa\nfrom app.sql import select'))).toBeGreaterThan(0);
    expect(await sql(file('session.execute(sa.select(User))', 'import sqlalchemy as sa'))).toBe(0);
    expect(await sql('from sqlalchemy import select\ndef run(session, q):\n    if session.a:\n        q = select(User)\n    return session.execute(q)\n')).toBeGreaterThan(0);
  });

  it('stays a sink where a parameter holds the statement', async () => {
    expect(await sql('from sqlalchemy import select\ndef run(session, q):\n    q = q.strip()\n    return session.execute(q)\n')).toBeGreaterThan(0);
    expect(await sql('from sqlalchemy import select\ndef run(session, q):\n    return session.execute(q)\n')).toBeGreaterThan(0);
  });
});
