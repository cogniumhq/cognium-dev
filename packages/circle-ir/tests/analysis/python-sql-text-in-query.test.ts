/**
 * SQLAlchemy `text(...)` built from user input inside a query is SQL injection.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => {
  await initAnalyzer();
});

/** Lines `sql_injection` is reported on, for a Flask view whose body is `body` (from line 6). */
const sqlLines = async (body: string[], imports = 'from sqlalchemy import select, text, or_'): Promise<number[]> => {
  const code = [
    'from flask import Flask, request', imports, 'app = Flask(__name__)', '@app.route("/a")', 'def a():',
    '    f = request.args.get("f")', ...body.map(l => `    ${l}`), '',
  ].join('\n');
  const flows = (await analyze(code, 'app.py', 'python')).taint.flows ?? [];
  return [...new Set(flows.filter(x => x.sink_type === 'sql_injection').map(x => x.sink_line))];
};

describe('SQL text in a query built with SQLAlchemy', () => {
  it.each([
    ['filter, with %', ['return Post.query.filter(text("title = \'%s\'" % f)).all()'], [7]],
    ['filter, f-string, on its own row', ['q = Post.query.filter(', '    Post.public == True,', '    text(f"title = \'{f}\'"),', ')', 'return q.all()'], [9]],
    ['where of a select run by scalars', ['return session.scalars(select(Post).where(text("title = \'" + f + "\'"))).all()'], [7]],
    ['inside or_', ['return Post.query.filter(or_(Post.id == 1, text("a = \'" + f + "\'"))).all()'], [7]],
    ['order_by with a plain value', ['return Post.query.order_by(text(f)).all()'], [7]],
    ['a query built before', ['part = "title = \'" + f + "\'"', 'return Post.query.filter(text(part)).all()'], [8]],
  ])('is reported: %s', async (_name, body, lines) => {
    expect(await sqlLines(body)).toEqual(lines);
  });

  it('is reported for the text of the module or of Flask-SQLAlchemy, and under another name', async () => {
    const at = (call: string) => [`return Post.query.filter(${call}("a = '" + f + "'")).all()`];
    expect(await sqlLines(at('sa.text'), 'import sqlalchemy as sa')).toEqual([7]);
    expect(await sqlLines(at('db.text'), 'from flask_sqlalchemy import SQLAlchemy')).toEqual([7]);
    expect(await sqlLines(at('sql_text'), 'from sqlalchemy import text as sql_text')).toEqual([7]);
  });

  it('is reported when another function executes a query of the same name', async () => {
    const code = [
      'from flask import request', 'from sqlalchemy import select, text', '@app.route("/a")', 'def a():',
      '    f = request.args.get("f")', '    q = select(Post).where(text("a = \'" + f + "\'"))', '    return session.scalars(q).all()',
      '@app.route("/b")', 'def b():', '    q = select(Post)', '    return session.execute(q)', '',
    ].join('\n');
    const flows = (await analyze(code, 'app.py', 'python')).taint.flows ?? [];
    expect(flows.filter(x => x.sink_type === 'sql_injection').map(x => x.sink_line)).toEqual([6]);
  });

  it.each([
    ['in execute itself', ['return db.session.execute(text("SELECT * FROM t WHERE a = \'" + f + "\'"))'], [7]],
    ['in a statement given to execute', ['q = select(Post).where(text("a = \'" + f + "\'"))', 'return db.session.execute(q).all()'], [8]],
    ['in such a statement on several rows', ['q = select(Post).where(', '    text("a = \'" + f + "\'"))', 'return db.session.execute(q).all()'], [8]],
  ])('is reported once: %s', async (_name, body, lines) => {
    expect(await sqlLines(body)).toEqual(lines);
  });

  it.each([
    ['bound with bindparams', ['return Post.query.filter(text("title = :t").bindparams(t=f)).all()']],
    ['bound with params', ['return Post.query.filter(text("title = :t")).params(t=f).all()']],
    ['a column beside a fixed text', ['return Post.query.filter(Post.title == f, text("public = 1")).all()']],
    ['a number', ['return Post.query.filter(text("id = %d" % int(f))).all()']],
  ])('is not reported: %s', async (_name, body) => {
    expect(await sqlLines(body)).toEqual([]);
  });

  it('is not reported for a function of another library called text', async () => {
    expect(await sqlLines(['return page.filter(text("a" + f))'], 'from gettext import text')).toEqual([]);
  });
});
