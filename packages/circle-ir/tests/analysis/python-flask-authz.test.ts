/**
 * Flask routes that write a record named by the URL.
 *
 * IDOR (CWE-639): a record loaded by a path id and deleted or changed with no
 * ownership or permission check, from the path parameter to the write.
 * Mass assignment (CWE-915): `form.populate_obj(record)` with a form bound to
 * the request, unless the form is defined in the file with plain fields only.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

type Flow = { source_line: number; sink_line: number; sink_type: string; source_type: string };
const of = (r: { taint: { flows?: Flow[] } }, type: string): Array<[number, number]> =>
  (r.taint.flows ?? []).filter((f) => f.sink_type === type)
    .map((f): [number, number] => [f.source_line, f.sink_line]).sort((a, b) => a[1] - b[1]);

const HEAD = [
  'from flask import Blueprint, abort, redirect, request, url_for',
  'from flask_login import current_user, login_required',
  'from .models import db, Note',
  'from .forms import NoteForm',
  "bp = Blueprint('notes', __name__)",
];

describe('Flask IDOR', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('delete, attribute write + commit, db.session.get, a query delete, populate_obj', async () => {
    const code = [
      ...HEAD,                                                   // 1-5
      "@bp.route('/delete/<int:id>', methods=['POST'])",          // 6
      '@login_required',                                         // 7
      'def delete(id):',                                         // 8
      '    note = Note.query.filter_by(id=id).first_or_404()',   // 9
      '    db.session.delete(note)',                              // 10
      '    db.session.commit()',                                 // 11
      "    return redirect(url_for('notes.index'))",             // 12
      "@bp.route('/rename/<int:id>', methods=['POST'])",          // 13
      '@login_required',                                         // 14
      'def rename(id):',                                         // 15
      '    note = db.session.get(Note, id)',                     // 16
      "    note.title = request.form['title']",                  // 17
      '    db.session.commit()',                                 // 18
      "    return redirect(url_for('notes.index'))",             // 19
      "@bp.route('/purge/<int:id>', methods=['POST'])",           // 20
      'def purge(id):',                                          // 21
      '    Note.query.filter_by(id=id).delete()',                // 22
      '    db.session.commit()',                                 // 23
      "    return '', 204",                                      // 24
      "@bp.route('/edit/<int:note_id>', methods=['GET', 'POST'])", // 25
      '@login_required',                                         // 26
      'def edit(note_id):',                                      // 27
      '    note = Note.query.get_or_404(note_id)',               // 28
      '    form = NoteForm(obj=note)',                           // 29
      '    if form.validate_on_submit():',                       // 30
      '        form.populate_obj(note)',                         // 31
      '        db.session.commit()',                             // 32
      "    return redirect(url_for('notes.index'))",             // 33
    ].join('\n');
    const r = await analyze(code, 'notes.py', 'python');
    expect(of(r, 'idor')).toEqual([[8, 10], [15, 17], [21, 22], [27, 31]]);
    expect((r.taint.flows ?? []).filter((f) => f.sink_type === 'idor').every((f) => f.source_type === 'http_path')).toBe(true);
    expect(r.taint.sinks.filter((s) => s.type === 'idor').map((s) => s.cwe)).toEqual(['CWE-639', 'CWE-639', 'CWE-639', 'CWE-639']);
  });

  it('no flow: owner check with abort(403), role / admin / custom *_required / permission.require decorator, owner-scoped query, read only', async () => {
    const code = [
      ...HEAD,
      'from .auth import admin_required, roles_required, owner_required',
      "@bp.route('/a/<int:id>', methods=['POST'])",
      '@login_required',
      'def a(id):',
      '    note = Note.query.filter_by(id=id).first_or_404()',
      '    if note.owner_id != current_user.id:',
      '        abort(403)',
      '    db.session.delete(note)',
      '    db.session.commit()',
      "@bp.route('/b/<int:id>', methods=['POST'])",
      '@login_required',
      '@admin_required',
      'def b(id):',
      '    note = Note.query.get_or_404(id)',
      '    db.session.delete(note)',
      '    db.session.commit()',
      "@bp.route('/c/<int:id>', methods=['POST'])",
      "@roles_required('moderator')",
      'def c(id):',
      '    note = Note.query.get_or_404(id)',
      '    note.hidden = True',
      '    db.session.commit()',
      "@bp.route('/d/<int:id>', methods=['POST'])",
      '@owner_required',
      'def d(id):',
      '    note = Note.query.get(id)',
      '    db.session.delete(note)',
      '    db.session.commit()',
      "@bp.route('/e/<int:id>', methods=['POST'])",
      '@login_required',
      'def e(id):',
      '    note = Note.query.filter_by(id=id, owner=current_user).first_or_404()',
      '    db.session.delete(note)',
      '    db.session.commit()',
      "@bp.route('/f/<int:id>')",
      '@login_required',
      'def f(id):',
      '    note = Note.query.get_or_404(id)',
      '    return note.body',
      "@bp.route('/h/<int:id>', methods=['POST'])",
      '@admin_permission.require(http_exception=403)',
      'def h(id):',
      '    note = Note.query.get_or_404(id)',
      '    db.session.delete(note)',
      '    db.session.commit()',
      "@bp.route('/g/<int:id>', methods=['POST'])",
      '@login_required',
      'def g(id):',
      '    note = Note.query.get_or_404(id)',
      '    note.views = note.views + 1',
      '    return note.body',
    ].join('\n');
    expect(of(await analyze(code, 'safe_notes.py', 'python'), 'idor')).toEqual([]);
  });
});

describe('Flask populate_obj mass assignment', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('a form from another module, a form with a privileged field, an explicit request.form', async () => {
    const code = [
      'from flask import Blueprint, request',                   // 1
      'from flask_wtf import FlaskForm',                         // 2
      'from wtforms import Form, StringField, BooleanField',     // 3
      'from .models import db, Note, User',                      // 4
      'from .forms import NoteForm',                             // 5
      "bp = Blueprint('notes', __name__)",                        // 6
      'class ProfileForm(FlaskForm):',                           // 7
      "    name = StringField('Name')",                          // 8
      "    is_admin = BooleanField('Admin')",                    // 9
      'class PlainForm(Form):',                                  // 10
      "    title = StringField('Title')",                        // 11
      "    owner_id = StringField('Owner')",                     // 12
      "@bp.route('/notes/<int:id>/edit', methods=['POST'])",      // 13
      'def edit(id):',                                           // 14
      '    note = Note.query.get_or_404(id)',                    // 15
      '    form = NoteForm()',                                   // 16
      '    form.populate_obj(note)',                             // 17
      '    db.session.commit()',                                 // 18
      "@bp.route('/users/<int:uid>', methods=['POST'])",          // 19
      'def profile(uid):',                                       // 20
      '    user = User.query.get_or_404(uid)',                   // 21
      '    form = ProfileForm(obj=user)',                        // 22
      '    if form.validate_on_submit():',                       // 23
      '        form.populate_obj(user)',                         // 24
      '        db.session.commit()',                             // 25
      "@bp.route('/plain/<int:id>', methods=['POST'])",           // 26
      'def plain(id):',                                          // 27
      '    note = Note.query.get_or_404(id)',                    // 28
      '    form = PlainForm(request.form)',                      // 29
      '    form.populate_obj(note)',                             // 30
      '    db.session.commit()',                                 // 31
    ].join('\n');
    expect(of(await analyze(code, 'edit.py', 'python'), 'mass_assignment')).toEqual([[16, 17], [22, 24], [29, 30]]);
  });

  it('no flow: an in-file form with plain fields, a form not bound to the request, a record not loaded by id', async () => {
    const code = [
      'from flask import Blueprint, request',
      'from flask_wtf import FlaskForm',
      'from wtforms import Form, StringField, TextAreaField',
      'from .models import db, Note',
      "bp = Blueprint('notes', __name__)",
      'class NoteForm(FlaskForm):',
      "    title = StringField('Title')",
      "    body = TextAreaField('Body')",
      'class PlainForm(Form):',
      "    title = StringField('Title')",
      "    owner_id = StringField('Owner')",
      "@bp.route('/notes/<int:id>/edit', methods=['POST'])",
      'def edit(id):',
      '    note = Note.query.get_or_404(id)',
      '    form = NoteForm()',
      '    form.populate_obj(note)',
      '    db.session.commit()',
      "@bp.route('/plain/<int:id>', methods=['POST'])",
      'def plain(id):',
      '    note = Note.query.get_or_404(id)',
      '    form = PlainForm(defaults)',
      '    form.populate_obj(note)',
      '    db.session.commit()',
      "@bp.route('/new/<slug>', methods=['POST'])",
      'def new(slug):',
      '    note = Note()',
      '    form = PlainForm(request.form)',
      '    form.populate_obj(note)',
      '    db.session.add(note)',
      '    db.session.commit()',
    ].join('\n');
    expect(of(await analyze(code, 'edit_safe.py', 'python'), 'mass_assignment')).toEqual([]);
  });
});
