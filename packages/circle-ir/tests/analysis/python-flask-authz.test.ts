/**
 * Flask routes that write a record named by the URL.
 *
 * IDOR (CWE-639): a record loaded by a path id and deleted or changed with no
 * ownership or permission check, from the path parameter to the write. The
 * rule is speculative: it runs only with `includeSpeculative`, and only for a
 * model with ownership evidence (an owner column, or another route that
 * checks a record of it against the current user).
 * Mass assignment (CWE-915): `form.populate_obj(record)` with a form bound to
 * the request, unless the form is defined in the file with plain fields only.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze, analyzeProject } from '../../src/analyzer.js';
import { pythonOwnedModels, pythonProjectOwnedModels } from '../../src/analysis/python-flask-authz.js';

type Flow = { source_line: number; sink_line: number; sink_type: string; source_type: string; tags?: string[] };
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

/** Opt in, with `Note` owned as a project's models module would declare it. */
const OPT_IN = { includeSpeculative: true, pythonOwnedModels: ['Note'] };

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
    const r = await analyze(code, 'notes.py', 'python', OPT_IN);
    expect(of(r, 'idor')).toEqual([[8, 10], [15, 17], [21, 22], [27, 31]]);
    const idor = (r.taint.flows ?? []).filter((f) => f.sink_type === 'idor');
    expect(idor.every((f) => f.source_type === 'http_path')).toBe(true);
    expect(idor.every((f) => f.tags?.includes('speculative'))).toBe(true);
    expect(r.taint.sinks.filter((s) => s.type === 'idor').map((s) => s.cwe)).toEqual(['CWE-639', 'CWE-639', 'CWE-639', 'CWE-639']);
    // Off by default: the rule is speculative.
    const plain = await analyze(code, 'notes.py', 'python');
    expect(of(plain, 'idor')).toEqual([]);
    expect(plain.taint.sinks.some((s) => s.type === 'idor')).toBe(false);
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
    expect(of(await analyze(code, 'safe_notes.py', 'python', OPT_IN), 'idor')).toEqual([]);
  });

  it('@json_required, other request checks and a namespace decorator are not authorisation; permission objects and a role argument are', async () => {
    const code = [
      ...HEAD,                                                    // 1-5
      'from .decorators import json_required, args_required',     // 6
      'from flask_principal import Permission, RoleNeed',         // 7
      'from flask_httpauth import HTTPBasicAuth',                 // 8
      "editor = Permission(RoleNeed('editor'))",                  // 9
      'auth = HTTPBasicAuth()',                                   // 10
      "@bp.route('/api/notes/<int:nid>', methods=['DELETE'])",    // 11
      '@json_required',                                           // 12
      'def api_delete(nid):',                                     // 13
      '    note = Note.query.get_or_404(nid)',                    // 14
      '    db.session.delete(note)',                              // 15
      '    db.session.commit()',                                  // 16
      "@bp.route('/api/notes/<int:nid>/title', methods=['PUT'])", // 17
      "@args_required('title')",                                  // 18
      'def api_title(nid):',                                      // 19
      '    note = Note.query.get_or_404(nid)',                    // 20
      "    note.title = request.args['title']",                   // 21
      '    db.session.commit()',                                  // 22
      "@bp.route('/notes/<int:nid>/hide', methods=['POST'])",     // 23
      '@editor.require(http_exception=403)',                      // 24
      'def hide(nid):',                                           // 25
      '    note = Note.query.get_or_404(nid)',                    // 26
      '    note.hidden = True',                                   // 27
      '    db.session.commit()',                                  // 28
      "@bp.route('/notes/<int:nid>/purge', methods=['POST'])",    // 29
      "@auth.login_required(role='admin')",                       // 30
      'def purge(nid):',                                          // 31
      '    note = Note.query.get_or_404(nid)',                    // 32
      '    db.session.delete(note)',                              // 33
      '    db.session.commit()',                                  // 34
      "@bp.route('/notes/<int:nid>/archive', methods=['POST'])",  // 35
      '@admin_ns.expect(archive_model)',                          // 36
      'def archive(nid):',                                        // 37
      '    note = Note.query.get_or_404(nid)',                    // 38
      '    note.archived = True',                                 // 39
      '    db.session.commit()',                                  // 40
      "@bp.route('/notes/<int:nid>/pin', methods=['POST'])",      // 41
      '@authorize.update',                                        // 42
      'def pin(nid):',                                            // 43
      '    note = Note.query.get_or_404(nid)',                    // 44
      '    note.pinned = True',                                   // 45
      '    db.session.commit()',                                  // 46
    ].join('\n');
    // `admin_ns` is an API namespace; `authorize` is a Flask-Authorize checker.
    expect(of(await analyze(code, 'api.py', 'python', OPT_IN), 'idor')).toEqual([[13, 15], [19, 21], [37, 39]]);
  });

  it('a before_request hook that denies requests authorises the routes of its blueprint, not of another', async () => {
    const code = [
      ...HEAD,                                                    // 1-5
      "admin_bp = Blueprint('admin', __name__)",                  // 6
      '@admin_bp.before_request',                                 // 7
      'def only_admins():',                                       // 8
      '    if not current_user.is_admin:',                        // 9
      '        abort(403)',                                       // 10
      "@admin_bp.route('/notes/<int:id>/delete', methods=['POST'])", // 11
      'def admin_delete(id):',                                    // 12
      '    note = Note.query.get_or_404(id)',                     // 13
      '    db.session.delete(note)',                              // 14
      '    db.session.commit()',                                  // 15
      "@bp.route('/notes/<int:id>/delete', methods=['POST'])",    // 16
      '@login_required',                                          // 17
      'def delete(id):',                                          // 18
      '    note = Note.query.get_or_404(id)',                     // 19
      '    db.session.delete(note)',                              // 20
      '    db.session.commit()',                                  // 21
    ].join('\n');
    expect(of(await analyze(code, 'admin.py', 'python', OPT_IN), 'idor')).toEqual([[18, 20]]);
  });

  it('before_request registered by call, with a redirect, and an app-wide hook', async () => {
    const byCall = [
      ...HEAD,
      'def require_staff():',
      '    if not g.user.roles:',
      "        return redirect(url_for('auth.login'))",
      'bp.before_request(require_staff)',
      "@bp.route('/notes/<int:id>/delete', methods=['POST'])",
      'def delete(id):',
      '    note = Note.query.get_or_404(id)',
      '    db.session.delete(note)',
      '    db.session.commit()',
    ].join('\n');
    expect(of(await analyze(byCall, 'staff.py', 'python', OPT_IN), 'idor')).toEqual([]);
    const appWide = [
      'from flask import Flask, abort',
      'from .models import db, Note',
      'app = Flask(__name__)',
      '@app.before_request',
      'def gate():',
      '    if not has_role("member"):',
      '        abort(401)',
      "@app.route('/notes/<int:id>/delete', methods=['POST'])",
      'def delete(id):',
      '    note = Note.query.get_or_404(id)',
      '    db.session.delete(note)',
      '    db.session.commit()',
    ].join('\n');
    expect(of(await analyze(appWide, 'app.py', 'python', OPT_IN), 'idor')).toEqual([]);
    // A hook that only loads the user denies nothing.
    const loader = appWide.replace('    if not has_role("member"):\n        abort(401)', '    g.user = load_user()');
    expect(of(await analyze(loader, 'app.py', 'python', OPT_IN), 'idor')).toEqual([[8, 10]]);
  });
});

describe('Flask IDOR: the Flask-Login user model', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  const USERS = [
    'from flask import Blueprint, abort',                         // 1
    'from flask_login import LoginManager, UserMixin, current_user, login_required', // 2
    'from flask_sqlalchemy import SQLAlchemy',                    // 3
    'from .forms import UserForm',                                // 4
    'from .auth import admin_required',                           // 5
    'db = SQLAlchemy()',                                          // 6
    "bp = Blueprint('users', __name__)",                          // 7
    'class User(UserMixin, db.Model):',                           // 8
    '    id = db.Column(db.Integer, primary_key=True)',           // 9
    '    email = db.Column(db.String(120))',                      // 10
    "@bp.route('/delete/<int:id>', methods=['POST'])",            // 11
    '@login_required',                                            // 12
    'def delete(id):',                                            // 13
    '    u = User.query.filter_by(id=id).first_or_404()',         // 14
    '    u.delete()',                                             // 15
    '    db.session.commit()',                                    // 16
    "@bp.route('/users/<int:id>/edit', methods=['POST'])",        // 17
    '@login_required',                                            // 18
    'def edit(id):',                                              // 19
    '    user = User.query.get_or_404(id)',                       // 20
    '    form = UserForm(obj=user)',                              // 21
    '    if form.validate_on_submit():',                          // 22
    '        form.populate_obj(user)',                            // 23
    '        db.session.commit()',                                // 24
    "@bp.route('/users/<int:id>/close', methods=['POST'])",       // 25
    '@login_required',                                            // 26
    'def close(id):',                                             // 27
    '    u = User.query.get_or_404(id)',                          // 28
    '    if u.id != current_user.id:',                            // 29
    '        abort(403)',                                         // 30
    '    db.session.delete(u)',                                   // 31
    '    db.session.commit()',                                    // 32
    "@bp.route('/users/<int:id>/ban', methods=['POST'])",         // 33
    '@login_required',                                            // 34
    '@admin_required',                                            // 35
    'def ban(id):',                                               // 36
    '    u = User.query.get_or_404(id)',                          // 37
    '    u.banned = True',                                        // 38
    '    db.session.commit()',                                    // 39
  ].join('\n');

  it('deleting or editing another user by path id is reported; an owner check or a role decorator is not', async () => {
    const r = await analyze(USERS, 'users.py', 'python', { includeSpeculative: true });
    expect(of(r, 'idor')).toEqual([[13, 15], [19, 23]]);
    // Off by default.
    expect(of(await analyze(USERS, 'users.py', 'python'), 'idor')).toEqual([]);
  });

  it('a denying before_request on the blueprint authorises its routes', async () => {
    const guarded = USERS.replace(
      "bp = Blueprint('users', __name__)",
      "bp = Blueprint('users', __name__)\n@bp.before_request\ndef staff_only():\n    if not current_user.is_staff:\n        abort(403)",
    );
    expect(of(await analyze(guarded, 'users.py', 'python', { includeSpeculative: true }), 'idor')).toEqual([]);
  });

  const MODELS = [
    'from flask_sqlalchemy import SQLAlchemy',
    'from sqlalchemy.orm import relationship',
    'db = SQLAlchemy()',
    'roles_members = db.Table("roles_members")',
    'class Account(db.Model):',
    "    __tablename__ = 'accounts'",
    '    id = db.Column(db.Integer, primary_key=True)',
    "    team_id = db.Column(db.Integer, db.ForeignKey('teams.id'))",
    'class Message(db.Model):',
    '    id = db.Column(db.Integer, primary_key=True)',
    '    recipient_id = db.Column(',
    "        db.Integer, db.ForeignKey('accounts.id'),",
    '    )',
    'class Avatar(db.Model):',
    '    id = db.Column(db.Integer, primary_key=True)',
    "    person = relationship('Account')",
    'class Team(db.Model):',
    "    __tablename__ = 'teams'",
    '    id = db.Column(db.Integer, primary_key=True)',
    "    members = relationship('Account', backref='team')",
    'class Role(db.Model):',
    '    id = db.Column(db.Integer, primary_key=True)',
    "    members = relationship('Account', secondary=roles_members)",
  ].join('\n');

  const LOADER = [
    'from flask_login import LoginManager',
    'from .models import Account',
    'login_manager = LoginManager()',
    '@login_manager.user_loader',
    'def load_account(account_id):',
    '    return Account.query.get(int(account_id))',
  ].join('\n');

  const deleteRoute = (model: string, at: number) => [
    `@bp.route('/${model.toLowerCase()}/<int:id>/delete', methods=['POST'])`,
    '@login_required',
    `def delete_${model.toLowerCase()}(id):`,                     // at
    `    rec = ${model}.query.get_or_404(id)`,
    '    db.session.delete(rec)',                                 // at + 2
    '    db.session.commit()',
  ].map((l, i) => (i === 2 ? `${l}  # ${at}` : l));

  it('analyzeProject: the class a user_loader returns, and models with a foreign key or a relationship to it', async () => {
    const routes = [
      'from flask import Blueprint',
      'from flask_login import login_required',
      'from .models import db, Account, Message, Avatar, Team, Role',
      "bp = Blueprint('admin', __name__)",
      ...['Account', 'Message', 'Avatar', 'Team', 'Role'].flatMap((m, k) => deleteRoute(m, 7 + 6 * k)),
    ].join('\n');
    const files = [
      { code: MODELS, filePath: '/app/models.py', language: 'python' as const },
      { code: LOADER, filePath: '/app/login.py', language: 'python' as const },
      { code: routes, filePath: '/app/routes.py', language: 'python' as const },
    ];
    const project = await analyzeProject(files, { includeSpeculative: true });
    const r = project.files.find((f) => f.file.endsWith('routes.py'))!.analysis;
    // Account (the loaded user), Message (foreign key), Avatar (relationship).
    // Team holds many accounts (the account has the foreign key) and Role is
    // many-to-many: neither is owned by one user.
    expect(of(r, 'idor')).toEqual([[7, 9], [13, 15], [19, 21]]);
    expect(pythonProjectOwnedModels(files)).toEqual(['Account', 'Avatar', 'Message']);
    // Without the loader, nothing marks Account as the user model.
    expect(pythonProjectOwnedModels(files.filter((f) => !f.filePath.endsWith('login.py')))).toEqual([]);
  });

  it('pythonOwnedModels: a UserMixin subclass, its subclass, a loader registered by call, ForeignKey(User.id)', () => {
    const code = [
      'class Member(db.Model, flask_login.UserMixin):',
      '    id = db.Column(db.Integer, primary_key=True)',
      'class Admin(Member):',
      '    pass',
      'class Upload(db.Model):',
      '    by_id = db.Column(db.Integer, db.ForeignKey(Member.id))',
      'class Folder(db.Model):',
      '    name = db.Column(db.String(40))',
      'def load(uid):',
      '    return db.session.get(Person, uid)',
      'lm.user_loader(load)',
    ].join('\n');
    expect([...pythonOwnedModels(code)].sort()).toEqual(['Admin', 'Member', 'Person', 'Upload']);
  });
});

describe('Flask IDOR: ownership evidence', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  const MODELS = [
    'from flask_sqlalchemy import SQLAlchemy',
    'from sqlalchemy.orm import Mapped, mapped_column',
    'db = SQLAlchemy()',
    'class Note(db.Model):',
    '    id = db.Column(db.Integer, primary_key=True)',
    "    user_id = db.Column(db.Integer, db.ForeignKey('user.id'))",
    'class Post(db.Model):',
    '    id: Mapped[int] = mapped_column(primary_key=True)',
    "    author_id: Mapped[int] = mapped_column(db.ForeignKey('user.id'))",
    'class Category(db.Model):',
    '    id = db.Column(db.Integer, primary_key=True)',
    '    name = db.Column(db.String(80))',
    'class Tag(db.Model):',
    '    id = db.Column(db.Integer, primary_key=True)',
    '    label = db.Column(db.String(40))',
  ].join('\n');

  const ROUTES = [
    'from flask import Blueprint, abort',
    'from flask_login import current_user, login_required',
    'from .models import db, Note, Post, Category, Tag',
    "bp = Blueprint('items', __name__)",
    "@bp.route('/notes/<int:id>/delete', methods=['POST'])",  // 5
    '@login_required',
    'def delete_note(id):',                                   // 7
    '    note = Note.query.get_or_404(id)',
    '    db.session.delete(note)',                            // 9
    '    db.session.commit()',
    "@bp.route('/posts/<int:id>/delete', methods=['POST'])",
    '@login_required',
    'def delete_post(id):',                                   // 13
    '    post = db.session.get(Post, id)',
    '    db.session.delete(post)',                            // 15
    '    db.session.commit()',
    "@bp.route('/categories/<int:id>/delete', methods=['POST'])",
    '@login_required',
    'def delete_category(id):',
    '    cat = Category.query.get_or_404(id)',
    '    db.session.delete(cat)',
    '    db.session.commit()',
    "@bp.route('/tags/<int:id>/rename', methods=['POST'])",
    '@login_required',
    'def rename_tag(id):',
    '    tag = Tag.query.get_or_404(id)',
    "    tag.label = 'x'",
    '    db.session.commit()',
  ].join('\n');

  it('analyzeProject: models with an owner column are reported; unowned global records are not', async () => {
    const project = await analyzeProject([
      { code: MODELS, filePath: '/app/models.py', language: 'python' },
      { code: ROUTES, filePath: '/app/routes.py', language: 'python' },
    ], { includeSpeculative: true });
    const routes = project.files.find((f) => f.file.endsWith('routes.py'))!.analysis;
    expect(of(routes, 'idor')).toEqual([[7, 9], [13, 15]]);
    // Off by default.
    const plain = await analyzeProject([
      { code: MODELS, filePath: '/app/models.py', language: 'python' },
      { code: ROUTES, filePath: '/app/routes.py', language: 'python' },
    ]);
    expect(of(plain.files.find((f) => f.file.endsWith('routes.py'))!.analysis, 'idor')).toEqual([]);
  });

  it('a single file with no ownership evidence for its models reports nothing', async () => {
    expect(of(await analyze(ROUTES, 'routes.py', 'python', { includeSpeculative: true }), 'idor')).toEqual([]);
  });

  it('another route that checks the owner of the same model is evidence', async () => {
    const code = [
      'from flask import Blueprint, abort',
      'from flask_login import current_user, login_required',
      'from .models import db, Doc, Folder',
      "bp = Blueprint('docs', __name__)",
      "@bp.route('/docs/<int:id>/edit', methods=['POST'])",
      '@login_required',
      'def edit(id):',
      '    doc = Doc.query.get_or_404(id)',
      '    if doc.owner_id != current_user.id:',
      '        abort(403)',
      "    doc.title = 'x'",
      '    db.session.commit()',
      "@bp.route('/docs/<int:id>/delete', methods=['POST'])",
      '@login_required',
      'def delete(id):',                                        // 15
      '    doc = Doc.query.get_or_404(id)',
      '    db.session.delete(doc)',                             // 17
      '    db.session.commit()',
      "@bp.route('/folders/<int:id>/delete', methods=['POST'])",
      '@login_required',
      'def delete_folder(id):',
      '    folder = Folder.query.get_or_404(id)',
      '    db.session.delete(folder)',
      '    db.session.commit()',
    ].join('\n');
    expect(of(await analyze(code, 'docs.py', 'python', { includeSpeculative: true }), 'idor')).toEqual([[15, 17]]);
  });

  it('pythonOwnedModels: owner columns, relationships, scoped queries and comparisons', () => {
    expect([...pythonOwnedModels(MODELS)].sort()).toEqual(['Note', 'Post']);
    const evidence = [
      'class Album(Base):',
      "    owner = relationship('User')",
      'class Photo(SQLModel, table=True):',
      '    created_by: int = Field(foreign_key="user.id")',
      'def mine():',
      '    return Song.query.filter_by(user_id=current_user.id).all()',
      'def check(id):',
      '    clip = db.session.get(Clip, id)',
      '    if current_user.id != clip.user_id:',
      '        abort(403)',
      'def shared(id):',
      '    genre = Genre.query.get(id)',
      '    return genre.name',
    ].join('\n');
    expect([...pythonOwnedModels(evidence)].sort()).toEqual(['Album', 'Clip', 'Photo', 'Song']);
    expect(pythonProjectOwnedModels([
      { code: MODELS, language: 'python' },
      { code: evidence, language: 'python' },
      { code: 'class Note { user_id: number }', language: 'typescript' },
    ])).toEqual(['Album', 'Clip', 'Note', 'Photo', 'Post', 'Song']);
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
