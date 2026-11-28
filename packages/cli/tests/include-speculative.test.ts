/**
 * `scan --include-speculative` reports the speculative rules. Flask IDOR
 * (CWE-639) is one: a route that deletes a record of an owned model loaded by
 * its path id is reported only with the flag, tagged `speculative`, with its
 * source. The model's owner column is in another module, which a directory
 * scan reads for every file, also on the worker pool.
 */
import { test, expect, describe, beforeAll, afterAll } from 'bun:test';
import { mkdtempSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join, resolve } from 'path';

const CLI = resolve(import.meta.dir, '../src/cli.ts');

const MODELS = [
  'from flask_sqlalchemy import SQLAlchemy',
  '',
  'db = SQLAlchemy()',
  '',
  '',
  'class Note(db.Model):',
  '    id = db.Column(db.Integer, primary_key=True)',
  "    user_id = db.Column(db.Integer, db.ForeignKey('user.id'))",
  '',
  '',
  'class Label(db.Model):',
  '    id = db.Column(db.Integer, primary_key=True)',
  '    name = db.Column(db.String(40))',
  '',
].join('\n');

const ROUTES = [
  'from flask import Blueprint',
  'from flask_login import login_required',
  'from .models import db, Note, Label',
  '',
  "bp = Blueprint('notes', __name__)",
  '',
  '',
  "@bp.route('/notes/<int:nid>/delete', methods=['POST'])",
  '@login_required',
  'def delete_note(nid):',
  '    note = Note.query.get_or_404(nid)',
  '    db.session.delete(note)',
  '    db.session.commit()',
  "    return '', 204",
  '',
  '',
  "@bp.route('/labels/<int:lid>/delete', methods=['POST'])",
  '@login_required',
  'def delete_label(lid):',
  '    label = Label.query.get_or_404(lid)',
  '    db.session.delete(label)',
  '    db.session.commit()',
  "    return '', 204",
  '',
].join('\n');

let root: string;

beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), 'cog-speculative-'));
  writeFileSync(join(root, 'models.py'), MODELS);
  writeFileSync(join(root, 'routes.py'), ROUTES);
});

afterAll(() => rmSync(root, { recursive: true, force: true }));

type Report = {
  results: Array<{ file: string; vulnerabilities: Array<{ type: string; line: number; cwe?: string; source?: { line: number }; tags?: string[] }> }>;
};

async function idorFindings(...extra: string[]) {
  const out = join(root, `report-${extra.join('_') || 'default'}.json`);
  const proc = Bun.spawn(['bun', 'run', CLI, 'scan', root, '-f', 'json', '--category', 'security', '-q', '-o', out, ...extra], {
    stdout: 'pipe',
    stderr: 'pipe',
    env: { ...process.env, NO_COLOR: '1' },
    cwd: root,
  });
  await proc.exited;
  const report = JSON.parse(await Bun.file(out).text()) as Report;
  return report.results.flatMap(r => r.vulnerabilities.filter(v => v.type === 'idor').map(v => ({ file: r.file, ...v })));
}

describe('scan --include-speculative', () => {
  test('without the flag, no IDOR finding', async () => {
    expect(await idorFindings()).toEqual([]);
  }, 60_000);

  for (const threads of ['1', '4']) {
    test(`with the flag (${threads} thread(s)), the owned model's delete is reported and the unowned one is not`, async () => {
      const found = await idorFindings('--threads', threads, '--include-speculative');
      expect(found.map(f => [f.file.endsWith('routes.py'), f.source?.line, f.line, f.cwe])).toEqual([[true, 10, 12, 'CWE-639']]);
      expect(found[0]!.tags).toContain('speculative');
    }, 60_000);
  }
});
