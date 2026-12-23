// Provider: ids computed from the labeller's own view of a declaration
// (identity = file module, enclosing names, kind, name and signature; body =
// the declaration's tokens without whitespace and comments), and of each
// nested or anonymous function (identity = enclosing declaration and
// structural path, flagged `unstable:anonymous`). It implements the labelling
// rule as ids, so on the sealed sets it scores 100% precision and recall: a
// check of the harness and the labels, not of any engine.

import { createHash } from 'node:crypto';
import { declarationsOf } from '../label.mjs';
import { declarationsOfJava } from '../label-java.mjs';

export const name = 'reference';

const h = s => createHash('sha256').update(s).digest('hex').slice(0, 26);

export async function describe() {
  return { provider: name, scheme: 'reference' };
}

export async function derive(code, file) {
  const r = file.endsWith('.java') ? declarationsOfJava(file, code) : declarationsOf(file, code, { nested: true });
  const decls = r.decls.map(d => ({
    id: h(d.key),
    body_id: h(d.key) + '.' + h(d.full.w.join('\u0001')),
    name: d.name,
    kind: d.kind,
    start_line: d.start,
    end_line: d.end,
    parent: d.parentKey === null ? null : h(d.parentKey),
  }));
  for (const n of r.nested ?? []) {
    decls.push({
      id: h(n.key),
      body_id: h(n.key) + '.' + h(n.full.w.join('\u0001')),
      name: n.name,
      kind: n.kind,
      start_line: n.start,
      end_line: n.end,
      start_column: n.col,
      parent: h(n.enclosingKey),
      flags: ['unstable:anonymous'],
    });
  }
  return { scheme: 'reference', file, decls, partial: r.partial };
}
