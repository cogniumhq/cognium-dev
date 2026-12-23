// Score a provider's ids against the sealed labels.
//
// A provider derives ids per file. For each labelled declaration of the
// earlier commit, the harness finds the provider's declaration for it (the
// join), looks for a declaration with the same `id` in the later commit, and
// predicts:
//   stable   — same id and same body_id;
//   body     — same id, different body_id;
//   identity — no declaration with that id in the later commit;
//   none     — the provider has no declaration for it at all.
// A `stable` prediction counts as correct only when the later declaration it
// found is the one the label pairs it with. Nested and anonymous functions
// (stable-labels@2) are counted apart from the named declarations.

/**
 * The provider's declaration for a labelled one: a file's root module for the
 * file itself; otherwise the innermost declaration with the same name whose
 * line range holds the label's name line; failing that, the innermost one that
 * starts on the label's first line or name line. Declarations flagged
 * `unstable:anonymous` are considered only when the provider has no others.
 */
export function joinDecl(engineDecls, at) {
  if (!engineDecls || engineDecls.length === 0) return null;
  if (at.isFile) return engineDecls.find(d => d.parent === null || d.parent === undefined) ?? null;
  const span = d => d.end_line - d.start_line;
  const pick = list => {
    if (list.length === 0) return null;
    const sorted = [...list].sort((a, b) => span(a) - span(b) || (a.kind === at.kind ? 0 : 1) - (b.kind === at.kind ? 0 : 1) || a.start_line - b.start_line);
    return sorted[0];
  };
  // Labels never cover functions nested in a body; prefer the provider's
  // declarations that are not flagged as such.
  const all = engineDecls.filter(d => d.parent !== null && d.parent !== undefined);
  const named = all.filter(d => !(d.flags ?? []).includes('unstable:anonymous'));
  const inner = named.length > 0 ? named : all;
  const byName = inner.filter(d => d.name === at.name && d.start_line <= at.line && at.line <= d.end_line);
  if (byName.length > 0) return pick(byName);
  return pick(inner.filter(d => d.start_line === at.start || d.start_line === at.line));
}

/**
 * The provider's declaration for a labelled nested function (stable-labels@2):
 * among its declarations other than the file's, those spanning the same lines,
 * preferring ones flagged `unstable:anonymous`; then the one starting at the
 * label's column when the provider gives `start_column`; otherwise, when
 * several remain, the `ordinal`-th in source order (`ordinal` counts the
 * labelled nested functions on the same lines before this one).
 */
export function joinNested(engineDecls, at) {
  if (!engineDecls || engineDecls.length === 0) return null;
  const all = engineDecls.filter(d => d.parent !== null && d.parent !== undefined && d.start_line === at.start && d.end_line === at.end);
  const anon = all.filter(d => (d.flags ?? []).includes('unstable:anonymous'));
  const list = anon.length > 0 ? anon : all;
  if (list.length === 0) return null;
  const atCol = list.filter(d => Number.isInteger(d.start_column) && d.start_column === at.col);
  if (atCol.length > 0) return atCol[0];
  if (list.length === 1) return list[0];
  const sorted = list.map((d, i) => [d, i]).sort((x, y) => (x[0].start_column ?? 0) - (y[0].start_column ?? 0) || x[1] - y[1]).map(x => x[0]);
  return sorted[Math.min(at.ordinal ?? 0, sorted.length - 1)];
}

/** For each nested record, how many nested records of the same file and lines come before it (by column). */
function nestedOrdinals(records, side) {
  const out = new Map();
  const groups = new Map();
  for (const r of records) {
    if (!r.nested) continue;
    const at = side === 'before' ? r : r.after;
    if (!at) continue;
    const k = `${at.file ?? r.file}\u0000${at.start}\u0000${at.end}`;
    const g = groups.get(k);
    if (g) g.push([r, at.col]); else groups.set(k, [[r, at.col]]);
  }
  for (const g of groups.values()) {
    g.sort((x, y) => x[1] - y[1]);
    g.forEach(([r], i) => out.set(r, i));
  }
  return out;
}

function isFileRecord(r) {
  return r.kind === 'module' && r.chain === '' && r.name === '';
}

const PRED = ['stable', 'body', 'identity', 'none'];
const LABELS = ['stable', 'body', 'identity'];

function emptyCounts() {
  const confusion = {};
  for (const l of LABELS) confusion[l] = Object.fromEntries(PRED.map(p => [p, 0]));
  return {
    scored: 0, tp: 0, fp: 0, fn: 0, wrong_partner: 0, judgement: {}, unjoined: 0, unjoined_partial: 0, unjoined_partial_stable: 0,
    confusion,
    // Node ids under correctly stable bodies: compared only where the provider gave any; `without` had none on either side.
    nodes: { checked: 0, kept: 0, without: 0 },
  };
}

function labelClass(r) {
  return r.label === 'stable' ? 'stable' : r.change;
}

/**
 * Score one pair. `engine.before` / `engine.after` map a file path to the
 * provider's declarations for it; `engine.partial`, when present, holds the
 * `before` / `after` files the provider reported as only partly parsed;
 * `engine.nodes`, when present, maps `before|after` → file → body_id → node ids.
 */
export function scorePair(records, engine) {
  const counts = emptyCounts();
  const nested = emptyCounts();
  const misses = [];
  const ordBefore = nestedOrdinals(records, 'before');
  const ordAfter = nestedOrdinals(records, 'after');
  const afterById = new Map();
  for (const decls of engine.after.values()) {
    for (const d of decls) if (!afterById.has(d.id)) afterById.set(d.id, d);
  }
  for (const r of records) {
    const c = r.nested ? nested : counts;
    if (r.judgement) {
      c.judgement[r.judgement] = (c.judgement[r.judgement] ?? 0) + 1;
      continue;
    }
    const isFile = !r.nested && isFileRecord(r);
    const find = (decls, at, ordinal) => (r.nested
      ? joinNested(decls, { start: at.start, end: at.end, col: at.col, ordinal })
      : joinDecl(decls, { isFile, name: r.name, kind: r.kind, line: at.line, start: at.start }));
    const eb = find(engine.before.get(r.file), r, ordBefore.get(r));
    let pred;
    let partnerOk = true;
    let ea = null;
    if (!eb) {
      pred = 'none';
      c.unjoined++;
      if (engine.partial && engine.partial.before.has(r.file)) {
        c.unjoined_partial++;
        if (r.label === 'stable') c.unjoined_partial_stable++;
      }
    } else {
      ea = afterById.get(eb.id) ?? null;
      if (!ea) pred = 'identity';
      else pred = ea.body_id === eb.body_id ? 'stable' : 'body';
      if (pred === 'stable' && r.after) {
        const want = find(engine.after.get(r.after.file), r.after, ordAfter.get(r));
        partnerOk = want === ea;
      }
    }
    const label = labelClass(r);
    c.scored++;
    c.confusion[label][pred]++;
    const engineStable = pred === 'stable';
    if (engineStable && r.after && !partnerOk) c.wrong_partner++;
    if (label === 'stable') {
      if (engineStable && partnerOk) {
        c.tp++;
        if (engine.nodes) {
          const nb = [...(engine.nodes.before.get(r.file)?.get(eb.body_id) ?? [])].sort();
          const na = [...(engine.nodes.after.get(r.after.file)?.get(ea.body_id) ?? [])].sort();
          if (nb.length === 0 && na.length === 0) {
            c.nodes.without++;
          } else {
            c.nodes.checked++;
            if (nb.length === na.length && nb.every((x, i) => x === na[i])) c.nodes.kept++;
            else misses.push({ ...where(r), label, pred, note: 'node ids changed' });
          }
        }
      } else {
        // A stable claim matched to the wrong declaration is wrong twice: a miss and a false stable.
        c.fn++;
        if (engineStable) c.fp++;
        misses.push({ ...where(r), label, pred: engineStable ? 'stable (wrong partner)' : pred });
      }
    } else if (engineStable) {
      c.fp++;
      misses.push({ ...where(r), label, pred });
    } else if (label !== pred) {
      misses.push({ ...where(r), label, pred });
    }
  }
  return { counts, nested, misses };
}

function where(r) {
  const w = { file: r.file, line: r.line, kind: r.kind, name: (r.chain ? r.chain + '.' : '') + r.name };
  if (r.nested) Object.assign(w, { nested: true, path: r.path });
  return w;
}

/** Add `b`'s counts into `a`. */
export function addCounts(a, b) {
  for (const k of ['scored', 'tp', 'fp', 'fn', 'wrong_partner', 'unjoined', 'unjoined_partial', 'unjoined_partial_stable']) a[k] += b[k];
  for (const [k, v] of Object.entries(b.judgement)) a.judgement[k] = (a.judgement[k] ?? 0) + v;
  for (const l of LABELS) for (const p of PRED) a.confusion[l][p] += b.confusion[l][p];
  a.nodes.checked += b.nodes.checked;
  a.nodes.kept += b.nodes.kept;
  a.nodes.without += b.nodes.without;
  return a;
}

export function totals() {
  return emptyCounts();
}

/** `{ value, num, den }`; value is null when the denominator is zero. */
export function ratio(num, den) {
  return { value: den === 0 ? null : num / den, num, den };
}

/** Precision and recall of `stable`, and the two clauses of the acceptance line, from counts. */
export function metrics(c) {
  const bodyRow = c.confusion.body;
  const idRow = c.confusion.identity;
  return {
    precision: ratio(c.tp, c.tp + c.fp),
    recall: ratio(c.tp, c.tp + c.fn),
    // A changed body gets a new body id and keeps its declaration id.
    body_keeps_decl: ratio(bodyRow.body, PRED.reduce((s, p) => s + bodyRow[p], 0)),
    // A changed identity (signature, name, enclosing type, file) gets a new declaration id;
    // `identity_no_decl` is how often the provider had no declaration to judge at all.
    identity_new_decl: ratio(idRow.identity, PRED.reduce((s, p) => s + idRow[p], 0)),
    identity_no_decl: ratio(idRow.none, PRED.reduce((s, p) => s + idRow[p], 0)),
  };
}

export function formatRatio(r) {
  return r.value === null ? `n/a (0/0)` : `${(r.value * 100).toFixed(1)}% (${r.num}/${r.den})`;
}
