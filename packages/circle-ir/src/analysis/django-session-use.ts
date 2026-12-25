/**
 * Django: can a view that turns the CSRF check off act on the browser's session?
 *
 * Read as widely as the file allows: the view with its decorators, for a method
 * the whole class, and every function, class and module value of the file that
 * one of these names. Anything there that touches `.user`, `.session` or the
 * cookies counts, on whatever object. Code of other files is not followed.
 */

import { pythonCodeOnly } from './python-imported-name.js';
import { balancedEnd } from './passes/_source-text.js';

/** `login_required`, `staff_member_required`, `LoginRequiredMixin`, `superuser_only`, … */
const LOGIN_NAME =
  '(?:permission_required|PermissionRequiredMixin|user_passes_test|UserPassesTestMixin|require_user|user_required|auth_required|\\w*(?:login|logged|staff|admin|superuser|session|authenticated)\\w*)';
const LOGIN_NAME_RE = new RegExp(`(?<![\\w])${LOGIN_NAME}(?![\\w])`, 'i');
const LOGIN_CALL_RE = new RegExp(`(?<![\\w])${LOGIN_NAME}\\s*\\(`, 'gi');
const SESSION_RE =
  /\.\s*(?:a?user|session|COOKIES|get_signed_cookie)\b|["'](?:HTTP_COOKIE|Cookie)["']|\bgetattr\s*\([^\n]*["'](?:user|session|COOKIES)["']|\bvars\s*\(|\b(?:a?get_user|a?login|a?logout|update_session_auth_hash)\s*\(/;

/** One statement, over all of its rows. */
interface Statement { row: number; end: number; indent: number; text: string }

/** A function, a class or a module value with the rows that belong to it. */
interface Block { kind: 'def' | 'class' | 'value'; name: string; from: number; row: number; to: number; parent?: Block }

function statementsOf(rows: readonly string[]): Statement[] {
  const found: Statement[] = [];
  for (let row = 0; row < rows.length; row++) {
    if (rows[row].trim() === '') continue;
    const from = row;
    let depth = 0;
    for (; row < rows.length; row++) {
      for (const ch of rows[row]) {
        if (ch === '(' || ch === '[' || ch === '{') depth++;
        else if (ch === ')' || ch === ']' || ch === '}') depth--;
      }
      if (depth <= 0 && !rows[row].trimEnd().endsWith('\\')) break;
    }
    const text = rows.slice(from, row + 1).join('\n');
    found.push({ row: from, end: row, indent: text.length - text.trimStart().length, text: text.trimStart() });
  }
  return found;
}

function blocksOf(statements: readonly Statement[]): Block[] {
  const blocks: Block[] = [];
  const open: Array<{ block: Block; indent: number }> = [];
  let decorators = -1;
  for (const s of statements) {
    while (open.length > 0 && open[open.length - 1].indent >= s.indent) open.pop();
    for (const o of open) o.block.to = s.end;
    if (s.text.startsWith('@')) { if (decorators < 0) decorators = s.row; continue; }
    const from = decorators < 0 ? s.row : decorators;
    decorators = -1;
    const parent = open[open.length - 1]?.block;
    const head = /^(?:async\s+)?(def|class)\s+(\w+)/.exec(s.text);
    if (head) {
      const block: Block = { kind: head[1] as 'def' | 'class', name: head[2], from, row: s.row, to: s.end, parent };
      blocks.push(block);
      open.push({ block, indent: s.indent });
    } else if (!parent) {
      const value = /^(\w+)\s*(?::[^=]*)?=(?!=)/.exec(s.text);
      if (value) blocks.push({ kind: 'value', name: value[1], from, row: s.row, to: s.end });
    }
  }
  return blocks;
}

/**
 * Returns a test for the view under the decorator on row `at` (0-based) of the
 * file. True as well when the view can't be read, so that the severity stays.
 */
export function djangoSessionUse(source: string): (at: number) => boolean {
  const code = pythonCodeOnly(source).split('\n');
  // With its strings: an f-string can read the session too.
  const withStrings = pythonCodeOnly(source, 'keep').split('\n');
  const statements = statementsOf(code);
  const blocks = blocksOf(statements);
  const named = new Map<string, Block[]>();
  for (const b of blocks) if (!b.parent) named.set(b.name, [...(named.get(b.name) ?? []), b]);

  // `login_required(view)` in the list of addresses, `user_passes_test(f)(View.as_view())`.
  const wrapped = new Set<string>();
  const all = code.join('\n');
  for (const m of all.matchAll(LOGIN_CALL_RE)) {
    let end = balancedEnd(all, m.index + m[0].length - 1);
    if (/^\s*\(/.test(all.slice(end, end + 20))) end = balancedEnd(all, all.indexOf('(', end));
    for (const word of all.slice(m.index + m[0].length, end).match(/\w+/g) ?? []) wrapped.add(word);
  }

  const facts = new Map<Block, { session: boolean; names: Set<string> }>();
  const factsOf = (block: Block): { session: boolean; names: Set<string> } => {
    let known = facts.get(block);
    if (!known) {
      const text = code.slice(block.from, block.to + 1).join('\n');
      const full = withStrings.slice(block.from, block.to + 1).join('\n');
      // `profile = …` in a function hides the view `profile` of the file there.
      const hidden = new Set<string>();
      if (block.kind === 'def' && !blocks.some((b) => b.parent === block)) {
        // Whole statements only: `owner=owner(request)` on a row of its own can be an argument.
        const own = statements.filter((st) => st.row > block.row && st.row <= block.to);
        if (!own.some((st) => /^global\b/.test(st.text))) {
          for (const st of own) hidden.add(/^(\w+)\s*=(?!=)/.exec(st.text)?.[1] ?? '');
        }
      }
      const names = new Set<string>();
      for (const m of text.matchAll(/(?<![\w.])[A-Za-z_]\w*/g)) if (!hidden.has(m[0])) names.add(m[0]);
      for (const m of full.matchAll(/(?<![\w.])([A-Za-z_]\w*)\s*\(/g)) if (!hidden.has(m[1])) names.add(m[1]);
      // Decorators anywhere in it, and what a class is built from.
      const signs = statements.some((s) => s.row >= block.from && s.row <= block.to && /^(?:@|class\b)/.test(s.text)
        && LOGIN_NAME_RE.test(s.text.replace(/^class\s+\w+/, '')));
      known = { session: signs || SESSION_RE.test(full), names };
      facts.set(block, known);
    }
    return known;
  };

  return (at) => {
    let view = blocks.find((b) => b.kind !== 'value' && b.from <= at && at < b.row);
    if (!view || view.kind === 'class') return true;
    const names = [view.name];
    while (view.parent) { view = view.parent; names.push(view.name); }
    if (names.some((n) => wrapped.has(n))) return true;
    const seen = new Set<Block>([view]);
    for (const part of seen) {
      const { session, names: used } = factsOf(part);
      if (session) return true;
      for (const name of used) for (const next of named.get(name) ?? []) seen.add(next);
    }
    return false;
  };
}
