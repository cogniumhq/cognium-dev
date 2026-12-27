/**
 * Django: can a view that turns the CSRF check off act on the browser's session?
 *
 * Read as widely as the file allows: the view with its decorators, for a method
 * the whole class with the classes built on it, and every function, class and
 * module value of the file that one of these names. Anything there that touches
 * `.user`, `.session` or the cookies counts, on whatever object. So does a Django
 * REST Framework view, whose framework signs the caller in by the session unless
 * the file names another way. Code of other files is not followed.
 */

import { pythonCodeOnly } from './python-imported-name.js';
import { balancedEnd } from './passes/_source-text.js';

/** `login_required`, `staff_member_required`, `LoginRequiredMixin`, `superuser_only`, … */
const LOGIN_NAME =
  '(?:permission_required|PermissionRequiredMixin|user_passes_test|UserPassesTestMixin|require_user|user_required|auth_required|\\w*(?:login|logged|staff|admin|superuser|session|authenticated)\\w*)';
const LOGIN_NAME_RE = new RegExp(`(?<![\\w])${LOGIN_NAME}(?![\\w])`, 'i');
const LOGIN_CALL_RE = new RegExp(
  `(?<![\\w])(?:${LOGIN_NAME}|method_decorator\\s{0,9}\\(\\s{0,9}${LOGIN_NAME}[^()]{0,99}\\))\\s*\\(`, 'gi');
/** Django REST Framework: a view of it, and the two lists that say who may call. */
const REST_VIEW_RE = /^@(?:\w+\.)*(?:api_view|action|permission_classes)\b|^class\b[^]*\b\w*(?:APIView|ViewSet)\b|^permission_classes\s*=/;
const FROM_IMPORT_RE = /^[ \t]*from[ \t]+([\w.]+)[ \t]+import[ \t]+(\([^)]*\)|(?:[^\n\\]|\\\n)*)/gm;
/** A DRF view base imported under another local name (`APIView as Base`). */
const DRF_VIEW_MEMBER_RE = /^(?:APIView|ViewSet|\w*ViewSet)$/;

/** Local identifiers that name a DRF `APIView` / `ViewSet` (directly or via `as`). */
function drfViewLocalNames(code: string): Set<string> {
  const names = new Set<string>();
  for (const m of code.matchAll(FROM_IMPORT_RE)) {
    const module = m[1];
    for (const part of m[2].replace(/[()\\]/g, ' ').split(/[,;]/)) {
      const bits = part.trim().split(/\s+/).filter(Boolean);
      if (bits.length === 0 || bits[0] === '*') continue;
      const member = bits[0];
      const local = bits[1] === 'as' && bits[2] ? bits[2] : member;
      const dotted = `${module}.${member}`;
      if (
        DRF_VIEW_MEMBER_RE.test(member) ||
        /\.views\.(?:APIView|ViewSet)$/.test(dotted) ||
        /\.viewsets\./.test(dotted)
      ) {
        names.add(local);
      }
    }
  }
  return names;
}

function statementIsDrfView(text: string, drfNames: ReadonlySet<string>): boolean {
  if (REST_VIEW_RE.test(text)) return true;
  if (!/^class\b/.test(text)) return false;
  const bases = text.replace(/^class\s+\w+/, '').split(')')[0] ?? '';
  for (const word of bases.match(/\w+/g) ?? []) if (drfNames.has(word)) return true;
  return false;
}
const REST_AUTH_RE = /^(?:@(?:\w+\.)*authentication_classes\b|authentication_classes\s*(?::[^=]*)?=)([^]*)$/;
/** A way to sign in that a browser does not add to a request by itself. */
const OWN_TOKEN_RE = /^(?!\w*(?:cookie|session))\w*(?:Token|JWT|Api_?Key|Signature|HMAC|OAuth2?)\w*$/i;
const SESSION_RE =
  /\.\s*(?:a?user|session|COOKIES|get_signed_cookie)\b|["'](?:HTTP_COOKIE|Cookie)["']|\bgetattr\s*\([^\n]*["'](?:user|session|COOKIES)["']|\bvars\s*\(|\b(?:a?get_user|a?login|a?logout|update_session_auth_hash)\s*\(|\b(?:\w*SessionAuth\w*|django_auth)\b/;

/** Names this file reads that keep a finding, or that say how a REST view is read. */
const KEEPS_RE = new RegExp(`^(?:${LOGIN_NAME}|\\w*(?:APIView|ViewSet)|api_view|action|permission_classes|authentication_classes|\\w*SessionAuth\\w*|django_auth|a?get_user|a?logout|method_decorator)$`, 'i');

/** One statement, over all of its rows. */
interface Statement { row: number; end: number; indent: number; text: string }

/** What the rows of a block say: the session is used, a REST view, a token instead of the session, other names. */
interface Facts { session: boolean; rest: boolean; token: boolean; names: Set<string> }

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
  const codeOnly = pythonCodeOnly(source);
  // `from … import APIView as Base`: read `Base` as what it is.
  const renamed = new Map<string, string>();
  for (const s of statementsOf(codeOnly.split('\n'))) {
    if (!/^(?:from|import)\b/.test(s.text)) continue;
    for (const m of s.text.matchAll(/(?<!\w)(\w+)\s{1,9}as\s{1,9}(\w+)/g)) {
      if (KEEPS_RE.test(m[1]) && !KEEPS_RE.test(m[2])) renamed.set(m[2], m[1]);
    }
  }
  const asWritten = readSessionUse(source, codeOnly, new Map());
  if (renamed.size === 0) return asWritten;
  // Read both ways: a name can have a second meaning, so another reading may
  // keep a finding but never lower it.
  const asImported = readSessionUse(source, codeOnly, renamed);
  return (at) => asWritten(at) || asImported(at);
}

/** The test for a file in which the names of `renamed` are read as what they are imported from. */
function readSessionUse(source: string, codeOnly: string, renamed: ReadonlyMap<string, string>): (at: number) => boolean {
  const drfViewNames = drfViewLocalNames(codeOnly);
  const plain = (row: string): string =>
    renamed.size === 0 ? row : row.replace(/(?<![\w.])[A-Za-z_]\w*/g, (name) => renamed.get(name) ?? name);
  const code = codeOnly.split('\n').map(plain);
  // With its strings: an f-string can read the session too.
  const withStrings = pythonCodeOnly(source, 'keep').split('\n').map(plain);
  const statements = statementsOf(code);
  const blocks = blocksOf(statements);
  const named = new Map<string, Block[]>();
  for (const b of blocks) if (!b.parent) named.set(b.name, [...(named.get(b.name) ?? []), b]);

  // Classes by what they are built from, values by what they are another name of.
  const namedIn = new Map<string, Block[]>();
  const builtOn = new Map<Block, Set<string>>();
  /** `w, x = v, 2` — same session alias as `w = v` for `login_required(w)`. */
  const unpackAliases = new Map<string, Set<string>>();
  const atRow = new Map(blocks.map((b) => [b.row, b]));
  for (const s of statements) {
    const b = atRow.get(s.row);
    if (!b || b.parent || b.kind === 'def') continue;
    const from = b.kind === 'class' ? s.text.replace(/^class\s+\w+/, '') : /=\s*(\w+(?:\.as_view\([^()]*\))?)\s*$/.exec(s.text)?.[1] ?? '';
    const words = new Set(from.match(/\w+/g));
    if (b.kind === 'class') builtOn.set(b, words);
    for (const word of words) namedIn.set(word, [...(namedIn.get(word) ?? []), b]);
  }
  for (const s of statements) {
    if (!atRow.get(s.row)) {
      const eq = s.text.indexOf('=');
      if (eq <= 0 || s.text.slice(eq, eq + 2) === '==') continue;
      const lhs = s.text.slice(0, eq).trim();
      const rhs = s.text.slice(eq + 1).trim();
      if (!lhs.includes(',')) continue;
      const splitComma = (text: string): string[] => {
        const parts: string[] = [];
        let depth = 0;
        let start = 0;
        for (let i = 0; i < text.length; i++) {
          const ch = text[i];
          if (ch === '(' || ch === '[' || ch === '{') depth++;
          else if (ch === ')' || ch === ']' || ch === '}') depth--;
          else if (ch === ',' && depth === 0) {
            parts.push(text.slice(start, i).trim());
            start = i + 1;
          }
        }
        parts.push(text.slice(start).trim());
        return parts;
      };
      const targets = splitComma(lhs);
      const values = splitComma(rhs);
      if (targets.length !== values.length) continue;
      for (let i = 0; i < targets.length; i++) {
        const target = targets[i];
        const source = /^(\w+)/.exec(values[i])?.[1];
        if (!/^\w+$/.test(target) || !source) continue;
        unpackAliases.set(source, new Set([...(unpackAliases.get(source) ?? []), target]));
      }
    }
  }

  // `login_required(view)` in the list of addresses, `user_passes_test(f)(View.as_view())`.
  const wrapped = new Set<string>();
  const all = code.join('\n');
  for (const m of all.matchAll(LOGIN_CALL_RE)) {
    let end = balancedEnd(all, m.index + m[0].length - 1);
    if (/^\s*\(/.test(all.slice(end, end + 20))) end = balancedEnd(all, all.indexOf('(', end));
    for (const word of all.slice(m.index + m[0].length, end).match(/\w+/g) ?? []) wrapped.add(word);
  }

  const facts = new Map<Block, Facts>();
  const factsOf = (block: Block): Facts => {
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
      const inside = statements.filter((st) => st.row >= block.from && st.row <= block.to).map((st) => st.text);
      const signs = inside.some((t) => /^(?:@|class\b)/.test(t) && LOGIN_NAME_RE.test(t.replace(/^class\s+\w+/, '')));
      const lists = inside.map((t) => REST_AUTH_RE.exec(t)?.[1]).filter((t) => t !== undefined);
      const token = lists.every((t) => (t.match(/[\w.]+/g) ?? []).every((n) => OWN_TOKEN_RE.test(n.slice(n.lastIndexOf('.') + 1))));
      known = {
        session: signs || !token || SESSION_RE.test(full),
        rest: inside.some((t) => statementIsDrfView(t, drfViewNames)),
        token: lists.length > 0 && token,
        names,
      };
      facts.set(block, known);
    }
    return known;
  };

  return (at) => {
    let view = blocks.find((b) => b.kind !== 'value' && b.from <= at && at < b.row);
    if (!view || view.kind === 'class') return true;
    const names = new Set([view.name]);
    while (view.parent) { view = view.parent; names.add(view.name); }
    const seen = new Set<Block>([view]);
    // A class built on it runs the same view, and `w = v` is the view as well.
    if (!view.parent) {
      const family = new Set([view.name]);
      for (const name of family) {
        for (const alias of unpackAliases.get(name) ?? []) {
          names.add(alias);
          family.add(alias);
        }
        for (const b of namedIn.get(name) ?? []) {
          if (b.name === name) continue;
          names.add(b.name);
          family.add(b.name);
          if (b.kind === 'class') seen.add(b);
        }
      }
    }
    if ([...names].some((n) => wrapped.has(n))) return true;
    // Its own way to sign in, or one it inherits. That of another view says nothing.
    const origins = new Set<Block>([view]);
    for (const b of origins) for (const name of builtOn.get(b) ?? []) for (const base of named.get(name) ?? []) origins.add(base);
    const token = [...origins].some((b) => factsOf(b).token);
    let rest = false;
    for (const part of seen) {
      const known = factsOf(part);
      if (known.session) return true;
      rest ||= known.rest;
      for (const name of known.names) for (const next of named.get(name) ?? []) seen.add(next);
    }
    return rest && !token;
  };
}
