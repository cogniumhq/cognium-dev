/**
 * Django: a column of a record that a template prints without escaping, where
 * the project stores a value of the request in that column as it came (stored
 * XSS, CWE-79).
 *
 *   note.title = request.POST.get('title')      # views.py
 *   {{ note.title|safe }}                       # note.html
 *
 * `rawTemplateFlows` follows a value from the request into the page of the same
 * answer. Here the database lies between, so the two ends are matched by what
 * the project itself writes: the template's name is the one of the model
 * (`note`, or `n` in `{% for n in notes %}`), and the column belongs to it.
 */

import type { SastFinding } from '../types/index.js';
import { KEEPS_MARKUP } from './python-raw-templates.js';

const OUTPUT = /\{\{-?\s*([A-Za-z_]\w*)\.([A-Za-z_]\w*)\s*((?:\|\s*\w+\s*)+)-?\}\}/g;
const COMMENT = /\{#[^]*?#\}|\{%\s*comment\s*%\}[^]*?\{%\s*endcomment\s*%\}|<!--[^]*?-->/g;
const CLEANS = /\b(?:bleach|nh3|strip_tags|escape|sanitize\w*|clean_html|format_html|conditional_escape|int|float|Decimal|bool|len)\b/i;
const READS = /\brequest\s*\.\s*(?:POST|GET|data|query_params)\b/;
/** Columns of Django's own `User` that hold free text. */
const USER_TEXT: ReadonlySet<string> = new Set(['username', 'first_name', 'last_name']);

interface File { code: string; filePath: string }

/** A row up to its comment. A `#` inside a text ends it too: that can only lose a column. */
const withoutComment = (row: string): string => row.split('#')[0]!;
const plain = (name: string): string => name.replace(/_/g, '').toLowerCase();

/** Model → its text columns. A model whose code cleans text is left out. */
function textColumns(files: ReadonlyArray<File>): Map<string, Set<string>> {
  const models = new Map<string, Set<string>>();
  for (const { code } of files) {
    if (code.split('\n').some(l => /django\.contrib\.auth\.models\s+import\b/.test(l) && /\bUser\b/.test(l))) models.set('user', new Set(USER_TEXT));
  }
  for (const { code } of files) {
    if (!/\bfrom\s+django\.db\s+import\b|\bmodels\.Model\b/.test(code)) continue;
    const rows = code.split('\n').map(withoutComment);
    rows.forEach((row, at) => {
      const name = /^class\s+(\w+)\s*\([^)]*\bModel\s*\)\s*:/.exec(row)?.[1];
      if (!name) return;
      const next = rows.findIndex((r, i) => i > at && /^\S/.test(r));
      const body = rows.slice(at + 1, next < 0 ? undefined : next);
      if (body.some(r => CLEANS.test(r))) return;
      const columns = body.filter(r => !/\bchoices\s*=/.test(r)).map(r => /^(\w+)\s*=\s*models\.(?:Char|Text)Field\s*\(/.exec(r.trim())?.[1]);
      models.set(plain(name), new Set(columns.filter(c => c !== undefined)));
    });
  }
  return models;
}

/** `column` → where a view stores a request value in it: `x.column = …` or `Model(column=…)`. */
function storedColumns(files: ReadonlyArray<File>, columns: ReadonlySet<string>): Map<string, { file: string; line: number }> {
  const stored = new Map<string, { file: string; line: number }>();
  for (const { code, filePath } of files) {
    if (!READS.test(code)) continue;
    let read = new Set<string>();
    code.split('\n').forEach((row, i) => {
      if (/^\s*(?:async\s+)?def\s/.test(row)) read = new Set();
      const text = withoutComment(row).trim();
      const fromRequest = (value: string): boolean => !CLEANS.test(value)
        && (READS.test(value) || read.has(/^\w+/.exec(value.trim())?.[0] ?? '') && /^\w+[\s,)]*$/.test(value.trim()));
      const local = /^(\w+)\s*=(?!=)(.+)$/.exec(text);
      const attribute = /^\w+\.(\w+)\s*=(?!=)(.+)$/.exec(text);
      let end = text.length;
      while (end > 0 && ' ,)'.includes(text[end - 1]!)) end--;
      const keyword = /(?:^|[(,\s])(\w+)\s?=\s?(\w+)$/.exec(text.slice(0, end));
      const column = attribute ?? keyword;
      if (column && columns.has(column[1]!) && !stored.has(column[1]!) && fromRequest(column[2]!)
        && (attribute || row.search(/\S/) > 0)) stored.set(column[1]!, { file: filePath, line: i + 1 });
      if (local) {
        const others = [...read].filter(name => name !== local[1]);
        read = new Set(fromRequest(local[2]!) ? [...others, local[1]!] : others);
      }
    });
  }
  return stored;
}

/** The findings by template file. */
export function storedMarkupFindings(files: ReadonlyArray<File>): Map<string, SastFinding[]> {
  const found = new Map<string, SastFinding[]>();
  const pages = files.filter(f => /\.html?$/i.test(f.filePath) && /\.\w+\s*\|[^}]*\bsafe\b/.test(f.code));
  if (pages.length === 0) return found;
  const python = files.filter(f => /\.py$/i.test(f.filePath) && !/(?:^|[\\/])(?:tests?|migrations)(?:[\\/]|\.py$|_)/i.test(f.filePath));
  const models = textColumns(python);
  if (models.size === 0) return found;
  const stored = storedColumns(python, new Set([...models.values()].flatMap(c => [...c])));
  if (stored.size === 0) return found;
  for (const { code, filePath } of pages) {
    const text = code.replace(COMMENT, c => c.replace(/[^\n]/g, ' '));
    for (const m of text.matchAll(OUTPUT)) {
      const filters = [...m[3]!.matchAll(/\|\s*(\w+)/g)].map(f => f[1]!);
      if (filters[filters.length - 1] !== 'safe' || !filters.every(f => KEEPS_MARKUP.has(f))) continue;
      const list = new RegExp(`\\{%-?\\s*for\\s+${m[1]}\\s+in\\s+(?:\\w+\\.)?(\\w+?)(?:_list|_set|s)?(?:\\.all|\\.items)?\\s*(?:reversed\\s*)?-?%\\}`).exec(text);
      const model = models.has(plain(m[1]!)) ? plain(m[1]!) : plain(list?.[1] ?? '');
      const at = models.get(model)?.has(m[2]!) ? stored.get(m[2]!) : undefined;
      if (!at) continue;
      const line = text.slice(0, m.index).split('\n').length;
      const findings = found.get(filePath) ?? [];
      findings.push({
        id: `xss-${filePath}-${line}-${m[2]}`,
        pass: 'stored-markup',
        category: 'security',
        rule_id: 'xss',
        cwe: 'CWE-79',
        severity: 'high',
        level: 'error',
        message: `Stored XSS: \`${m[1]}.${m[2]}\` is printed with \`|safe\`, and ${at.file.split(/[\\/]/).pop()}:${at.line} stores a value of the request in that column as it came. `
          + 'Markup that one user saves runs in the browser of everyone who opens the page.',
        file: filePath,
        line,
        snippet: code.split('\n')[line - 1]!.trim().substring(0, 120),
        fix: `Remove \`|safe\` so that Django escapes the value, or clean it before it is stored.`,
      });
      found.set(filePath, findings);
    }
  }
  return found;
}
