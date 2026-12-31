/**
 * Python: `render_template_string` on a text the function put together from the
 * requested address or from the text of an error.
 *
 *   template = '<h3>%s</h3>' % request.url
 *   return render_template_string(template)
 *
 * The address and an error text are no sources of their own: a redirect to
 * `request.url` or a logged error is harmless. As the text of a template both
 * are code (CWE-1336): Flask decodes the address, and an error of a database
 * or a parser repeats the value it failed on.
 */

import type { SastFinding } from '../types/index.js';

const CALL = /(?<![\w.])render_template_string\(\s*([A-Za-z_]\w*)\s*[,)]/;
const TEXT = /[fFrRbBuU]{0,2}(?:'''[^]*?'''|"""[^]*?"""|'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*")/g;
const ADDRESS = /\brequest\s*\.\s*(?:url|base_url|path|full_path)\b/;
const ESCAPED = /\b(?:escape|quote|quote_plus|Markup\.escape|bleach\.\w+)\s*\(/;

/** What is left of an expression without its texts; the fields of an f-string stay. */
function values(expression: string): string {
  return expression.replace(TEXT, text => (/^[rR]?[fF]/.test(text)
    ? [...text.matchAll(/(?<!\{)\{([^{}]+)\}/g)].map(m => m[1]).join(' , ')
    : ' '));
}

export function findBuiltTemplateText(code: string, file: string): SastFinding[] {
  if (!code.includes('render_template_string')) return [];
  const lines = code.split('\n');
  const found: SastFinding[] = [];
  lines.forEach((row, at) => {
    const name = CALL.exec(row)?.[1];
    if (!name) return;
    // The function: up to the `def` that is indented less than the call.
    const indent = row.search(/\S/);
    let start = at;
    while (start > 0 && !(/^\s*(?:async\s+)?def\s/.test(lines[start]!) && lines[start]!.search(/\S/) < indent)) start--;
    let set = at - 1;
    while (set > start && !new RegExp(`^\\s*${name}\\s*=(?!=)`).test(lines[set]!)) set--;
    if (set <= start) return;
    const built = values(lines.slice(set, at).join('\n').replace(/^[^=]*=/, ''));
    if (ESCAPED.test(built)) return;
    const errors = [...lines.slice(start, at).join('\n').matchAll(/\bexcept\b[^\n:]*\bas\s+(\w+)\s*:/g)].map(m => m[1]!);
    const error = errors.find(e => new RegExp(`(?<![\\w.])(?:str\\(\\s*${e}\\s*\\)|${e}(?:\\.args\\b[^\\n]*)?)(?=\\s*(?:$|[,)\\n]))`).test(built))
      // An error says something about the caller only where the function reads the request.
      && /\brequest\s*\./.test(lines.slice(start, at).join('\n'));
    if (!ADDRESS.test(built) && !error) return;
    found.push({
      id: `template_injection-${file}-${at + 1}`,
      pass: 'language-sources',
      category: 'security',
      rule_id: 'template_injection',
      cwe: 'CWE-1336',
      severity: 'high',
      level: 'error',
      message: `Template injection: the template text \`${name}\` contains ${error ? 'the text of an error, which can repeat a value of the request' : 'the requested address'}. `
        + 'Template syntax in it runs on the server.',
      file,
      line: at + 1,
      snippet: row.trim().substring(0, 120),
      fix: 'Keep the template text fixed and pass the value as a variable: `render_template_string("<h3>{{ value }}</h3>", value=...)`.',
    });
  });
  return found;
}
