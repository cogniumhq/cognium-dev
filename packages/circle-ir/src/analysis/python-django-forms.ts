/**
 * Django: a `ModelForm` of the built-in `User` that lets a visitor set the
 * account's own rights.
 *
 * `exclude = ['groups', 'last_login']` leaves every other column in the form,
 * `is_superuser` and `is_staff` among them. Forms of the admin site are left
 * out: only staff opens them.
 */

import type { SastFinding } from '../types/index.js';

const RIGHTS = ['is_superuser', 'is_staff'];

export function findUserFormsWithRights(code: string, file: string): SastFinding[] {
  if (!/ModelForm\b/.test(code) || !/\bexclude\s*=/.test(code)) return [];
  if (/(?:^|[\\/])admin(?:[\\/]|\.py$|_)/i.test(file)) return [];
  const lines = code.split('\n');
  if (!lines.some(l => (/^\s*from\s+django\.contrib\.auth\.models\s+import\b/.test(l) && /\bUser\b/.test(l)) || /^User\s*=\s*get_user_model\(\s*\)/.test(l))) return [];
  const found: SastFinding[] = [];
  lines.forEach((row, at) => {
    const form = /^(\s*)class\s+(\w+)\s*\(([^)]*)\)\s*:/.exec(row);
    if (!form || !/(?:^|[\s,.])ModelForm\b/.test(form[3]!) || /admin/i.test(form[2]!)) return;
    let end = at + 1;
    while (end < lines.length && (!lines[end]!.trim() || lines[end]!.search(/\S/) > form[1]!.length)) end++;
    const body = lines.slice(at, end);
    if (!body.some(l => /^model\s*=\s*User\s*(?:$|#)/.test(l.trim())) || body.some(l => /^fields\s*=/.test(l.trim()))) return;
    const from = body.findIndex(l => /^exclude\s*=\s*[[(]/.test(l.trim()));
    if (from < 0) return;
    const text = body.slice(from).join('\n');
    const list = text.slice(text.search(/[[(]/) + 1).split(/[\])]/)[0]!;
    // Only a list written out in full tells which columns are left.
    if (list.replace(/'[^'\n]*'|"[^"\n]*"/g, '').replace(/[\s,]/g, '') !== '') return;
    const left = RIGHTS.filter(r => !new RegExp(`['"]${r}['"]`).test(list));
    if (left.length === 0) return;
    const line = at + 1 + from;
    found.push({
      id: `mass-assignment-${file}-${line}`,
      pass: 'language-sources',
      category: 'security',
      rule_id: 'mass-assignment',
      cwe: 'CWE-915',
      severity: 'high',
      level: 'error',
      message: `Mass assignment: \`${form[2]}\` is a form of the \`User\` model with every column that \`exclude\` does not name, \`${left.join('` and `')}\` among them. `
        + 'Whoever sends the form can give the account these rights.',
      file,
      line,
      snippet: lines[line - 1]!.trim().substring(0, 120),
      fix: "Name the columns the form may set: `fields = ['username', 'email']`.",
    });
  });
  return found;
}
