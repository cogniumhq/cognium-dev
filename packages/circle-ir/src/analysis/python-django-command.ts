/**
 * Python: `super().execute(…)` in a Django management command.
 *
 * `BaseCommand.execute(*args, **options)` runs the command; a class that adds
 * something to it calls the inherited method. It has the name of a cursor's
 * `execute`, and only the class tells the two apart: it derives from a class
 * of `django.core.management`, or from one called `…Command` in a file of
 * `management/commands`, where Django looks for commands.
 */
import { FROM_IMPORT_RE, pythonCodeOnly } from './python-imported-name.js';
import { pythonBlocks, type PythonBlock } from './python-name-values.js';

const INHERITED_EXECUTE_RE = /(?<![\w.])super[ \t]{0,9}\([ \t]{0,9}(?:\w+[ \t]{0,9},[ \t]{0,9}\w+[ \t]{0,9})?\)[ \t]{0,9}\.[ \t]{0,9}execute[ \t]{0,9}\(/;
const COMMAND_FILE_RE = /(?:^|[\\/])management[\\/]commands[\\/][^\\/]+$/;

/** A test for "the `execute` on this line runs a management command", for one file. */
export function djangoCommandReader(source: string, file: string): (line: number) => boolean {
  let rows: string[] | undefined;
  let classes: PythonBlock[] = [];
  let ofDjango = new Set<string>();
  const read = (): string[] => {
    const code = pythonCodeOnly(source);
    classes = pythonBlocks(code, 'class');
    ofDjango = new Set([...code.matchAll(FROM_IMPORT_RE)].filter(m => /^django\.core\.management(?:\.|$)/.test(m[1]!))
      .flatMap(m => m[2]!.replace(/[()\\]/g, ' ').split(',').map(part => part.trim().split(/\s+/).pop()!)));
    return code.split('\n');
  };
  const isCommand = (name: string, seen: Set<string>): boolean => {
    if (ofDjango.has(name)) return /Command$/.test(name);
    if (seen.has(name)) return false;
    seen.add(name);
    const own = classes.filter(c => c.name === name);
    if (own.length === 0) return COMMAND_FILE_RE.test(file) && /Command$/.test(name);
    // With a second base, `super()` may be that one.
    return own.every(c => {
      const bases = basesOf(c);
      return bases.length > 0 && bases.every(b => /Mixin$/.test(b) || isCommand(b, seen)) && bases.some(b => !/Mixin$/.test(b));
    });
  };
  return line => {
    if (!/\bsuper\b/.test(source)) return false;
    rows ??= read();
    const row = rows[line - 1] ?? '';
    if (!INHERITED_EXECUTE_RE.test(row) || row.match(/\bexecute\s*\(/g)!.length !== 1) return false;
    const around = classes.filter(c => c.from <= line && line <= c.to).pop();
    return around !== undefined && isCommand(around.name, new Set());
  };
}

/** `Base`, `management.BaseCommand` → its last name; keywords (`metaclass=…`) and type arguments left out. */
function basesOf(block: PythonBlock): string[] {
  const list = block.head.slice(block.head.indexOf('(') + 1).replace(/\)\s*$/, '').replace(/\[[^[\]]*\]/g, '');
  if (!block.head.includes('(')) return [];
  return list.split(',').map(b => b.trim()).filter(b => b !== '' && !b.includes('=')).map(b => b.split('.').pop()!.trim());
}
