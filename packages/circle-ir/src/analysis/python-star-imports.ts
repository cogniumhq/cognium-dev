/**
 * Python: names that a star import of another project module rebinds
 * (cognium-dev#1812).
 *
 *   from flask import redirect, url_for
 *   from app.util import *            # app/util.py: def url_for(…)
 *
 * One file cannot tell this from `from datetime import *`, so only a project
 * scan reads it, and only a module of the project that is seen to bind the name.
 */

import { FROM_IMPORT_RE, pythonCodeOnly, pythonNameIsOnly } from './python-imported-name.js';
import { ADDRESS_BUILDERS } from './python-own-address.js';
import { PythonModuleIndex } from './python-project-constants.js';

/** By file path, the names a star import rebinds there: plain data, so it can be sent to a worker. */
export type PythonStarNames = ReadonlyMap<string, readonly string[]>;

type Origin = 'framework' | 'other' | undefined;

const FRAMEWORK_RE = /^(?:flask|quart|django)(?:\.|$)/;
const STAR_RE = /\bimport[ \t]*\*/;

/** A name to look up in another module of the project, and what it counts as when it is not seen there. */
interface Follow { file: string; name: string; unseen: Origin }

/** `__all__ = ['a', 'b']`; undefined without one, null when it cannot be read. */
function exportList(source: string): string[] | null | undefined {
  const text = pythonCodeOnly(source, 'keep');
  if (!/^__all__\b/m.test(text)) return undefined;
  const list = /^__all__ ?= ?[[(]([^\][()]*)[\])][ \t]*$/m.exec(text)?.[1];
  if (list === undefined || (text.match(/\b__all__\b/g) ?? []).length > 1) return null;
  return [...list.matchAll(/["'](\w+)["']/g)].map((m) => m[1]);
}

/**
 * For `AnalyzerOptions.pythonStarNames`: the files of the project in which
 * `url_for`, `reverse` or `reverse_lazy` was imported from the framework and is
 * then replaced by a star import of a project module that binds it to something
 * else, itself or by a star import of its own.
 */
export function pythonStarNames(
  files: ReadonlyArray<{ filePath: string; code: string; language: string }>,
): PythonStarNames {
  const out = new Map<string, readonly string[]>();
  const python = files.filter((f) => f.language === 'python');
  const users = python.filter((f) => STAR_RE.test(f.code) && [...ADDRESS_BUILDERS.keys()].some((name) => f.code.includes(name)));
  if (users.length === 0) return out;

  const index = new PythonModuleIndex(python);
  const sources = new Map(python.map((f) => [f.filePath, f.code] as const));
  const codes = new Map<string, string>();
  const codeOf = (file: string): string => {
    let code = codes.get(file);
    if (code === undefined) codes.set(file, (code = pythonCodeOnly(sources.get(file) ?? '')));
    return code;
  };

  /**
   * What the top level of a module leaves `name` bound to; once per module, and
   * undefined while modules import each other. The modules being read are kept
   * in a list, not in nested calls, so a chain of imports can have any length.
   */
  const known = new Map<string, Origin>();
  const bindingOf = (file: string, name: string, targets: readonly string[]): Origin => {
    const keyOf = (f: string, n: string): string => `${f}\n${n}\n${targets[0]}`;
    const open: Array<{ key: string; reader: Generator<Follow, Origin, Origin> }> = [];
    const start = (f: string, n: string): void => {
      const key = keyOf(f, n);
      if (known.has(key)) return;
      known.set(key, undefined);
      open.push({ key, reader: readBinding(f, n, targets) });
    };
    start(file, name);
    let answer: Origin;
    while (open.length > 0) {
      const { key, reader } = open[open.length - 1];
      const step = reader.next(answer);
      answer = undefined;
      if (step.done) {
        open.pop();
        known.set(key, (answer = step.value));
        continue;
      }
      const depth = open.length;
      start(step.value.file, step.value.name);
      if (open.length === depth) answer = known.get(keyOf(step.value.file, step.value.name));
    }
    return known.get(keyOf(file, name));
  };

  function* readBinding(file: string, name: string, targets: readonly string[]): Generator<Follow, Origin, Origin> {
    const code = codeOf(file);
    const found: Array<{ at: number; what: () => Origin | Follow }> = [];
    for (const m of code.matchAll(new RegExp(`^(?:(?:async[ \\t]+)?(?:def|class)[ \\t]+${name}\\b|${name}[ \\t]*(?::[^=\\n]*)?=(?!=))`, 'gm'))) {
      found.push({ at: m.index, what: () => 'other' });
    }
    for (const m of code.matchAll(FROM_IMPORT_RE)) {
      if (/^[ \t]/.test(m[0])) continue;
      for (const part of m[2].replace(/[()\\]/g, ' ').split(/[,;]/)) {
        const [member, as, alias] = part.trim().split(/\s+/);
        if (member === '*') found.push({ at: m.index, what: () => throughStar(file, m[1], name, targets) });
        else if ((as === 'as' ? alias : member) === name) {
          found.push({ at: m.index, what: () => throughName(file, m[1], member, targets) });
        }
      }
    }
    // The last binding wins.
    for (const { what } of found.sort((x, y) => y.at - x.at)) {
      const next = what();
      const origin = typeof next === 'object' ? (yield next) ?? next.unseen : next;
      if (origin) return origin;
    }
    return undefined;
  }

  /** What `from module import name` in `file` stands for: a module of the project may only pass it on. */
  const throughName = (file: string, module: string, name: string, targets: readonly string[]): Origin | Follow => {
    if (FRAMEWORK_RE.test(module)) return targets.some((target) => target.endsWith(`.${name}`)) ? 'framework' : 'other';
    const from = index.resolve(file, module)?.file;
    return from === undefined ? 'other' : { file: from, name, unseen: 'other' };
  };

  /** What `from module import *` in `file` binds `name` to; undefined when the module is not of the project. */
  const throughStar = (file: string, module: string, name: string, targets: readonly string[]): Origin | Follow => {
    if (targets.includes(`${module}.${name}`)) return 'framework';
    const from = index.resolve(file, module)?.file;
    if (from === undefined || !(codeOf(from).includes(name) || STAR_RE.test(codeOf(from)))) return undefined;
    const exported = exportList(sources.get(from) ?? '');
    return exported && !exported.includes(name) ? undefined : { file: from, name, unseen: undefined };
  };

  for (const { filePath, code } of users) {
    const lines = code.split('\n');
    const names = [...ADDRESS_BUILDERS]
      .filter(([name, targets]) => code.includes(name) &&
        targets.some((target) => pythonNameIsOnly(lines, name, target)) &&
        // An import in the function that redirects is nearer than any of the file.
        !new RegExp(`^[ \\t]+from[ \\t][^\\n]*\\b${name}\\b`, 'm').test(codeOf(filePath)) &&
        bindingOf(filePath, name, targets) === 'other')
      .map(([name]) => name);
    if (names.length > 0) out.set(filePath, names);
  }
  return out;
}
