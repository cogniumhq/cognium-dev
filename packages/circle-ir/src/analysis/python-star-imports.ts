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

/** A name to look up in another module of the project. */
interface Follow { file: string; name: string }

/**
 * What the top level of a module can leave a name bound to, last binding first:
 * star imports of project modules that may bind it, then the first binding that
 * hides all others, if there is one.
 */
interface Binding {
  stars: Binding[];
  /** An import of the name itself counts as `other` when it is not seen in the module. */
  last: Exclude<Origin, undefined> | { from: Binding } | undefined;
  /** The modules that reach each other through these imports; set once all of them are read. */
  group?: Group;
  answer?: { origin: Origin };
}

/** Modules in an import cycle, or one module alone; `mixed` when its modules may differ in their answer. */
interface Group { origin: Origin; mixed: boolean }

/** `__all__ = ['a', 'b']`; undefined without one, null when it cannot be read. */
function exportList(source: string): string[] | null | undefined {
  const text = pythonCodeOnly(source, 'keep');
  if (!/^__all__\b/m.test(text)) return undefined;
  const list = /^__all__ ?= ?[[(]([^\][()]*)[\])][ \t]*$/m.exec(text)?.[1];
  if (list === undefined || (text.match(/\b__all__\b/g) ?? []).length > 1) return null;
  return [...list.matchAll(/["'](\w+)["']/g)].map((m) => m[1]);
}

const nextOf = ({ stars, last }: Binding): Binding[] => (typeof last === 'object' ? [...stars, last.from] : stars);

/**
 * Finds the import cycles among the modules that `start` reaches (Tarjan's
 * algorithm, with a list in place of nested calls: a chain of imports can have
 * any length) and what their modules bind the name to. A cycle is complete only
 * after all that it imports from outside, so its answer never rests on a module
 * that is still being read, whichever file comes first.
 */
function solve(start: Binding): void {
  if (start.group) return;
  const order = new Map<Binding, { index: number; low: number }>();
  const members: Binding[] = [];
  const open: Array<{ at: Binding; next: Binding[]; step: number }> = [];
  const enter = (at: Binding): void => {
    order.set(at, { index: order.size, low: order.size });
    members.push(at);
    open.push({ at, next: nextOf(at), step: 0 });
  };
  enter(start);
  while (open.length > 0) {
    const top = open[open.length - 1];
    const own = order.get(top.at)!;
    if (top.step < top.next.length) {
      const next = top.next[top.step++];
      if (next.group) continue;
      const seen = order.get(next);
      if (seen) own.low = Math.min(own.low, seen.index);
      else enter(next);
      continue;
    }
    open.pop();
    if (open.length > 0) {
      const importer = order.get(open[open.length - 1].at)!;
      importer.low = Math.min(importer.low, own.low);
    }
    if (own.low === own.index) close(members.splice(members.lastIndexOf(top.at)));
  }
}

/** Gives the modules of a cycle their common answer, or marks it as different by module. */
function close(members: readonly Binding[]): void {
  const group: Group = { origin: undefined, mixed: false };
  for (const member of members) member.group = group;
  const origins = new Set<Origin>();
  for (const { stars, last } of members) {
    const outside = stars.filter((star) => star.group !== group).map(originOf).find((origin) => origin !== undefined);
    const origin = outside ?? (typeof last === 'object' ? (last.from.group === group ? undefined : originOf(last.from)) ?? 'other' : last);
    if (origin) origins.add(origin);
  }
  // Each module reaches all others, so with one origin among them all have it.
  group.mixed = origins.size > 1;
  [group.origin] = origins;
}

const originOf = (binding: Binding): Origin => {
  const group = binding.group!;
  return group.mixed ? (binding.answer ??= { origin: firstOrigin(binding, group) }).origin : group.origin;
};

/**
 * What a module of a mixed cycle binds the name to when it is the first one
 * imported. A module that is still being read is taken to add nothing.
 */
function firstOrigin(start: Binding, group: Group): Origin {
  const seen = new Set([start]);
  const open = [{ at: start, step: 0, named: false }];
  while (open.length > 0) {
    const top = open[open.length - 1];
    const { stars, last } = top.at;
    const named = top.step === stars.length;
    const next = named ? (typeof last === 'object' ? last.from : undefined) : stars[top.step];
    if (named && typeof last === 'string') return last;
    if (next === undefined) {
      if (top.named) return 'other';
      open.pop();
      continue;
    }
    top.step++;
    if (next.group !== group) {
      const origin = originOf(next) ?? (named ? 'other' : undefined);
      if (origin) return origin;
    } else if (!seen.has(next)) {
      seen.add(next);
      open.push({ at: next, step: 0, named });
    } else if (named) return 'other';
  }
  return undefined;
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

  /** The bindings seen so far, and those of them that are still to be read from the code. */
  const bindings = new Map<string, { at: Follow; binding: Binding; read: boolean }>();
  const unread: Array<{ at: Follow; binding: Binding; read: boolean }> = [];
  const bindingAt = (at: Follow, targets: readonly string[]): Binding => {
    const key = `${at.file}\n${at.name}\n${targets[0]}`;
    let entry = bindings.get(key);
    if (!entry) bindings.set(key, (entry = { at, binding: { stars: [], last: undefined }, read: false }));
    if (!entry.read) unread.push(entry);
    return entry.binding;
  };

  /** What the top level of a module leaves `name` bound to. */
  const bindingOf = (file: string, name: string, targets: readonly string[]): Origin => {
    const start = bindingAt({ file, name }, targets);
    for (let next = unread.pop(); next; next = unread.pop()) {
      if (next.read) continue;
      next.read = true;
      readBinding(next.at, next.binding, targets);
    }
    solve(start);
    return originOf(start);
  };

  const readBinding = ({ file, name }: Follow, into: Binding, targets: readonly string[]): void => {
    const code = codeOf(file);
    const found: Array<{ at: number; what: () => Origin | Follow; star?: boolean }> = [];
    for (const m of code.matchAll(new RegExp(`^(?:(?:async[ \\t]+)?(?:def|class)[ \\t]+${name}\\b|${name}[ \\t]*(?::[^=\\n]*)?=(?!=))`, 'gm'))) {
      found.push({ at: m.index, what: () => 'other' });
    }
    for (const m of code.matchAll(FROM_IMPORT_RE)) {
      if (/^[ \t]/.test(m[0])) continue;
      for (const part of m[2].replace(/[()\\]/g, ' ').split(/[,;]/)) {
        const [member, as, alias] = part.trim().split(/\s+/);
        if (member === '*') found.push({ at: m.index, star: true, what: () => throughStar(file, m[1], name, targets) });
        else if ((as === 'as' ? alias : member) === name) {
          found.push({ at: m.index, what: () => throughName(file, m[1], member, targets) });
        }
      }
    }
    // The last binding wins.
    for (const { what, star } of found.sort((x, y) => y.at - x.at)) {
      const next = what();
      if (next === undefined) continue;
      if (typeof next === 'object' && star) { into.stars.push(bindingAt(next, targets)); continue; }
      into.last = typeof next === 'object' ? { from: bindingAt(next, targets) } : next;
      return;
    }
  };

  /** What `from module import name` in `file` stands for: a module of the project may only pass it on. */
  const throughName = (file: string, module: string, name: string, targets: readonly string[]): Origin | Follow => {
    if (FRAMEWORK_RE.test(module)) return targets.some((target) => target.endsWith(`.${name}`)) ? 'framework' : 'other';
    const from = index.resolve(file, module)?.file;
    return from === undefined ? 'other' : { file: from, name };
  };

  const exportsOf = new Map<string, ReturnType<typeof exportList>>();
  /** What `from module import *` in `file` binds `name` to; undefined when the module is not of the project. */
  const throughStar = (file: string, module: string, name: string, targets: readonly string[]): Origin | Follow => {
    if (targets.includes(`${module}.${name}`)) return 'framework';
    const from = index.resolve(file, module)?.file;
    if (from === undefined || !(codeOf(from).includes(name) || STAR_RE.test(codeOf(from)))) return undefined;
    if (!exportsOf.has(from)) exportsOf.set(from, exportList(sources.get(from) ?? ''));
    const exported = exportsOf.get(from);
    return exported && !exported.includes(name) ? undefined : { file: from, name };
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
