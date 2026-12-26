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

/** A top-level statement of a module that matters for the name. */
type Step =
  | { does: 'bind'; origin: Exclude<Origin, undefined> }
  /** `__all__` without the name: from here on a star import does not get it. */
  | { does: 'hide' }
  | { does: 'star' | 'name'; from: Module };

/** What a module binds the name to, and whether its `__all__` keeps it from star imports. */
interface Outcome { origin: Origin; hidden: boolean }

/** A module of the project, for one name. */
interface Module {
  id: number;
  /** The packages it lies in, outermost first: Python runs their `__init__.py` before it. */
  packages: Module[];
  /** In the order of the file. */
  steps: Step[];
  /** The modules that reach each other through these imports; set once all of them are read. */
  group?: Group;
  /** The outcome, when it is the same whichever module is imported first. */
  settled?: Outcome;
  /** What it has bound so far in the latest run, named by its first module. */
  latest?: { run: Module; now: Outcome; step: number };
}

interface Group {
  /** More than one module, or one that imports itself. */
  cycle: boolean;
  /** Something in the group, or in what it imports, binds the name; binds it to something else than the framework's. */
  binds: boolean;
  replaces: boolean;
}

/** `__all__ = ['a', 'b']`; undefined without one, null when it cannot be read. */
function exportList(source: string): string[] | null | undefined {
  if (!source.includes('__all__')) return undefined;
  const text = pythonCodeOnly(source, 'keep');
  if (!/^__all__\b/m.test(text)) return undefined;
  const list = /^__all__ ?= ?[[(]([^\][()]*)[\])][ \t]*$/m.exec(text)?.[1];
  if (list === undefined || (text.match(/\b__all__\b/g) ?? []).length > 1) return null;
  return [...list.matchAll(/["'](\w+)["']/g)].map((m) => m[1]);
}

const nextOf = ({ packages, steps }: Module): Module[] => [...packages, ...steps.flatMap((step) => ('from' in step ? [step.from] : []))];

/**
 * Finds the import cycles among the modules that `start` reaches (Tarjan's
 * algorithm, with a list in place of nested calls: a chain of imports can have
 * any length). A cycle is complete only after all that it imports from outside.
 */
function findCycles(start: Module): void {
  if (start.group) return;
  const order = new Map<Module, { index: number; low: number }>();
  const members: Module[] = [];
  const open: Array<{ at: Module; next: Module[]; step: number }> = [];
  const enter = (at: Module): void => {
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

/** Notes what is known of the modules of a cycle, or of one module alone, once all they import is known. */
function close(members: readonly Module[]): void {
  const group: Group = { cycle: members.length > 1, binds: false, replaces: false };
  for (const member of members) member.group = group;
  let settled = true;
  for (const { packages, steps } of members) {
    for (const { group: above, settled: known } of packages) {
      if (above === group) group.cycle = true;
      settled &&= known !== undefined;
      group.binds ||= above!.binds;
      group.replaces ||= above!.replaces;
    }
    for (const step of steps) {
      if (step.does === 'bind') {
        group.binds = true;
        group.replaces ||= step.origin === 'other';
      } else if (step.does !== 'hide') {
        const next = step.from.group!;
        if (next === group) group.cycle = true;
        settled &&= step.from.settled !== undefined;
        // A name that its module does not have counts as replaced.
        group.binds ||= next.binds || step.does === 'name';
        group.replaces ||= next.replaces || step.does === 'name';
      }
    }
  }
  if (!group.binds) for (const member of members) member.settled = { origin: undefined, hidden: false };
  else if (settled && !group.cycle) members[0].settled = run(members[0]);
}

/**
 * Runs the imports as Python does when `start` is the first module: a module
 * runs once, when it is first imported and after the packages it lies in, and
 * one that is still running shows what it has bound so far.
 */
function run(start: Module): Outcome {
  const open: Module[] = [];
  const isNew = (module: Module): boolean => !module.settled && module.latest?.run !== start;
  /** Starts the module, or first a package above it. A package can import the module itself. */
  const enter = (module: Module): void => {
    const next = module.packages.find(isNew) ?? module;
    next.latest = { run: start, now: { origin: undefined, hidden: false }, step: 0 };
    open.push(next);
  };
  while (open.length > 0 || start.latest?.run !== start) {
    if (open.length === 0) { enter(start); continue; }
    const { steps, latest } = open[open.length - 1];
    const { now, step } = latest!;
    if (step === steps.length) { open.pop(); continue; }
    const todo = steps[step];
    if (todo.does === 'bind') now.origin = todo.origin;
    else if (todo.does === 'hide') now.hidden = true;
    else {
      // The step is taken once the module that it imports has run.
      if (isNew(todo.from)) { enter(todo.from); continue; }
      const seen = todo.from.settled ?? todo.from.latest!.now;
      if (todo.does === 'name') now.origin = seen.origin ?? 'other';
      else if (!seen.hidden) now.origin = seen.origin ?? now.origin;
    }
    latest!.step++;
  }
  return start.latest!.now;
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

  /** The modules seen so far, and those of them that are still to be read from the code. */
  const modules = new Map<string, { at: Follow; module: Module; read: boolean }>();
  const unread: Array<{ at: Follow; module: Module; read: boolean }> = [];
  const moduleAt = (at: Follow, targets: readonly string[]): Module => {
    const key = `${at.file}\n${at.name}\n${targets[0]}`;
    let entry = modules.get(key);
    if (!entry) modules.set(key, (entry = { at, module: { id: modules.size, packages: [], steps: [] }, read: false }));
    if (!entry.read) unread.push(entry);
    return entry.module;
  };

  /** Results by the imports of the file that comes first: many views import the same modules. */
  const results = new Map<string, Outcome>();
  /** Is `name` something else than the framework's when `file` is the first module that runs? */
  const isReplaced = (file: string, name: string, targets: readonly string[]): boolean => {
    const start = moduleAt({ file, name }, targets);
    for (let next = unread.pop(); next; next = unread.pop()) {
      if (next.read) continue;
      next.read = true;
      next.module.packages = index.packagesAbove(next.at.file).map((above) => moduleAt({ file: above, name: next.at.name }, targets));
      next.module.steps = stepsOf(next.at, targets);
    }
    findCycles(start);
    if (start.settled) return start.settled.origin === 'other';
    if (!start.group!.replaces) return false;
    // A module of a cycle can be imported again while it runs, so its result is its own.
    const key = start.group!.cycle ? `${start.id}` : [start.packages.map(({ id }) => id).join(' '),
      ...start.steps.map((step) => ('from' in step ? `${step.does} ${step.from.id}` : step.does === 'bind' ? step.origin : step.does))].join();
    let result = results.get(key);
    if (!result) results.set(key, (result = run(start)));
    return result.origin === 'other';
  };

  /** The statements at the top level of a module that matter for `name`. */
  const stepsOf = ({ file, name }: Follow, targets: readonly string[]): Step[] => {
    const code = codeOf(file);
    if (!code.includes(name) && !STAR_RE.test(code)) return [];
    const found: Array<{ at: number; what: Origin | Follow | 'hide'; star?: boolean }> = [];
    for (const m of code.matchAll(new RegExp(`^(?:(?:async[ \\t]+)?(?:def|class)[ \\t]+${name}\\b|${name}[ \\t]*(?::[^=\\n]*)?=(?!=))`, 'gm'))) {
      found.push({ at: m.index, what: 'other' });
    }
    if (exportList(sources.get(file) ?? '')?.includes(name) === false) found.push({ at: code.search(/^__all__\b/m), what: 'hide' });
    for (const m of code.matchAll(FROM_IMPORT_RE)) {
      if (/^[ \t]/.test(m[0])) continue;
      for (const part of m[2].replace(/[()\\]/g, ' ').split(/[,;]/)) {
        const [member, as, alias] = part.trim().split(/\s+/);
        if (member === '*') found.push({ at: m.index, star: true, what: throughStar(file, m[1], name, targets) });
        else if ((as === 'as' ? alias : member) === name) {
          found.push({ at: m.index, what: throughName(file, m[1], member, targets) });
        }
      }
    }
    return found.sort((x, y) => x.at - y.at).flatMap(({ what, star }): Step[] => {
      if (what === undefined) return [];
      if (what === 'hide') return [{ does: 'hide' }];
      return [typeof what === 'object' ? { does: star ? 'star' : 'name', from: moduleAt(what, targets) } : { does: 'bind', origin: what }];
    });
  };

  /** The file of the project that `file` imports as `module`. */
  const fileOf = (file: string, module: string): string | undefined =>
    /^\.+$/.test(module) ? index.packageAt(file, module.length) : index.resolve(file, module)?.file;

  /** What `from module import name` in `file` stands for: a module of the project may only pass it on. */
  const throughName = (file: string, module: string, name: string, targets: readonly string[]): Origin | Follow => {
    if (FRAMEWORK_RE.test(module)) return targets.some((target) => target.endsWith(`.${name}`)) ? 'framework' : 'other';
    const from = fileOf(file, module);
    return from === undefined ? 'other' : { file: from, name };
  };

  /** What `from module import *` in `file` binds `name` to; undefined when the module is not of the project. */
  const throughStar = (file: string, module: string, name: string, targets: readonly string[]): Origin | Follow => {
    if (targets.includes(`${module}.${name}`)) return 'framework';
    const from = fileOf(file, module);
    return from === undefined ? undefined : { file: from, name };
  };

  for (const { filePath, code } of users) {
    const lines = code.split('\n');
    const names = [...ADDRESS_BUILDERS]
      .filter(([name, targets]) => code.includes(name) &&
        targets.some((target) => pythonNameIsOnly(lines, name, target)) &&
        // An import in the function that redirects is nearer than any of the file.
        !new RegExp(`^[ \\t]+from[ \\t][^\\n]*\\b${name}\\b`, 'm').test(codeOf(filePath)) &&
        isReplaced(filePath, name, targets))
      .map(([name]) => name);
    if (names.length > 0) out.set(filePath, names);
  }
  return out;
}
