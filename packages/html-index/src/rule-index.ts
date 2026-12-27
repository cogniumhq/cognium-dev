/**
 * Style rules found by what their subject must be, so that an element is tested against the rules
 * that could match it and not against every rule of the page.
 *
 * A key is one thing an element can carry: `#id`, `.class`, `<tag`, `[attribute`; `*` is carried by
 * every element. A rule is filed under one key per selector, a key every element the selector can
 * match carries, so `candidates` leaves out no rule that matches. It is a filter only: the caller
 * still tests each candidate.
 */
import type { HNode } from './parse.js';

/** Under every element: a selector whose subject is not held to an id, class, type or attribute. */
export const ANY = '*';

/** A key for an attribute test. A name every object answers to (`constructor`) holds for every element where the attribute map is read with `in`. */
export const attributeKey = (name: string): string => (name in {} ? ANY : `[${name}`);

export const classesOf = (n: HNode): string[] => (n.attrs.class ?? '').split(/\s+/).filter(Boolean);

/** Every key the element carries. */
export function keysOf(n: HNode): Set<string> {
  const keys = new Set([ANY, `<${n.tag}`]);
  if (n.attrs.id !== undefined) keys.add(`#${n.attrs.id}`);
  for (const k of classesOf(n)) keys.add(`.${k}`);
  for (const k of Object.keys(n.attrs)) keys.add(`[${k}`);
  return keys;
}

export class RuleIndex<T> {
  private readonly byKey = new Map<string, number[]>();
  private readonly rules: T[] = [];

  /** Rules are added in source order; a rule with no key matches nothing and is not kept. */
  add(rule: T, keys: Iterable<string>): void {
    const at = this.rules.length;
    let kept = false;
    for (const k of new Set(keys)) {
      const l = this.byKey.get(k);
      if (l) l.push(at); else this.byKey.set(k, [at]);
      kept = true;
    }
    if (kept) this.rules.push(rule);
  }

  /** The rules filed under a key of the element, in the order they were added, each once. */
  candidates(keys: Iterable<string>): T[] {
    const found: number[] = [];
    for (const k of keys) { const l = this.byKey.get(k); if (l) for (const at of l) found.push(at); }
    found.sort((a, b) => a - b);
    return found.filter((at, i) => i === 0 || at !== found[i - 1]).map((at) => this.rules[at]);
  }
}
