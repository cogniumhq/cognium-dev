/**
 * Generated pages for the selector tests: a page and its style rules from a seed, the same on every
 * run. The words are few, so that rules and elements meet often, and they differ in case, repeat
 * across ids, classes and attributes, and include names every object answers to.
 */
export type Random = () => number;

export function seeded(seed: number): Random {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const NAMES = ['a', 'A', 'b', 'menu', 'Menu', 'x-1', 'md:up', 'constructor', 'é'];
const TAGS = ['div', 'span', 'a', 'p', 'ul', 'li', 'nav', 'button', 'b', 'section', 'input', 'label', 'svg', 'h2', 'x-card'];
const ATTRS = ['title', 'data-a', 'lang', 'href', 'class', 'id', 'constructor', 'type', 'disabled', 'role'];
const MEDIA = ['print', 'screen', '(max-width: 600px)', 'print and (color)', 'screen, print'];
const DECLARATIONS = ['cursor: pointer', 'cursor: help !important', 'animation: spin 2s', '-webkit-animation-name: spin', 'text-decoration: none', 'text-decoration-line: underline',
  'display: none', 'display: inline-block', 'display: block', 'position: absolute', 'float: left', 'float: none', 'visibility: hidden', 'opacity: 0', 'opacity: .5', 'clip: rect(0 0 0 0)',
  'clip-path: inset(50%)', 'font-size: 0', 'text-indent: -9999px', 'width: 1px', 'height: 0', 'left: -9999px', 'color: transparent', 'transform: scale(0)', 'font-family: Icons',
  'font: 12px/1 Icons', 'font: inherit', 'margin: 0', 'DISPLAY: NONE', 'color: red'];

const pick = <T>(r: Random, l: T[]): T => l[Math.floor(r() * l.length)];
const some = (r: Random, n: number): number => Math.floor(r() * (n + 1));
const cssName = (s: string): string => s.replace(/:/g, '\\:');

function attribute(r: Random): string {
  const name = pick(r, ATTRS);
  if (name === 'constructor' || r() < 0.3) return `[${name}]`;
  const value = pick(r, NAMES);
  return `[${r() < 0.2 ? name.toUpperCase() : name}${pick(r, ['=', '~=', '|=', '^=', '$=', '*='])}${pick(r, [`"${value}"`, `'${value}'`, cssName(value), '""'])}${r() < 0.2 ? ' i' : ''}]`;
}

function compound(r: Random, depth: number): string {
  let s = r() < 0.4 ? pick(r, TAGS) : r() < 0.15 ? '*' : '';
  if (r() < 0.05) s = s.toUpperCase();
  for (let i = some(r, 2); i > 0; i--) s += `.${cssName(pick(r, NAMES))}`;
  if (r() < 0.15) s += `#${cssName(pick(r, NAMES))}`;
  if (r() < 0.2) s += attribute(r);
  if (r() < 0.25) {
    s += pick(r, [':hover', ':first-child', ':last-of-type', ':nth-child(2n+1)', ':nth-last-of-type(2)', ':nth-child(2 of .a)', ':root', ':empty', ':link', ':disabled', ':unknown', ':only-child', ':checked', ':focus-within']);
  }
  if (depth > 0 && r() < 0.3) s += `:${pick(r, ['not', 'is', 'where', '-webkit-any', 'has'])}(${selectorList(r, depth - 1)})`;
  if (r() < 0.05) s += pick(r, ['::before', ':after', '::part(a)']);
  return s || `.${cssName(pick(r, NAMES))}`;
}

export function selectorList(r: Random, depth = 2): string {
  return Array.from({ length: 1 + (r() < 0.25 ? some(r, 2) : 0) }, () => {
    let s = compound(r, depth);
    for (let i = some(r, 2); i > 0; i--) s += pick(r, [' ', ' > ', ' + ', ' ~ ', '>', '  ']) + compound(r, depth);
    return r() < 0.02 ? pick(r, [`${s} >`, `/* , .a */ ${s}`, `svg|${s}`, '50%', `${s}..`]) : s;
  }).join(r() < 0.5 ? ', ' : ',');
}

export function styleRules(r: Random, count: number): string {
  return Array.from({ length: count }, () => {
    const rule = `${selectorList(r)} { ${Array.from({ length: 1 + some(r, 3) }, () => pick(r, DECLARATIONS)).join('; ')} }`;
    if (r() < 0.15) return `@media ${pick(r, MEDIA)} { ${rule} }`;
    return r() < 0.03 ? `@keyframes a { from { cursor: help; ${pick(r, DECLARATIONS)} } }` : rule;
  }).join('\n');
}

function markup(r: Random, depth: number): string {
  if (depth === 0 || r() < 0.2) return pick(r, ['Menu', 'Search (all)', 'a &amp; b', ' ', 'St. ']);
  const tag = pick(r, TAGS);
  let attrs = '';
  const put = (name: string, value: string | null) => { attrs += value === null ? ` ${name}` : ` ${name}="${value}"`; };
  if (r() < 0.6) put(r() < 0.1 ? 'CLASS' : 'class', Array.from({ length: 1 + some(r, 2) }, () => pick(r, NAMES)).join(pick(r, [' ', '  ', '\n'])));
  if (r() < 0.2) put('id', pick(r, NAMES));
  if (r() < 0.25) put('aria-label', pick(r, ['Menu', 'Open the menu', 'a & b', '']));
  if (r() < 0.08) put('aria-labelledby', `${pick(r, NAMES)} ${pick(r, NAMES)}`);
  if (r() < 0.2) put(pick(r, ['title', 'data-a', 'lang', 'constructor', 'type', 'role']), pick(r, [...NAMES, 'a-b', 'button', 'checkbox']));
  if (r() < 0.2) put(pick(r, ['disabled', 'hidden', 'checked', 'href']), r() < 0.5 ? null : '/a');
  if (r() < 0.12) put('style', pick(r, ['cursor: wait', 'display: none', 'font-family: Icons; width: 1px', 'display: inline; cursor: help !important', 'left: -9999px']));
  if (tag === 'input') return `<input${attrs}>`;
  const inner = Array.from({ length: some(r, 4) }, () => markup(r, depth - 1)).join(r() < 0.3 ? '\n' : '');
  const shadow = r() < 0.04 ? `<template shadowrootmode="open"><style>${styleRules(r, 6)}</style>${markup(r, depth - 1)}</template>` : '';
  return `<${tag}${attrs}>${shadow}${inner}${r() < 0.02 ? '' : `</${tag}>`}`;
}

/** One page: `<!doctype html>` or none (quirks mode), one or two style blocks, and a body. */
export function generatedPage(seed: number): string {
  const r = seeded(seed);
  const sheets = Array.from({ length: 1 + some(r, 1) }, () => `<style${r() < 0.2 ? ` media="${pick(r, MEDIA)}"` : ''}>${styleRules(r, 5 + some(r, 40))}</style>`).join('');
  return `${r() < 0.7 ? '<!doctype html>' : ''}<html lang="en"><head><title>T</title>${sheets}${r() < 0.1 ? '<link rel="stylesheet" href="https://example.com/a.css">' : ''}</head><body>${Array.from({ length: 4 }, () => markup(r, 5)).join('')}</body></html>`;
}
