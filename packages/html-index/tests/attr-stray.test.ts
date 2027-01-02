import { describe, it, expect } from 'vitest';
import { parseHtml } from '../src/parse.js';

const read = (inner: string) => {
  const page = parseHtml(`<main>${inner}</main>`, 'p.html');
  return {
    elements: page.nodes.filter((n) => n.tag !== 'main').map((n) => [n.tag, n.attrs]),
    errors: page.parseErrors,
  };
};

describe('a stray `/` or quote in a start tag', () => {
  it.each([
    ['<img src="a.png"/class="b">', 'img', { src: 'a.png', class: 'b' }],
    ['<img/src="a.png">', 'img', { src: 'a.png' }],
    ['<img src="a.png" / alt="x">', 'img', { src: 'a.png', alt: 'x' }],
    ['<br / >', 'br', {}],
    ['<a href="/x"">t</a>', 'a', { href: '/x', '"': '' }],
    ['<a href="/x" "y">t</a>', 'a', { href: '/x', '"y"': '' }],
    ["<a title=it's>t</a>", 'a', { title: "it's" }],
    ['<a href=/x/>t</a>', 'a', { href: '/x/' }],
  ])('%s', (html, tag, attrs) => {
    expect(read(html)).toEqual({ elements: [[tag, attrs]], errors: [] });
  });

  it('only a `/` right before `>` closes a tag by itself', () => {
    const page = parseHtml('<div / ><p>in</p></div><span//><p>out</p>', 'p.html');
    expect(page.nodes.map((n) => [n.tag, n.parent?.tag ?? null])).toEqual([['div', null], ['p', 'div'], ['span', null], ['p', null]]);
  });

  it('an unterminated quoted value is still not read as a tag', () => {
    expect(read('<a href="/x>t').elements).toEqual([]);
  });

  it.each([
    ['quotes in a name', `<a ${"b'".repeat(50_000)}="`],
    ['quotes in a bare value', `<a b=c${"'d".repeat(50_000)} e="`],
    ['slashes', `<a ${'/'.repeat(50_000)}="`],
    ['many starts joined by slashes', '<a/'.repeat(50_000)],
    ['many starts each with a quote', '<a "'.repeat(50_000)],
  ])('a tag that never closes is given up on, not searched: %s', (_, html) => {
    expect(parseHtml(html, 'p.html').nodes).toEqual([]);
  });
});
