import { describe, it, expect } from 'vitest';
import { parseHtml } from '../src/parse.js';

const read = (inner: string) => {
  const page = parseHtml(`<main>${inner}</main>`, 'p.html');
  return {
    elements: page.nodes.filter((n) => n.tag !== 'main').map((n) => [n.tag, n.attrs]),
    errors: page.parseErrors,
  };
};

describe('attributes with no space between them (missing-whitespace-between-attributes)', () => {
  it.each([
    ['<img src="a.png"class="b">', 'img', { src: 'a.png', class: 'b' }],
    ['<a href="/x"class="b">here</a>', 'a', { href: '/x', class: 'b' }],
    ['<input type="text"name="q">', 'input', { type: 'text', name: 'q' }],
    ["<div id='a'data-b='c'>x</div>", 'div', { id: 'a', 'data-b': 'c' }],
    ['<input value=""disabled>', 'input', { value: '', disabled: '' }],
    ['<img alt="x"src=a.png />', 'img', { alt: 'x', src: 'a.png' }],
  ])('%s', (html, tag, attrs) => {
    expect(read(html)).toEqual({ elements: [[tag, attrs]], errors: [] });
  });

  it('a long run of them that never closes is given up on, not searched', () => {
    const { elements } = read(`<div ${'a="1"'.repeat(50_000)}="`);
    expect(elements).toEqual([]);
  });
});
