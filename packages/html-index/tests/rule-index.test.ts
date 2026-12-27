/** The rule index leaves out no rule that matches, and an element meets only the rules that could match it. */
import { test } from 'vitest';
import assert from 'node:assert/strict';
import { matchSpecificity, matchTree, parseSelector, ruleKeys } from '../src/cascade.js';
import { TextRules, labelInName, type CssRuleLike } from '../src/label-in-name.js';
import { parseHtml } from '../src/parse.js';
import { ANY, RuleIndex, keysOf } from '../src/rule-index.js';
import { generatedPage, seeded, selectorList } from './fixtures/generated-pages.js';

const rule = (selector: string, declarations: Record<string, string>): CssRuleLike => ({ media: '', selector, declarations });

test('candidates come in source order, each once, and a rule with no key is not kept', () => {
  const ix = new RuleIndex<string>();
  ix.add('first', ['.b']); ix.add('second', ['.a', '.b']); ix.add('never', []); ix.add('every', [ANY]);
  assert.deepEqual(ix.candidates([ANY, '.a', '.b']), ['first', 'second', 'every']);
  assert.deepEqual(ix.candidates(['.c']), []);
});

test('a selector is filed under a key its subject must carry', () => {
  const p = parseHtml('<html><body class="a b"><p id="i" title="t" class="Menu">x</p><nav></nav></body></html>', 'i.html');
  const carried = new Set(p.nodes.flatMap((n) => [...keysOf(n)]));
  const keys = (s: string) => ruleKeys(parseSelector(s)!, carried);
  assert.deepEqual(keys('.a p#i.Menu'), ['#i']);
  assert.deepEqual(keys('nav > p.Menu'), ['.Menu']);
  assert.deepEqual(keys('P[title]'), ['<p']);
  assert.deepEqual(keys('[title^="t"], :is(.a, nav)'), ['[title', '.a', '<nav']);
  assert.deepEqual(keys(':root'), ['<html']);
  // no one key: every element is a candidate
  for (const s of ['*', ':not(.a)', ':is(.a, :first-child)', '[constructor]']) assert.deepEqual(keys(s), [ANY], s);
  // nothing in this document can match: another case, an absent ancestor, a pseudo-element
  for (const s of ['.menu', '.absent p', '[lang] p', '.a::before']) assert.deepEqual(keys(s), [], s);
});

test('generated pages and selectors: every match is a candidate', () => {
  let matches = 0;
  for (let seed = 1; seed <= 60; seed++) {
    const p = parseHtml(generatedPage(seed), 'i.html');
    const tree = matchTree(p.root.children);
    const nodes = p.nodes.map((n) => ({ n, keys: keysOf(n) }));
    const carried = new Set(nodes.flatMap(({ keys }) => [...keys]));
    const r = seeded(seed);
    for (let i = 0; i < 60; i++) {
      const s = selectorList(r);
      const sel = parseSelector(s);
      if (!sel) continue;
      const filed = ruleKeys(sel, carried);
      for (const { n, keys } of nodes) {
        if (!matchSpecificity(n, sel, tree)) continue;
        matches++;
        assert.ok(filed.some((k) => keys.has(k)), `seed ${seed}: ${s} matches <${n.tag}> on line ${n.line}, filed under ${filed.join(' ') || 'nothing'}`);
      }
    }
  }
  assert.ok(matches > 1000, `${matches} matches`);
});

test('style risks: a rule counts for the elements its last compound agrees with, and for no other', () => {
  const page = parseHtml('<div class="Outer wrap"><nav id="Top" class="Menu a"><a href="/" class="b">Home</a></nav></div>', 'i.html');
  const nav = page.nodes.find((n) => n.tag === 'nav')!;
  const hide = { display: 'none' };
  const risksOf = (selector: string, declarations: Record<string, string>) =>
    labelInName(nav, 'x', [rule(selector, declarations)], 0).styleRisks.map((r) => `${r.kind} ${r.on}`);
  const expected: [string, Record<string, string>, string[]][] = [
    // classes and ids are compared in their own case
    ['.Menu', hide, ['hides self']], ['.menu', hide, []],
    ['#Top', hide, ['hides self']], ['#top', hide, []],
    // one agreeing part of the compound is not enough
    ['.Menu.a', hide, ['hides self']], ['.a.b', hide, []], ['#Top.b', hide, []], ['a.Menu', hide, []], ['a[title]', hide, []],
    // each place an element can have
    ['.b', hide, ['hides descendant']], ['.Outer', hide, ['hides ancestor']], ['.wrap, .a, .b', hide, ['hides self', 'hides descendant', 'hides ancestor']],
    // a font set on an ancestor is not reported, one set on the element or inside it is
    ['.Menu', { 'font-family': 'Icons' }, ['font self']], ['.b', { font: '12px Icons' }, ['font descendant']], ['.Outer', { 'font-family': 'Icons' }, []],
    // no one key: every element is tested
    ['*', hide, ['hides self', 'hides descendant', 'hides ancestor']], ['[href]', hide, ['hides descendant']],
  ];
  for (const [selector, declarations, risks] of expected) assert.deepEqual(risksOf(selector, declarations), risks, `${selector} ${JSON.stringify(declarations)}`);
  // a name every object has is no attribute key: the rule is filed for every element
  const inherited = new TextRules([rule('[constructor]', hide)]);
  for (const n of page.nodes) assert.equal(inherited.on(n).length, 1, n.tag);
});

test('style risks: rules read once give what a list of rules gives, rule by rule', { timeout: 30_000 }, () => {
  let risks = 0;
  for (let seed = 1; seed <= 40; seed++) {
    const p = parseHtml(generatedPage(seed), 'i.html');
    const r = seeded(seed);
    const rules = Array.from({ length: 8 }, (_, i) => rule(selectorList(r), i % 2 ? { display: 'none' } : { 'font-family': `F${i}` }));
    const once = new TextRules(rules);
    for (const n of p.nodes) {
      const all = labelInName(n, 'x', once, 0);
      assert.deepEqual(labelInName(n, 'x', rules, 0), all);
      if (all.styleRisks.length === 24) continue;
      const alone = rules.flatMap((one) => labelInName(n, 'x', [one], 0).styleRisks).map((x) => JSON.stringify(x));
      assert.deepEqual(new Set(all.styleRisks.map((x) => JSON.stringify(x))), new Set(alone));
      risks += all.styleRisks.length;
    }
  }
  assert.ok(risks > 1000, `${risks} risks`);
});

test('the rules an element is tested against do not grow with the rules that cannot match it', () => {
  const [nav] = parseHtml('<nav class="menu"><a href="/">Home</a></nav>', 'i.html').nodes;
  let reads = 0;
  // a rule whose selector counts how often it is read
  const counted = (i: number): CssRuleLike => ({ media: '', declarations: { display: 'none' }, get selector() { reads++; return `.r${i} .c${i}`; } });
  const rules = new TextRules(Array.from({ length: 1000 }, (_, i) => counted(i)));
  const read = reads;
  for (let i = 0; i < 50; i++) labelInName(nav, 'Menu', rules, 0);
  assert.equal(reads, read);
  assert.deepEqual(rules.on(nav), []);
});
