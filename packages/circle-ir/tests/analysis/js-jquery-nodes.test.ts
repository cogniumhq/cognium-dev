/** jQuery: which calls parse their argument as HTML. */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';
import { jqueryTakesNodes } from '../../src/analysis/js-jquery-nodes.js';

beforeAll(async () => { await initAnalyzer(); });

const Q = 'var q = location.hash.slice(1);\n';
const xss = async (code: string): Promise<number[]> =>
  ((await analyze(Q + code, 'static/app.js', 'javascript')).taint.flows ?? [])
    .filter((f) => f.sink_type === 'xss').map((f) => f.sink_line);

describe('jQuery', () => {
  it.each([
    ['the document', `$(document).on('click', '.a', function () { go(q); });`],
    ['an element', `var box = document.getElementById(q);\n$(box).on('click', close);`],
    ['a selector', `$('[name="' + q + '"]').first();`],
    ['a selector template', '$(`#item-${q}`).hide();'],
    ['an element with a text', `$('#a').append($('<li></li>').text(q));`],
    ['a chain over several lines', `$('#a').append(\n  $('<li></li>').addClass('x')\n    .text(q));`],
    ['nested elements', `$('#a').append($('<li></li>').append($('<b></b>').text(q)));`],
    ['a name for an element', `var $l = $('<li></li>').text(q);\n$('#a').append($l);`],
    ['a name for an element, checked first', `var $l = $('<li></li>').text(q);\nif ($l) { $('#a').append($l); }`],
    ['a text node', `$('#a').html(document.createTextNode(q));`],
    ['a harmless attribute', `$('#a').append($('<li></li>').attr('data-id', q));`],
    ['a function that builds an element', `function row(t) {\n  var $r = $('<li></li>');\n  return $r.text(t);\n}\n$('#a').append(row(q));`],
    ['an element with its text beside it', `$('#a').append($('<li/>', { 'class': 'x', text: q, 'data-id': q, html: '<br>' }));`],
    ['an element with a handler beside it', `$('#a').append($('<li/>', { text: q, click: function () { go(q); } }));`],
    ['a selector and where to look', `$('#item-' + q, this).show();`],
    ['a name that is compared', `var $l = $('<li></li>').text(q);\nif ($l !== old && $l == last) { $('#a').append($l); }`],
    ['a function that builds it in steps', `function cell(t) {\n  var c = $('<b></b>');\n  c.text(t);\n  return c;\n}\nfunction row(t) {\n  var r = $('<li></li>');\n  r.append(cell(t));\n  r.attr('title', t);\n  return r;\n}\n$('#a').append(row(q));`],
    ['a function that also places it', `function row(t) {\n  var r = $('<li></li>').text(t);\n  r.appendTo('#list');\n  return r;\n}\n$('#a').append(row(q));`],
    ['a function that places it in the body', `function row(t) {\n  var r = $('<li></li>').text(t);\n  r.appendTo(document.body);\n  return r;\n}\n$('#a').append(row(q));`],
    ['a function that builds it with the DOM', `function row(t) {\n  var d = document.createElement('li');\n  d.textContent = t;\n  d.onclick = function () { go(t); };\n  return d;\n}\n$('#a').append(row(q));`],
  ])('leaves out %s', async (_name, code) => {
    expect(await xss(code)).toEqual([]);
  });

  it.each<[string, string, number]>([
    ['a text', `$('#a').append(q);`, 2],
    ['a text as the selector', `$(q).show();`, 2],
    ['a text after blanks', `$('  ' + q).show();`, 2],
    ['a choice', `$(q ? '#a' + 1 : q).show();`, 2],
    ['a selector that is replaced', `$('x'.replace('x', q)).show();`, 2],
    ['markup with the text in it', `$('#a').append('<li>' + q + '</li>');`, 2],
    ['an element made from markup', `$('#a').append($('<li>' + q + '</li>'));`, 2],
    ['markup inside an element', `$('#a').append($('<li></li>').html(q));`, 2],
    ['markup deeper down', `$('#a').append($('<li></li>').append($('<b></b>').append(q)));`, 2],
    ['markup from a handler', `$('#a').append($('<li></li>').on('click', function () { $(this).html(q); }));`, 2],
    ['a link address', `$('#a').append($('<a></a>').attr('href', q));`, 2],
    ['a script', `$('#a').append($('<script></script>').text(q));`, 2],
    ['the text read back', `$('#a').append($('<li></li>').text(q).text());`, 2],
    ['a name with two values', `var l = $('<li></li>');\nif (q) l = q;\n$('#a').append(l);`, 4],
    ['markup beside the element', `$('#a').append($('<li/>', { html: q }));`, 2],
    ['markup under a second key', `$('#a').append($('<li/>', { 'class': 'x', append: q }));`, 2],
    ['a link address beside the element', `$('#a').append($('<a/>', { href: q, text: 'x' }));`, 2],
    ['what a call sets on the element', `$('#a').append($('<li/>', opts(q)));`, 2],
    ['what an object spreads on the element', `$('#a').append($('<li/>', { ...q }));`, 2],
    ['a name for an element with markup', `var l = $('<li/>', { html: q });\n$('#a').append(l);`, 3],
    ['a link address from a handler', `$('#a').append($('<a></a>').each(function () { this.href = q; }));`, 2],
    ...['||=', '??=', '&&=', '+='].map((op): [string, string, number] => [`a name that gets the text with ${op}`, `var l = $('<li></li>');\nl ${op} q;\n$('#a').append(l);`, 4]),
    ...[
      `r.html(t);`, `r.append('<b>' + t + '</b>');`, `r[0].innerHTML = t;`, `r.attr('href', t);`, `r.attr({ href: t });`,
      `$('<b>' + t + '</b>').appendTo(r);`, `r.appendTo('<div>' + t + '</div>');`, `fill(r, t);`, `fill(r.get(0), t);`, `Object.assign(r[0], { innerHTML: t });`, `var s = r; fill(s, t);`, `r.load(t);`, `r.each(fill(t));`, `r['html'](t);`, `var d = r[0], k = 'innerHTML'; d[k] = t;`, `r[0][k] = t;`, `r.on('click', () => { r.html(t); });`,
    ].map((step): [string, string, number] => [`a function that does ${step}`, `function row(t) { var r = $('<li></li>'); ${step} return r; }\n$('#a').append(row(q));`, 3]),
    ['a function that adds what another builds', `function cell(t) { var c = $('<b></b>'); c.html(t); return c; }\nfunction row(t) { var r = $('<li></li>'); r.append(cell(t)); return r; }\n$('#a').append(row(q));`, 4],
    ['a parameter with the name of a function', `function row(t) { return $('<li></li>').text(t); }\nfunction g(row) { $('#a').append(row(q)); }`, 3],
  ])('reports %s', async (_name, code, line) => {
    expect(await xss(code)).toContain(line);
  });

  it.each([
    ['a parameter', `var l = $('<li></li>');\nfunction add(l) {\n$('#a').append(l); }`],
    ['a parameter of a method', `var l = $('<li></li>');\nvar o = { add(l) {\n$('#a').append(l); } };`],
    ['a parameter of an arrow function', `var l = $('<li></li>');\nitems.forEach((l) => {\n$('#a').append(l); });`],
    ['a loop variable', `var l = $('<li></li>');\nfor (l of items) {\n$('#a').append(l); }`],
    ['a parameter of a typed function', `let l = $('<li></li>');\nfunction add(l: string): void {\n$('#a').append(l); }`],
    ['a parameter before a default', `let l = $('<li></li>');\nfunction add(l, o = get()) {\n$('#a').append(l); }`],
    ['a pair of a loop', `let l = $('<li></li>');\nfor (const [k, l] of items) {\n$('#a').append(l); }`],
  ])('does not take %s for the element of that name', (_name, code) => {
    expect(jqueryTakesNodes(code)('append', 3)).toBe(false);
    expect(jqueryTakesNodes(`var l = $('<li></li>');\n\n$('#a').append(l);`)('append', 3)).toBe(true);
  });
});
