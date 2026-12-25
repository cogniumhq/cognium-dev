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
  ])('leaves out %s', async (_name, code) => {
    expect(await xss(code)).toEqual([]);
  });

  it.each([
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
  ])('reports %s', async (_name, code, line) => {
    expect(await xss(code)).toContain(line);
  });

  it.each([
    ['a parameter', `var l = $('<li></li>');\nfunction add(l) {\n$('#a').append(l); }`],
    ['a parameter of a method', `var l = $('<li></li>');\nvar o = { add(l) {\n$('#a').append(l); } };`],
    ['a parameter of an arrow function', `var l = $('<li></li>');\nitems.forEach((l) => {\n$('#a').append(l); });`],
    ['a loop variable', `var l = $('<li></li>');\nfor (l of items) {\n$('#a').append(l); }`],
  ])('does not take %s for the element of that name', (_name, code) => {
    expect(jqueryTakesNodes(code)('append', 3)).toBe(false);
    expect(jqueryTakesNodes(`var l = $('<li></li>');\n\n$('#a').append(l);`)('append', 3)).toBe(true);
  });
});
