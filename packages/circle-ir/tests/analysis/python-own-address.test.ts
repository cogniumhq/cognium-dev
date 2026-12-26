/** Python redirects to an address the application builds from a route name. */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

beforeAll(async () => { await initAnalyzer(); });

const FLASK = 'from flask import request, redirect, url_for\n';
const flask = (answer: string, head = FLASK): string =>
  `${head}@app.route('/x')\ndef x():\n    u = request.args.get('u')\n    return ${answer}`;
const DJANGO = 'from django.http import HttpResponseRedirect\nfrom django.urls import reverse\n';
const django = (answer: string, head = DJANGO): string =>
  `${head}def x(request):\n    u = request.GET.get('u')\n    return ${answer}`;

const redirects = async (code: string): Promise<number> =>
  ((await analyze(code, 'app/views.py', 'python')).taint.flows ?? []).filter((f) => f.sink_type === 'open_redirect').length;

describe('redirect to the own site', () => {
  it.each([
    ['url_for', flask(`redirect(url_for('items.edit', id=u))`)],
    ['url_for with a status', flask(`redirect(url_for('items.edit', id=u), 303)`)],
    ['url_for over several lines', flask(`redirect(\n        url_for(\n            'items.edit',\n            id=u,\n        )\n    )`)],
    ['url_for with a query added', flask(`redirect(url_for('items.edit') + '?q=' + u)`)],
    ['url_for with a fixed query marker only', flask(`redirect(url_for('i') + '?x')`)],
    ['url_for with a replaced value after the marker', flask(`redirect(url_for('search') + '?q=' + u.replace(' ', '+'))`)],
    ['url_for with a formatted query', flask(`redirect(url_for('i') + '?next={}'.format(u))`)],
    ['reverse', django(`HttpResponseRedirect(reverse('item', args=[u]))`)],
  ])('leaves out %s', async (_name, code) => {
    expect(await redirects(code)).toBe(0);
  });

  it.each([
    ['the value itself', flask('redirect(u)')],
    ['the value, else url_for', flask(`redirect(u or url_for('index'))`)],
    ['url_for, else the value', flask(`redirect(url_for('index') if not u else u)`)],
    ['url_for and then a choice', flask(`redirect(url_for('index') + '' if not u else u)`)],
    ['url_for that is replaced', flask(`redirect(url_for('index').replace('/', u))`)],
    ['a value added to the root address', flask(`redirect(url_for('index') + u)`)],
    ['a fragment marker replaced by the request, over two lines', flask(`redirect(url_for('i') + '#x'\n        .replace('#x', u))`)],
    ['a query marker replaced by the request', flask(`redirect(url_for('i') + '?x'.replace('?x', u))`)],
    ['a route name from the request', flask('redirect(url_for(u))')],
    ['a part of the route name from the request', flask(`redirect(url_for('items.' + u))`)],
    ['another url_for', flask(`redirect(url_for('index', u))`, 'from flask import request, redirect\nfrom app.util import url_for\n')],
    ['the value for Django', django('HttpResponseRedirect(u)')],
    ['another reverse', django(`HttpResponseRedirect(reverse('x', u))`, 'from django.http import HttpResponseRedirect\nfrom app.util import reverse\n')],
  ])('reports %s', async (_name, code) => {
    expect(await redirects(code)).toBeGreaterThan(0);
  });
});
