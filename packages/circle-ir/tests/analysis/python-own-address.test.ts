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

/** `routes` declared before a view that redirects to `x`, or to `to`. */
const routed = (decorator: string, to = `url_for('x', u=u)`, before = ''): string =>
  `${FLASK}${before}${decorator}\ndef x():\n    u = request.args.get('u')\n    return redirect(${to})\n`;

describe('a route that may take its host from the request (#1811)', () => {
  it.each([
    ['a value of the request', routed(`@app.route('/x', subdomain=request.args.get('s'))`)],
    ['a variable in the subdomain', routed(`@app.route('/x', subdomain='<u>')`)],
    ['a variable in the host', routed(`@app.get(\n    '/x',\n    host='<host>',  # any\n)`, `url_for('x', host=u)`)],
    ['a name that holds a variable', routed(`@app.route('/x', host=HOST)`, `url_for('x', t=u)`, `HOST = '<t>.example.org'\n`)],
    ['a variable before a setting', routed(`@app.route('/x', host='<string:t>.' + app.config['SERVER_NAME'])`, `url_for('x', t=u)`)],
    ['a variable filled by a spread', routed(`@app.route('/x', subdomain='<t>')`, `url_for('x', **{'t': u})`)],
    ['a variable of the host taken from the query', routed(`@app.route('/y', subdomain='<t>')\ndef y(t):\n    t = request.args.get('t')\n    return redirect(url_for('y', t=t))\n\n@app.route('/x')`, `url_for('index')`)],
    ['a setting with a variable as its default', routed(`@app.route('/x', subdomain=os.environ.get('SUB', '<t>'))`, `url_for('x', t=u)`)],
    ['a setting looked up by the request', routed(`@app.route('/x', subdomain=app.config[request.host])`)],
    ['a blueprint of any name', routed(`@shop.get('/x', subdomain='<t>')`, `url_for('shop.x', t=u)`, `shop = flask.Blueprint('shop', __name__)\n`)],
    ['a route with an endpoint', routed(`@app.route('/x', endpoint='item', host='<h>')`, `url_for('item', h=u)`)],
    ['a route of a blueprint', routed(`@bp.route('/x', subdomain='<t>')`, `url_for('items.x', t=u)`)],
    ['a blueprint', routed(`@bp.route('/x')`, `url_for('items.x', t=u)`, `bp = Blueprint('items', __name__, subdomain='<t>')\n`)],
    ['the blueprint of the view', routed(`@bp.route('/x')`, `url_for('.x', t=u)`, `bp = Blueprint('items', __name__, subdomain='<t>')\n`)],
    ['add_url_rule', routed('', `url_for('item', t=u)`, `app.add_url_rule('/i', 'item', views.show, subdomain='<t>')\n`)],
    ['add_url_rule named by its view', routed('', `url_for('show', t=u)`, `app.add_url_rule('/i', view_func=views.show, subdomain='<t>')\n`)],
  ])('reports %s', async (_name, code) => {
    expect(await redirects(code)).toBeGreaterThan(0);
  });

  it.each([
    ['a fixed subdomain', routed(`@app.route('/x', subdomain='api')`)],
    ['a fixed host in a name', routed(`@app.route('/x', host=HOST)`, undefined, `HOST = 'api.example.org'\n`)],
    ['a setting of the application', routed(`@app.route('/x', subdomain=app.config['SUB'])`)],
    ['a setting by get', routed(`@app.route('/x', host=current_app.config.get('HOST'))`)],
    ['a value of a settings module', routed(`@app.route('/x', host=settings.API_HOST)`)],
    ['a variable of the environment', routed(`@app.route('/x', subdomain=os.environ.get('SUB', 'www'))`)],
    ['a variable of the environment in a name', routed(`@app.route('/x', subdomain=SUB)`, undefined, `SUB = os.getenv('SUB')\n`)],
    ['a decorator that is no route', routed(`@app.route('/x')\n@limiter.get('/x', host=key)`)],
    ['no subdomain', routed(`@app.route('/x', subdomain=None, defaults={'host': u})`)],
    ['a variable in the path', routed(`@app.route('/<host>/x')`)],
    ['a host that is not known', routed(`@app.route('/x', host=make_host())`)],
    ['a variable that is not passed', routed(`@app.route('/x', subdomain='<tenant>')`, `url_for('x', tab=u)`)],
    ['a variable with fixed text', routed(`@app.route('/x', subdomain='<tenant>')`, `url_for('x', tenant='www', tab=u)`)],
    ['a variable from the session', routed(`@app.route('/x', subdomain='<tenant>')`, `url_for('x', tenant=g.tenant, tab=u)`)],
    ['a number in the subdomain', routed(`@app.route('/x', subdomain='s<int:n>')`, `url_for('x', n=u)`)],
    ['the tenant the view was asked on', `${FLASK}@app.route('/x', subdomain='<tenant>')\ndef x(tenant):\n    u = request.args.get('u')\n    return redirect(url_for('x', tenant=tenant, tab=u))\n`],
    ['a view of the same name in the application', routed(`@shop.route('/x')`, `url_for('shop.x', t=u)`,
      `app = Flask(__name__)\nshop = Blueprint('shop', __name__)\n\n@app.route('/', subdomain='<t>')\ndef x():\n    return ''\n\n`)],
    ['a view of the same name in another blueprint', routed(`@shop.route('/x')`, `url_for('.x', t=u)`,
      `other = Blueprint('other', __name__, subdomain='<t>')\nshop = Blueprint('shop', __name__)\n`)],
    ['a fixed subdomain in an open blueprint', routed(`@bp.route('/x', subdomain='api')`, `url_for('.x', t=u)`, `bp = Blueprint('items', __name__, subdomain='<t>')\n`)],
    ['a host of another route', routed(`@app.route('/x')`, `url_for('x', h=u)`, `@app.route('/y', host='<h>')\ndef y():\n    pass\n\n`)],
    ['a host of another blueprint', routed(`@bp.route('/x')`, `url_for('items.x', t=u)`, `other = Blueprint('other', __name__, subdomain='<t>')\n`)],
    ['a host of another call', routed(`@app.route('/x')`, undefined, `page = client.get('/x', host=find())\n`)],
  ])('leaves out %s', async (_name, code) => {
    expect(await redirects(code)).toBe(0);
  });
});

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
