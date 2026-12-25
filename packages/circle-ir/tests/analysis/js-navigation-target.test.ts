/** Which `location` writes count as an open redirect: the target comes out of the address bar. */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

beforeAll(async () => { await initAnalyzer(); });

const redirects = async (code: string): Promise<number[]> =>
  ((await analyze(code, 'static/app.js', 'javascript')).findings ?? [])
    .filter((f) => f.rule_id === 'open_redirect').map((f) => f.line);

describe('location writes', () => {
  it.each([
    ['the query', `location.href = new URLSearchParams(location.search).get('next');`, 1],
    ['the hash', `window.location = location.hash.slice(1);`, 1],
    ['a variable', `const p = new URLSearchParams(location.search);\nconst next = p.get('next');\nlocation.assign(next);`, 3],
    ['a variable of an outer function', `function f() {\n  const next = location.hash.slice(1);\n  btn.onclick = () => {\n    location.href = next;\n  };\n}`, 4],
    ['a var in an inner block', `function f() {\n  if (location.search) { var next = location.search.slice(1); }\n  location.href = next;\n}`, 3],
    ['the query of a copy of the address', `const url = new URL(window.location.href);\nlocation.href = url.searchParams.get('next');`, 2],
    ['a part cut from the address', `const next = window.location.href.split('next=')[1];\nlocation.href = next;`, 2],
    ['a host behind a slash', `const n = location.hash.slice(1);\nlocation.href = '/' + n;`, 2],
    ['a fallback', `const n = location.hash.slice(1);\nlocation.href = n || '/home';`, 2],
    ['a value on the next line', `const next =\n  new URLSearchParams(location.search).get('next');\nlocation.href = next;`, 3],
    ['one line', `function go() { const n = location.hash.slice(1); location.assign(n); }`, 1],
    ['the referrer', `location.replace(document.referrer);`, 1],
    ['a part a call takes out of the address', `location.href = getParam('next', window.location.href);`, 1],
    ['a part such a call gave a name', `const n = getParam(location.href, 'next');\nlocation.href = n;`, 2],
    ['a property of the read address', `const u = parseUrl(location.href);\nlocation.href = u.query.next;`, 2],
    ['a var on one of two branches', `function f(a) {\n  if (a) { var next = location.hash.slice(1); } else { var next = '/'; }\n  location.href = next;\n}`, 3],
    ['a var with a default later', `var next = location.hash.slice(1);\nif (!next) { var next = '/'; }\nlocation.href = next;`, 3],
    ['a parameter given a value from the address', `function go(url) {\n  location.href = url;\n}\nfunction init() { const url = location.hash.slice(1); go(url); }`, 2],
    ['a parameter of an arrow function', `const go = (url) => {\n  location.href = url;\n};\nfunction init() { const url = location.hash.slice(1); go(url); }`, 2],
    ['a choice that starts with a path', `const n = location.hash.slice(1);\nlocation.href = '/a' === here ? n : '/';`, 2],
  ])('reports %s', async (_name, code, line) => {
    expect(await redirects(code)).toEqual([line]);
  });

  it.each([
    ['the own address again', `const url = new URL(window.location.href);\nurl.hash = '';\nwindow.location.replace(url.href);`],
    ['the own address with another query', `const url = new URL(location.href);\nurl.searchParams.set('page', 2);\nlocation.href = url.toString();`],
    ['the own address as a fallback', `location.href = link.dataset.redirectUrl || window.location.href;`],
    ['a fixed path', `const q = new URLSearchParams(location.search);\nlocation.href = '/list?' + q.toString();`],
    ['a fixed path in a template', 'const id = location.hash.slice(1);\nlocation.href = `/item/${id}`;'],
    ['a query of the same page', `const q = new URLSearchParams(location.search);\nlocation.href = '?' + q;`],
    ['a login page', `location.href = '/login?next=' + encodeURIComponent(location.href);`],
    ['a fixed site', `location.href = 'https://example.org/?q=' + location.hash;`],
    ['a name used in another function', `function a() {\n  const url = location.hash.slice(1);\n  show(url);\n}\nfunction b(link) {\n  const url = link.href;\n  window.location = url;\n}`],
    ['a name in another function, undeclared here', `function a() {\n  const url = location.hash.slice(1);\n  show(url);\n}\nfunction b(url) {\n  window.location = url;\n}`],
    ['a property of that name', `const url = location.hash.slice(1);\nfetch('/x').then((r) => { location.href = r.url; });`],
    ['a name in a string', `const next = location.hash.slice(1);\nlocation.href = pages['next'];`],
  ])('does not report %s', async (_name, code) => {
    expect(await redirects(code)).toEqual([]);
  });
});
