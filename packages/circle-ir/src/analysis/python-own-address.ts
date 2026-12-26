/**
 * Python redirects that stay in the application:
 *
 *   redirect(url_for('items.edit', id=request.args['id']))
 *   HttpResponseRedirect(reverse('item', args=[pk]) + '?tab=' + tab)
 *
 * Flask and Django build the address of a route the application declares; what
 * is passed along fills that route's path and query. It can also fill the host,
 * when the route is declared with `subdomain='<tenant>'` or `host=`.
 */

import { pythonCodeOnly, pythonNameIsOnly } from './python-imported-name.js';
import { pythonRequestValues } from './python-request-values.js';

/** Functions that build an address from a route name, and where they come from. */
export const ADDRESS_BUILDERS: ReadonlyMap<string, readonly string[]> = new Map([
  ['url_for', ['flask.url_for', 'quart.url_for']],
  ['reverse', ['django.urls.reverse', 'django.core.urlresolvers.reverse']],
  ['reverse_lazy', ['django.urls.reverse_lazy', 'django.core.urlresolvers.reverse_lazy']],
]);

/** Index just past the bracket that closes the one at `open`; strings are blanked in `code`. */
function bracketEnd(code: string, open: number): number {
  let depth = 0;
  for (let i = open; i < code.length; i++) {
    if ('([{'.includes(code[i])) depth++;
    else if (')]}'.includes(code[i]) && --depth === 0) return i + 1;
  }
  return code.length;
}

type Span = readonly [from: number, to: number];

/** Where the values of the arguments are, for the call whose bracket opens at `open`. */
function argumentsAt(code: string, open: number): { positional: Span[]; named: Map<string, Span> } {
  const end = bracketEnd(code, open);
  const positional: Span[] = [];
  const named = new Map<string, Span>();
  for (let from = open + 1, i = from, depth = 0; i < end; i++) {
    if ('([{'.includes(code[i])) depth++;
    else if (')]}'.includes(code[i]) && i < end - 1) depth--;
    if (i < end - 1 && !(code[i] === ',' && depth === 0)) continue;
    const name = /^\s*(\w+)\s*=(?!=)/.exec(code.slice(from, i));
    const value: Span = [from + (name?.[0].length ?? 0), i];
    if (name) named.set(name[1], value);
    else positional.push(value);
    from = i + 1;
  }
  return { positional, named };
}

/** Calls that declare a Flask route, or the blueprint that routes belong to. */
const DECLARES_RE = /(?<!\w)(?:route|get|post|put|delete|patch|websocket|add_url_rule|Blueprint)\s*\(/g;

/** What a Flask application is usually called, and a blueprint. */
const APP_NAME_RE = /^(?:\w+_)?(?:app|application)$/i;
const BLUEPRINT_NAME_RE = /^(?:\w+_)?(?:api|bp|blueprint)$/i;

/** `<tenant>` and `<string:tenant>` in a rule or a host. A number or one of a fixed list names no other site. */
const VARIABLE_RE = /<(?:(\w+)(?:\([^()]*\))?:)?(\w+)>/g;
const FIXED_CONVERTERS: ReadonlySet<string | undefined> = new Set(['int', 'float', 'any']);

/** The text of a plain string literal; null for anything else. */
function literalText(value: string | undefined): string | null {
  return /^[rbuRBU]?(["'])([^"'\\]*)\1$/.exec(value ?? '')?.[2] ?? null;
}

/** Adds the variables of a rule or a host. */
function addVariables(text: string, to: Set<string>): Set<string> {
  for (const m of text.matchAll(VARIABLE_RE)) if (!FIXED_CONVERTERS.has(m[1])) to.add(m[2]);
  return to;
}

/** The `subdomain=` or `host=` of a declaration. */
interface Host { readsRequest: boolean; variables: ReadonlySet<string> }

interface Route {
  /** The object it is declared on: `bp` of `@bp.route(…)`. */
  owner: string;
  /** Endpoint without the blueprint; null when it cannot be read. */
  name: string | null;
  host: Host | undefined;
  /** Variables in the path, which the view gets as parameters. */
  path: ReadonlySet<string>;
  /** Where the `def` of the view is; -1 when it is not seen. */
  view: number;
}

/**
 * For the Flask routes a file declares: whether the `url_for` call whose bracket
 * opens at `open` can put a request value into the host.
 */
function openHostCalls(source: string, code: string): (open: number) => boolean {
  const text = pythonCodeOnly(source, 'keep');
  const textOf = (span: Span | undefined): string | undefined => span && text.slice(...span).trim();
  const routes: Route[] = [];
  /** By variable. The name is null when it cannot be read. */
  const blueprints = new Map<string, { name: string | null; host: Host | undefined; path: ReadonlySet<string> }>();
  const views = [...code.matchAll(/^([ \t]*)(?:async[ \t]+)?def[ \t]+(\w+)/gm)].map((m) => ({ at: m.index, indent: m[1].length, name: m[2] }));

  /** The only value assigned to a name on a row of its own. */
  const valueOf = (name: string): Span | undefined => {
    const bound = [...code.matchAll(new RegExp(`^[ \\t]*${name}[ \\t]*=(?!=)([^\\n]*)`, 'gm'))];
    return bound.length === 1 ? [bound[0].index + bound[0][0].length - bound[0][1].length, bound[0].index + bound[0][0].length] : undefined;
  };

  const hostOf = (named: ReadonlyMap<string, Span>): Host | undefined => {
    const spans = [named.get('subdomain'), named.get('host')]
      .filter((span): span is Span => span !== undefined && textOf(span) !== 'None');
    if (spans.length === 0) return undefined;
    let readsRequest = false;
    const variables = new Set<string>();
    for (const span of spans) {
      const name = textOf(span) ?? '';
      const value = (/^[A-Za-z_]\w*$/.test(name) ? valueOf(name) : undefined) ?? span;
      if (/\brequest\b/.test(code.slice(...value))) readsRequest = true;
      addVariables(text.slice(...value), variables);
    }
    return { readsRequest, variables };
  };

  const apps = new Map<string, boolean>();
  const isApp = (name: string): boolean => {
    let app = apps.get(name);
    if (app === undefined) {
      const value = valueOf(name);
      app = value ? /^\s*(?:\w+\.)*\w*(?:Flask|Quart)\s*\(/.test(code.slice(...value)) : APP_NAME_RE.test(name);
      apps.set(name, app);
    }
    return app;
  };

  for (const m of code.matchAll(DECLARES_RE)) {
    const open = m.index + m[0].length - 1;
    const what = m[0].slice(0, -1).trim();
    const before = code.slice(code.lastIndexOf('\n', m.index) + 1, m.index);
    const { positional, named } = argumentsAt(code, open);
    if (what === 'Blueprint') {
      const variable = /^\s*(\w+)\s*(?::[^=]*)?=\s*(?:\w+\.)*$/.exec(before)?.[1];
      if (variable) {
        blueprints.set(variable, {
          name: literalText(textOf(named.get('name') ?? positional[0])),
          host: hostOf(named),
          path: addVariables(textOf(named.get('url_prefix')) ?? '', new Set()),
        });
      }
      continue;
    }
    const isRule = what === 'add_url_rule';
    const receiver = (isRule ? /(?<!\w)(\w+)\.$/ : /^\s*@([\w.]+)\.$/).exec(before)?.[1];
    if (!receiver) continue;
    const owner = receiver.slice(receiver.lastIndexOf('.') + 1);
    // `@app.get`, and not `@limiter.get`. `route` is taken for a route on any object.
    if (!isRule && what !== 'route' && !blueprints.has(owner) && !isApp(owner) && !BLUEPRINT_NAME_RE.test(owner)) continue;
    const endpoint = textOf(named.get('endpoint') ?? (isRule ? positional[1] : undefined)) ?? 'None';
    const func = isRule ? /^(?:\w+\.)*(\w+)$/.exec(textOf(named.get('view_func') ?? positional[2]) ?? '')?.[1] : undefined;
    const def = views.find((view) => (isRule ? view.name === func : view.at > open));
    routes.push({
      owner,
      // Without an endpoint the route has the name of its function.
      name: endpoint === 'None' ? func ?? def?.name ?? null : literalText(endpoint),
      host: hostOf(named),
      path: addVariables(textOf(named.get('rule') ?? positional[0]) ?? '', new Set(blueprints.get(owner)?.path)),
      view: def?.at ?? -1,
    });
  }

  /** The nearest function around `at` that is a view, with its routes; without one, the outermost function. */
  const viewAround = (at: number): { at: number; routes: Route[] } => {
    let outer = -1;
    let indent = Infinity;
    for (let i = views.length - 1; i >= 0; i--) {
      if (views[i].at > at) continue;
      if (indent === Infinity) {
        const row = code.lastIndexOf('\n', at) + 1;
        // `def x(): return redirect(…)` is in the function on its own row.
        indent = /^[ \t]*/.exec(code.slice(row, at))?.[0].length ?? 0;
        if (views[i].at === row) indent++;
      }
      if (views[i].indent >= indent) continue;
      const own = routes.filter((route) => route.view === views[i].at);
      if (own.length > 0) return { at: views[i].at, routes: own };
      outer = views[i].at;
      indent = views[i].indent;
    }
    return { at: outer, routes: [] };
  };

  /** A route without a host of its own has that of its blueprint. */
  const hostOfRoute = (route: Route): Host | undefined => route.host ?? blueprints.get(route.owner)?.host;

  const hostsOf = (endpoint: string, around: readonly Route[]): Array<Host | undefined> => {
    const parts = endpoint.split('.');
    const name = parts.pop();
    const prefix = parts[parts.length - 1];
    const names = [...blueprints.values()].map((blueprint) => blueprint.name);
    const isOwner = (owner: string): boolean => {
      // `.x` is a route of the blueprint that answers the request.
      if (prefix === '') return around.some((route) => route.owner === owner);
      const blueprint = blueprints.get(owner);
      if (blueprint && blueprint.name !== null) return blueprint.name === prefix;
      if (!blueprint && isApp(owner)) return prefix === undefined;
      // A blueprint of another file, whose name is not seen here.
      return prefix === undefined || !names.includes(prefix);
    };
    const found = routes.filter((route) => (route.name === null || route.name === name) && isOwner(route.owner));
    if (found.some((route) => route.name !== null)) return found.map(hostOfRoute);
    // The route is in another file; its blueprint may be in this one.
    const owners = [...blueprints].filter(([variable, blueprint]) =>
      prefix === '' ? around.some((route) => route.owner === variable) : blueprint.name !== null && parts.includes(blueprint.name));
    return [...found.map(hostOfRoute), ...owners.map(([, blueprint]) => blueprint.host)];
  };

  const requestValues = pythonRequestValues(source, code);
  return (open) => {
    const { positional, named } = argumentsAt(code, open);
    const view = viewAround(open);
    const hosts = hostsOf(literalText(textOf(named.get('endpoint') ?? positional[0])) ?? '', view.routes);
    // A path variable is a value of the request; one of the host is where the view was asked on.
    const isOfRequest = requestValues(view.at, new Set(view.routes.flatMap((route) => [...route.path])));
    const spread = positional.filter((span) => textOf(span)?.startsWith('**')).some(isOfRequest);
    const isFilled = (name: string): boolean => {
      const value = named.get(name);
      return value ? isOfRequest(value) : spread;
    };
    return hosts.some((host) => host !== undefined && (host.readsRequest || [...host.variables].some(isFilled)));
  };
}

/**
 * Returns a test for a redirect sink of `source`: whether every call of that
 * method on the line goes to an address built from a fixed route name.
 * `rebound`: names that mean something else in this file, as another module of
 * the project shows (`AnalyzerOptions.pythonStarNames`).
 */
export function pythonOwnAddressRedirects(source: string, rebound: readonly string[] = []): (method: string, line: number) => boolean {
  const lines = source.split('\n');
  const code = pythonCodeOnly(source);
  const starts = [0];
  for (const text of lines) starts.push(starts[starts.length - 1] + text.length + 1);

  let openHost: ((open: number) => boolean) | undefined;
  const only = new Map<string, boolean>();
  /** Whether the name means what the framework calls so, in the whole file. */
  const isOnly = (name: string, targets: readonly string[]): boolean => {
    let is = only.get(name);
    if (is === undefined) only.set(name, (is = targets.some((target) => pythonNameIsOnly(lines, name, target))));
    return is;
  };

  const isOwn = (open: number): boolean => {
    const inside = code.slice(open + 1, bracketEnd(code, open) - 1);
    const build = /^\s*(?:(?:location|redirect_to|to|url)\s*=\s*)?([A-Za-z_]\w*)\s*\(/.exec(inside);
    const targets = build && ADDRESS_BUILDERS.get(build[1]);
    if (!build || !targets || rebound.includes(build[1])) return false;
    const at = open + 1 + build[0].length;
    const own = (): boolean => {
      if (!isOnly(build[1], targets)) return false;
      if (build[1] !== 'url_for') return true;
      openHost ??= openHostCalls(source, code);
      return !openHost(at - 1);
    };
    if (!/^\s*(?:(?:endpoint|viewname)\s*=\s*)?[rbuRBU]?["']/.test(source.slice(at, at + 200))) return false;
    const end = bracketEnd(code, at - 1);
    // A fixed name, and not `'a' + x` or `'a' if y else x`: strings are blank here.
    if (!/^[ \n\t,)]*[,)]/.test(code.slice(at, end).replace(/^\s*\w+ ?=/, '').replace(/^\s*[rbu](?=\s)/i, ''))) return false;
    // What follows may only be added to the end.
    const rest = code.slice(end, open + 1 + inside.length).trimStart();
    if (rest === '' || rest.startsWith(',')) return own();
    // `url_for('index') + u` can be `//example.org`; a query or a fragment can't.
    const added = source.slice(open + 1, open + 1 + inside.length).slice(-rest.length);
    if (!/^\+\s*["'][?#]/.test(added) || /\b(?:if|or|and)\b/.test(rest)) return false;
    // `+ '?x'.replace('?x', u)` can take the marker away. The literal itself is blank here,
    // so this is a call on it and not on a value added later.
    if (/^\+\s*\.\s*replace\s*\(/.test(rest)) return false;
    return own();
  };

  return (method, line) => {
    if (!/^\w+$/.test(method) || line > lines.length) return false;
    const text = code.slice(starts[line - 1], starts[line]);
    const calls = [...text.matchAll(new RegExp(`(?<!\\w)${method}\\s*\\(`, 'g'))];
    return calls.length > 0 && calls.every((m) => isOwn(starts[line - 1] + m.index + m[0].length - 1));
  };
}
