/**
 * Pass 156: frontend-route-without-auth (CWE-306, category: security). Opt-in.
 *
 * Off by default: runs only with AnalyzerOptions.frontendRouteWithoutAuth.
 * Reads React Router, Vue Router and Angular route definitions in one file.
 * Reports a sensitive client-side route without a guard when another route in
 * the same file has an authentication guard. Client-side guards do not replace
 * authentication enforced by the server.
 */
import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import { isTestPath } from '../path-classification.js';
import { identifierWords, isMinified } from './_source-text.js';

interface Token { kind: 'id' | 'str' | 'punct' | 'other'; text: string; line: number }
interface Prop { key: string; start: number; end: number; value: number }
interface Route {
  start: number;
  end: number;
  line: number;
  path: string;
  guarded: boolean;
  skip: boolean;
  wrapperOnly: boolean;
  props: Map<string, Prop>;
}
type Framework = 'React' | 'Vue' | 'Angular';

const SENSITIVE = new Set([
  'admin', 'administration', 'dashboard', 'account', 'accounts', 'profile', 'settings',
  'private', 'billing', 'orders', 'checkout', 'payment', 'payments', 'users',
  'workspace', 'inbox', 'reports', 'me', 'invoices', 'wallet',
]);
const PUBLIC = new Set([
  'login', 'logout', 'signin', 'sign-in', 'signup', 'sign-up', 'register',
  'forgot-password', 'reset-password', 'public', 'about', 'contact', 'unauthorized',
  'forbidden', 'callback',
]);
const AUTH_WORDS = new Set([
  'auth', 'authed', 'authentication', 'authenticated', 'authorize', 'authorized',
  'authorization', 'private', 'protected', 'secure', 'secured', 'login', 'logged',
  'guard', 'guarded', 'session', 'requireuser', 'requireauth', 'withauth',
]);
const META_AUTH = new Set([
  'requiresauth', 'requireauth', 'requiresauthentication', 'requireslogin',
  'auth', 'isauth', 'isauthenticated', 'authenticated', 'protected', 'private',
  'isprivate', 'requiresrole', 'roles', 'permissions',
]);

function isIdStart(c: string | undefined): boolean {
  if (!c) return false;
  return c === '_' || c === '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c.charCodeAt(0) > 127;
}
function isId(c: string | undefined): boolean {
  return isIdStart(c) || (c !== undefined && c >= '0' && c <= '9');
}

function lex(code: string): Token[] {
  const out: Token[] = [];
  let i = 0;
  let line = 1;
  const step = (): void => { if (code[i] === '\n') line++; i++; };
  while (i < code.length) {
    const c = code[i]!;
    if (c === ' ' || c === '\t' || c === '\r' || c === '\n') { step(); continue; }
    const at = line;
    if (c === '/' && code[i + 1] === '/') {
      while (i < code.length && code[i] !== '\n') step();
      continue;
    }
    if (c === '/' && code[i + 1] === '*') {
      step(); step();
      while (i < code.length && !(code[i] === '*' && code[i + 1] === '/')) step();
      if (i < code.length) { step(); step(); }
      continue;
    }
    if (c === '"' || c === "'" || c === String.fromCharCode(96)) {
      // An apostrophe in JSX text does not start a string that reaches later lines.
      let end = i + 1;
      while (end < code.length && code[end] !== c) {
        if (code[end] === '\\') end++;
        else if (code[end] === '\n' && c !== String.fromCharCode(96)) break;
        end++;
      }
      if (end < code.length && code[end] === c) {
        const value = code.slice(i + 1, end);
        for (const ch of code.slice(i, end + 1)) {
          if (ch === '\n') line++;
        }
        i = end + 1;
        out.push({ kind: 'str', text: value, line: at });
        continue;
      }
      step();
      out.push({ kind: 'punct', text: c, line: at });
      continue;
    }
    const start = i;
    if (isIdStart(c)) {
      step();
      while (i < code.length && isId(code[i])) step();
      out.push({ kind: 'id', text: code.slice(start, i), line: at });
      continue;
    }
    step();
    out.push({ kind: 'punct', text: c, line: at });
  }
  return out;
}

function authName(name: string): boolean {
  if (META_AUTH.has(name.toLowerCase().replace(/_/g, ''))) return true;
  const words = identifierWords(name);
  return words.some((w) => AUTH_WORDS.has(w) && w !== 'login') ||
    (words.includes('login') && words.some((w) => w === 'require' || w === 'required' || w === 'is'));
}

export interface FrontendRouteWithoutAuthResult {
  findings: Array<{ line: number; framework: Framework; path: string }>;
}

function matchBrackets(t: Token[], p: (i: number, s: string) => boolean) {
  const match = new Array<number>(t.length).fill(-1);
  const stack: number[] = [];
  for (let i = 0; i < t.length; i++) {
    if (t[i]!.kind !== 'punct') continue;
    const s = t[i]!.text;
    if (s === '(' || s === '[' || s === '{') stack.push(i);
    else if (s === ')' || s === ']' || s === '}') {
      const open = stack.pop();
      if (open !== undefined) { match[open] = i; match[i] = open; }
    }
  }
  const after = (i: number): number => {
    if ((p(i, '(') || p(i, '[') || p(i, '{')) && match[i]! > i) return match[i]! + 1;
    return i + 1;
  };
  return { match, after };
}

function createPropertyReader(match: number[], t: Token[], p: (i: number, s: string) => boolean, after: (i: number) => number) {
  const readProps = (open: number, separator: string): { props: Map<string, Prop>; spread: boolean } => {
    const props = new Map<string, Prop>();
    let spread = false;
    const close = match[open]!;
    const endObject = separator === 'jsx' ? -1 : close;
    let k = open + 1;
    while (k < t.length) {
      if (endObject >= 0 && k >= endObject) break;
      if (separator === 'jsx' && (p(k, '>') || (p(k, '/') && p(k + 1, '>')))) break;
      if (p(k, ',') || p(k, ';')) { k++; continue; }
      if (p(k, '.') && p(k + 1, '.') && p(k + 2, '.')) spread = true;
      const start = k;
      const keyToken = t[k]!;
      const key = keyToken.kind === 'id' || keyToken.kind === 'str' ? keyToken.text : '';
      let value = k + 1;
      if (separator === ',') {
        if (key && p(k + 1, ':')) value = k + 2;
        else if (key && (p(k + 1, '('))) value = k;
        else value = k;
        k++;
        while (k < endObject && !p(k, ',')) k = after(k);
        if (key) {
          if (value === start && p(start + 1, ',')) value = start;
          props.set(key, { key, start, end: k, value });
        }
      } else {
        if (key && p(k + 1, '=')) {
          value = k + 2;
          k = after(value);
        } else {
          k = after(k);
        }
        if (key && !props.has(key)) props.set(key, { key, start, end: k, value });
      }
      if (separator === 'jsx' && !key && p(start, '{')) spread = true;
    }
    return { props, spread };
  };

  const slice = (pr: Prop | undefined): Token[] => pr ? t.slice(pr.value, pr.end) : [];
  const nonemptyGuard = (pr: Prop | undefined): boolean => {
    if (!pr) return false;
    const v = slice(pr).filter((x) => !(x.kind === 'punct' && (x.text === '[' || x.text === ']')));
    return v.length > 0 && !(v.length === 1 && ['undefined', 'null', 'false'].includes(v[0]!.text));
  };
  return { readProps, slice, nonemptyGuard };
}

function createRouteEvaluator({ t, p, nonemptyGuard, slice, match, readProps, hasAuth }: {
  t: Token[];
  p: (i: number, s: string) => boolean;
  nonemptyGuard: (pr: Prop | undefined) => boolean;
  slice: (pr: Prop | undefined) => Token[];
  match: number[];
  readProps: (open: number, separator: string) => { props: Map<string, Prop>; spread: boolean; };
  hasAuth: (tokens: Token[]) => boolean;
}) {
  const evaluate = (props: Map<string, Prop>, start: number, end: number, spread: boolean, jsx: boolean, tag = ''): Route => {
    const pathProp = props.get('path');
    const pt = pathProp ? t[pathProp.value] : undefined;
    let path = '';
    if (pathProp) {
      if (pt?.kind === 'str') path = pt.text;
      else if (p(pathProp.value, '{') && t[pathProp.value + 1]?.kind === 'str' && p(pathProp.value + 2, '}')) path = t[pathProp.value + 1]!.text;
    }
    let guarded = false;
    let explicitPublic = false;

    for (const key of ['canActivate', 'canActivateChild', 'canMatch', 'beforeEnter']) {
      if (nonemptyGuard(props.get(key))) guarded = true;
    }
    for (const key of ['requiresAuth', 'requireAuth', 'private', 'protected', 'auth']) {
      const pr = props.get(key);
      if (pr) {
        const v = slice(pr);
        if (v.some((x) => x.text === 'false')) explicitPublic = true;
        else guarded = true;
      }
    }
    const meta = props.get('meta');
    if (meta && p(meta.value, '{') && match[meta.value]! > meta.value) {
      const m = readProps(meta.value, ',').props;
      for (const [key, pr] of m) {
        const normal = key.toLowerCase().replace(/_/g, '');
        const v = slice(pr);
        if (META_AUTH.has(normal)) {
          const disabled = (v.length === 1 && ['false', 'null', 'undefined'].includes(v[0]!.text)) ||
            (v.length === 2 && v[0]!.text === '[' && v[1]!.text === ']');
          if (!disabled) guarded = true;
        }
        if (['public', 'ispublic', 'guest', 'noauth', 'requiresguest'].includes(normal) && v.some((x) => x.text === 'true')) explicitPublic = true;
      }
    } else if (meta) {
      // Metadata that cannot be read here may contain an authentication requirement.
      spread = true;
    }
    for (const key of ['element', 'component', 'Component', 'render', 'components', 'middleware']) {
      if (hasAuth(slice(props.get(key)))) guarded = true;
    }
    const loader = props.get('loader');
    if (loader) {
      if (hasAuth(slice(loader))) guarded = true;
      else spread = true; // Another loader may still enforce authentication.
    }
    if (jsx && authName(tag)) guarded = true;

    const redirect = props.has('redirect') || props.has('redirectTo') ||
      ['element', 'render', 'component', 'Component'].some((key) =>
        slice(props.get(key)).some((x) => x.kind === 'id' && (x.text === 'Navigate' || x.text === 'Redirect')));
    return {
      start, end, line: pathProp ? t[pathProp.start]!.line : t[start]!.line,
      path, guarded, skip: spread || explicitPublic || redirect,
      wrapperOnly: false, props,
    };
  };
  return { evaluate };
}

function reportUnguardedRoutes({ self, routes, effective, parentUnknown, fullPaths, findings, framework, ctx, file }: {
  self: Pick<FrontendRouteWithoutAuthPass, 'name' | 'category'>;
  routes: Route[];
  effective: Map<Route, boolean>;
  parentUnknown: Map<Route, boolean>;
  fullPaths: Map<Route, string>;
  findings: { line: number; framework: Framework; path: string; }[];
  framework: Framework;
  ctx: PassContext;
  file: string;
}) {
  for (let i = 0; i < routes.length; i++) {
    const r = routes[i]!;
    if (r.wrapperOnly || r.skip || effective.get(r)) continue;
    if (parentUnknown.get(r)) continue;
    const segments = (fullPaths.get(r) ?? '').split('/').map((s) => s.toLowerCase()).filter(Boolean);
    if (segments.some((s) => PUBLIC.has(s) || s === '*' || s === '**')) continue;
    if (!segments.some((s) => SENSITIVE.has(s))) continue;
    // Report a container only through its children when it merely groups routes.
    const renders = ['component', 'components', 'element', 'Component', 'lazy', 'loadChildren', 'loadComponent', 'render']
      .some((key) => r.props.has(key));
    if (!renders) continue;
    const path = fullPaths.get(r)!;
    findings.push({ line: r.line, framework, path });
    ctx.addFinding({
      id: self.name + '-' + file + '-' + r.line + '-' + findings.length,
      pass: self.name,
      category: self.category,
      rule_id: self.name,
      cwe: 'CWE-306',
      severity: 'low',
      level: 'warning',
      message: framework + ' route ' + path + ' has no authentication guard, while another route in this file is guarded. Add a client-side guard and enforce authentication on the server.',
      file,
      line: r.line,
      fix: 'Require an authenticated session for this route or its parent route, and enforce the same check on the server that serves its data.',
      evidence: { kind: 'missing-auth', framework, path },
    });
  }
}

export class FrontendRouteWithoutAuthPass implements AnalysisPass<FrontendRouteWithoutAuthResult> {
  readonly name = 'frontend-route-without-auth';
  readonly category = 'security' as const;

  run(ctx: PassContext): FrontendRouteWithoutAuthResult {
    const findings: FrontendRouteWithoutAuthResult['findings'] = [];
    if (ctx.language !== 'javascript' && ctx.language !== 'typescript') return { findings };
    const file = ctx.graph.ir.meta.file;
    if (isTestPath(file) || isMinified(file, ctx.code)) return { findings };
    const code = ctx.code;
    if (!code.includes('react-router') && !code.includes('vue-router') && !code.includes('@angular/router')) return { findings };
    const t = lex(code);
    const p = (i: number, s: string): boolean => t[i]?.kind === 'punct' && t[i]?.text === s;

    let framework: Framework | null = null;
    for (const x of t) {
      if (x.kind !== 'str') continue;
      if (x.text === 'vue-router') framework = 'Vue';
      else if (x.text === '@angular/router') framework = 'Angular';
      else if (x.text === 'react-router' || x.text === 'react-router-dom' ||
               x.text.startsWith('react-router/') || x.text.startsWith('react-router-dom/')) framework ??= 'React';
    }
    if (!framework) return { findings };

    const { match, after } = matchBrackets(t, p);

    // Vue global guards: abstain unless the guard decides only from route metadata.
    if (framework === 'Vue') {
      for (let i = 0; i < t.length; i++) {
        if (t[i]!.kind !== 'id' || !['beforeEach', 'beforeResolve'].includes(t[i]!.text) || !p(i + 1, '(')) continue;
        const close = match[i + 1]!;
        if (close < 0) return { findings };
        const body = t.slice(i + 2, close);
        const metadata = body.some((x, j) => x.kind === 'id' && META_AUTH.has(x.text.toLowerCase()) &&
          j >= 2 && body[j - 1]!.text === '.' && body[j - 2]!.text === 'meta');
        const publicMeta = body.some((x) => x.kind === 'id' && ['public', 'isPublic', 'guest', 'noAuth', 'requiresGuest'].includes(x.text));
        // A guard defined elsewhere, or one that applies to every route, may protect all routes.
        if (!metadata || publicMeta) {
          return { findings };
        }
      }
    }

    const { readProps, slice, nonemptyGuard } = createPropertyReader(match, t, p, after);
    const hasAuth = (tokens: Token[]): boolean => tokens.some((x) => x.kind === 'id' && authName(x.text));

    const { evaluate } = createRouteEvaluator({ t, p, nonemptyGuard, slice, match, readProps, hasAuth });

    const routes: Route[] = [];
    {
      for (let i = 0; i < t.length; i++) {
        if (!p(i, '{') || match[i]! <= i) continue;
        const close = match[i]!;
        const { props, spread } = readProps(i, ',');
        const target = ['component', 'components', 'element', 'Component', 'children', 'lazy', 'loadChildren', 'loadComponent', 'redirect', 'redirectTo', 'render']
          .some((key) => props.has(key));
        if (!target) continue;
        const guards = ['canActivate', 'canActivateChild', 'canMatch', 'beforeEnter', 'meta'].some((key) => props.has(key));
        if (!props.has('path') && !props.has('index') && !(props.has('children') && (guards || props.has('element') || props.has('Component') || props.has('component') || props.has('id')))) continue;
        routes.push(evaluate(props, i, close, spread, false));
      }
    }

    if (framework === 'React') {
      const openTags: Array<{ name: string; route: Route }> = [];
      for (let i = 0; i < t.length; i++) {
        if (!p(i, '<')) continue;
        const closing = p(i + 1, '/');
        const nameAt = closing ? i + 2 : i + 1;
        const name = t[nameAt];
        if (name?.kind !== 'id') continue;
        const isRoute = name.text === 'Route' || (name.text.endsWith('Route') && authName(name.text));
        const wrapper = !isRoute && /^[A-Z]/.test(name.text) && authName(name.text);
        if (!isRoute && !wrapper) continue;
        if (closing) {
          for (let k = openTags.length - 1; k >= 0; k--) {
            if (openTags[k]!.name === name.text) {
              openTags[k]!.route.end = nameAt + (p(nameAt + 1, '>') ? 1 : 0);
              openTags.length = k;
              break;
            }
          }
          continue;
        }
        let endTag = nameAt + 1;
        while (endTag < t.length && !p(endTag, '>')) endTag = after(endTag);
        if (endTag >= t.length) continue;
        const { props, spread } = readProps(nameAt, 'jsx');
        const self = p(endTag - 1, '/');
        const route = evaluate(props, i, self ? endTag : t.length - 1, spread, true, name.text);
        if (wrapper) { route.wrapperOnly = true; route.guarded = true; }
        routes.push(route);
        if (!self) openTags.push({ name: name.text, route });
        i = endTag;
      }
    }

    routes.sort((a, b) => a.start - b.start || b.end - a.end);
    const active: Route[] = [];
    const effective = new Map<Route, boolean>();
    const fullPaths = new Map<Route, string>();
    let anyGuarded = false;
    const parentUnknown = new Map<Route, boolean>();
    const unknownHere = new Map<Route, boolean>();

    for (let i = 0; i < routes.length; i++) {
      const r = routes[i]!;
      while (active.length > 0 && active[active.length - 1]!.end < r.start) active.pop();
      const parent = active.length > 0 ? active[active.length - 1]! : null;
      const inheritedUnknown = parent ? unknownHere.get(parent) === true : false;
      parentUnknown.set(r, inheritedUnknown);
      unknownHere.set(r, inheritedUnknown || (r.skip && !r.props.has('redirect') && !r.props.has('redirectTo')));
      const protectedRoute = r.guarded || (parent ? effective.get(parent) === true : false);
      effective.set(r, protectedRoute);
      const inherited = parent ? fullPaths.get(parent) ?? '' : '';
      const full = '/' + (r.path.startsWith('/') ? r.path : [inherited, r.path].join('/')).split('/').filter(Boolean).join('/');
      fullPaths.set(r, full);
      if (r.guarded && !r.wrapperOnly) anyGuarded = true;
      active.push(r);
    }
    if (!anyGuarded) return { findings };
    reportUnguardedRoutes({ self: this, routes, effective, parentUnknown, fullPaths, findings, framework, ctx, file });
    return { findings };
  }
}
