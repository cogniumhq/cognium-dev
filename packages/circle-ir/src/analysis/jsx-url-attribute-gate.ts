/**
 * JSX URL attributes are XSS sinks for browser and URL input only.
 *
 * `<a href={x}>`, `<iframe src={x}>` and `<script src={x}>` run a
 * `javascript:` URL, so a URL the attacker writes is CWE-79. The value is far
 * more often the app's own data (a prop, state built from constants, an API
 * field), and React does not block `javascript:` URLs, so flagging every
 * tainted value would bury the real cases. A flow into one of these sinks is
 * kept only when:
 *
 *   - its source line carries browser or URL input (the query string, hash or
 *     path, the referrer, route parameters, a `postMessage` payload, DOM input
 *     or browser storage) or HTTP response data, and
 *   - the enclosing function does not check the URL: no call named like a URL
 *     check (`isSafeUrl(u)`, `sanitizeUrl(u)`, `validateUrl(u)`), no
 *     `.protocol` test, no `^https?:` pattern and no `startsWith('http…')`.
 *
 * A check for the `javascript:` scheme by its text (`t.indexOf('javascript:')
 * === 0`, `startsWith`, `includes`, `/javascript:/i.test(t)`, with or without
 * `toLowerCase()`) is a blocklist, not a URL check: browsers drop leading
 * spaces and control characters and ignore tabs and newlines inside the
 * scheme, so `" javascript:alert(1)"` and `"java\tscript:alert(1)"` pass it
 * and still run. Such a check written inline was never a check here; a
 * same-file helper named like one (`isSafeUrl`) whose body is only such a
 * blocklist is not one either. An allowlist on the parsed scheme
 * (`new URL(t).protocol`), a `^https?://` pattern and a URL sanitiser
 * (`@braintree/sanitize-url`'s `sanitizeUrl`) are.
 *
 * `encodeURI` / `encodeURIComponent` are XSS sanitizers in the registry and
 * already end the flow.
 */

import type { MethodInfo, SourceType, TaintFlowInfo, TaintSink, TaintSource, TypeInfo } from '../types/index.js';
import { JSX_URL_ATTRIBUTE_RECEIVER } from '../core/extractors/calls.js';
import { helperBody } from './js-html-escape-helper.js';

const BROWSER_OR_URL_SOURCES: ReadonlySet<SourceType> = new Set<SourceType>([
  'http_param',
  'http_query',
  'http_path',
  'http_header',
  'http_cookie',
  'url_param',
  'navigation_param',
  'message_input',
  'dom_input',
  'storage_input',
  'user_input',
  // Data the app's own API returns (`res.data.link`): stored by other users.
  'http_response',
]);

/** A URL check in the function that renders the attribute. */
const URL_CHECK_SOURCE =
  String.raw`\b(?:is|sanitize|safe|valid|validate|allow|allowed|check|assert|ensure|clean)[A-Za-z]*U(?:rl|RL|ri|RI)[A-Za-z]*\s*\(|\.protocol\b|\^https\?:|\bstartsWith\(\s*['"\x60]https?:`;
const URL_CHECK = new RegExp(URL_CHECK_SOURCE);
const URL_CHECK_ALL = new RegExp(URL_CHECK_SOURCE, 'g');

/**
 * A text check for the `javascript:` scheme: `indexOf` / `lastIndexOf` /
 * `startsWith` / `includes` / `search` / `match` of a `javascript:` string, or
 * a regex naming `javascript:` tested against the value.
 */
const JS_SCHEME_TEXT_CHECK =
  /\b(?:indexOf|lastIndexOf|startsWith|includes|search|match)\s*\(\s*(['"`])\s*javascript:\s*\1|\/[^/\n]*javascript:[^/\n]*\/[a-z]*\.test\s*\(/i;

/**
 * Whether `text` checks for the `javascript:` scheme only by its text (a
 * blocklist that leading spaces or a tab in the scheme get past), with no URL
 * check that holds (an allowlist, a parsed scheme, a URL sanitiser call).
 */
export function isJavascriptSchemeBlocklist(text: string): boolean {
  return JS_SCHEME_TEXT_CHECK.test(text) && !URL_CHECK.test(text);
}

/**
 * Whether the function text `text` checks the URL: a URL_CHECK match, other
 * than a call to a same-file helper whose body is only a `javascript:`
 * blocklist.
 */
function checksUrl(text: string, code: string): boolean {
  for (const m of text.matchAll(URL_CHECK_ALL)) {
    const call = /^([A-Za-z_$][\w$]*)\s*\($/.exec(m[0]);
    if (!call) return true;
    const body = helperBody(code, call[1]!);
    if (body === null || !isJavascriptSchemeBlocklist(body)) return true;
  }
  return false;
}

function enclosing(methods: MethodInfo[], line: number): MethodInfo | undefined {
  let best: MethodInfo | undefined;
  for (const m of methods) {
    if (m.start_line <= line && line <= m.end_line && (!best || m.start_line >= best.start_line)) best = m;
  }
  return best;
}

/**
 * Drop flows into JSX URL attribute sinks that do not come from browser or URL
 * input, or that the rendering function checks. Flows to a line that also
 * holds another XSS sink are left alone.
 */
export function gateJsxUrlAttributeFlows(
  taint: { sources: TaintSource[]; sinks: TaintSink[]; flows?: TaintFlowInfo[] },
  types: TypeInfo[],
  code: string,
): void {
  if (!taint.flows || taint.flows.length === 0) return;
  const xssSinks = taint.sinks.filter((s) => s.type === 'xss');
  const otherXssLines = new Set(xssSinks.filter((s) => s.class !== JSX_URL_ATTRIBUTE_RECEIVER).map((s) => s.line));
  const urlSinkLines = new Set(
    xssSinks.filter((s) => s.class === JSX_URL_ATTRIBUTE_RECEIVER && !otherXssLines.has(s.line)).map((s) => s.line),
  );
  if (urlSinkLines.size === 0) return;

  const lines = code.split('\n');
  const methods = types.flatMap((t) => t.methods);
  const checked = (sinkLine: number): boolean => {
    const m = enclosing(methods, sinkLine);
    const text = m ? lines.slice(m.start_line - 1, m.end_line).join('\n') : lines[sinkLine - 1] ?? '';
    return checksUrl(text, code);
  };
  const browserInputAt = (line: number): boolean =>
    taint.sources.some((s) => s.line === line && BROWSER_OR_URL_SOURCES.has(s.type));

  taint.flows = taint.flows.filter((f) => {
    if (f.sink_type !== 'xss' || !urlSinkLines.has(f.sink_line)) return true;
    return (BROWSER_OR_URL_SOURCES.has(f.source_type) || browserInputAt(f.source_line)) && !checked(f.sink_line);
  });
}
