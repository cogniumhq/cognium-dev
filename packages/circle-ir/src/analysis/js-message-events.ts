/**
 * The functions of a page script that handle the window's `message` event.
 * Any page that holds a reference to the window can send one, so its `data`
 * is attacker input unless the handler looks at who sent it.
 */

import type { TaintSource } from '../types/index.js';
import { expressionAt } from './passes/_source-text.js';
import { findFunctions, maskLiterals, messageHandlerFns, tokenize } from './passes/prototype-pollution-pass.js';

export interface WindowMessageHandler {
  /** The line of the event parameter, and the last line of the function. */
  line: number;
  endLine: number;
  /** The event parameter: `e`. Undefined when it is taken apart (`({ data }) => …`). */
  event?: string;
  /** The name `data` has when the parameter is taken apart. */
  data?: string;
  /** The function compares the sender (`event.origin`, `event.source`) with something. */
  checksSender: boolean;
}

const MESSAGE_HINT = /\bonmessage\b|['"`]message['"`]/;
const MAX_CODE_LENGTH = 1_000_000;

const escaped = (name: string): string => name.replace(/\$/g, '\\$');

/**
 * Whether `body` checks `sender` (a pattern): compares it, switches on it or
 * gives it to a call (`ALLOWED.includes(e.origin)`, `trusted(e.origin)`).
 * `e.origin.includes('a.example')` and `e.origin.startsWith(…)` hold for other
 * hosts too and are no check.
 */
function checksSender(body: string, sender: string): boolean {
  if (new RegExp(`${sender}\\s*[!=]==?|[!=]==?\\s*${sender}|(?<![\\w$.])switch\\s*\\(\\s*${sender}\\s*\\)`).test(body)) return true;
  return [...body.matchAll(new RegExp(`([\\w$.]+)\\s*\\(\\s*${sender}\\s*[,)]`, 'g'))]
    .some((m) => !/^(?:if|while)$|(?:^|\.)(?:log|debug|info|warn|error)$/.test(m[1]!));
}

/** A call's name that says it looks at who sent the event: `isTrusted(e)`. */
const CHECK_NAME = /origin|sender|source|trust|allow/i;

/** The names `body` gives the sender: `const o = e.origin`, `const { origin } = e`. */
function senderNames(body: string, e: string): string[] {
  const names = [...body.matchAll(new RegExp(`(?<![\\w$.])([A-Za-z_$][\\w$]*)\\s*=\\s*${e}\\s*\\??\\.\\s*(?:origin|source)(?![\\w$])`, 'g'))].map((m) => m[1]!);
  for (const m of body.matchAll(new RegExp(`\\{([^{}]{0,200})\\}\\s*=\\s*${e}(?![\\w$.])`, 'g'))) {
    for (const part of ['origin', 'source']) {
      const name = boundAs(m[1]!, part);
      if (name) names.push(name);
    }
  }
  return names;
}

/** What `{ data: d, origin }` calls the property `name`; undefined when it leaves it out. */
function boundAs(pattern: string, name: string): string | undefined {
  const m = new RegExp(`(?<![\\w$.:])${name}(?![\\w$])\\s*(?::\\s*([A-Za-z_$][\\w$]*))?`).exec(pattern);
  return m ? m[1] ?? name : undefined;
}

/** The window's `message` handlers in `code` that read the event's `data`. */
export function windowMessageHandlers(code: string): WindowMessageHandler[] {
  if (code.length > MAX_CODE_LENGTH || !MESSAGE_HINT.test(code)) return [];
  const masked = maskLiterals(code);
  const toks = tokenize(masked);
  const lineOf = (pos: number): number => {
    let line = 1;
    for (let i = masked.indexOf('\n'); i >= 0 && i < pos; i = masked.indexOf('\n', i + 1)) line++;
    return line;
  };
  const out: WindowMessageHandler[] = [];
  const fns = findFunctions(toks);
  /** The event is given to a function that looks at the sender: of the file, or by its name. */
  const givenToCheck = (body: string, e: string): boolean =>
    [...body.matchAll(new RegExp(`(?<![\\w$.])([\\w$.]+)\\s*\\(\\s*${e}\\s*[,)]`, 'g'))].some((m) => {
      const name = m[1]!.replace(/^this\./, '');
      const own = fns.filter((f) => f.name === name).map((f) => masked.slice(toks[f.open]!.pos, toks[f.close]!.pos));
      // `const isValid = (e) => e.origin === HOST;`
      for (const arrow of /^[\w$]+$/.test(name) ? masked.matchAll(new RegExp(`(?<![\\w$.])${escaped(name)}\\s*(?::[^=;\\n]{1,80})?=\\s*(?:async\\s*)?(?:\\([^()]{0,200}\\)|[\\w$]+)\\s*(?::[^=;\\n]{1,80})?=>(?!\\s*\\{)`, 'g')) : []) {
        own.push(expressionAt(masked, arrow.index + arrow[0].length));
      }
      if (own.length === 0) return CHECK_NAME.test(m[1]!);
      return own.some((text) => /(?<![\w$])(?:origin|source)(?![\w$])/.test(text));
    });
  for (const fn of messageHandlerFns(toks, code, fns)) {
    const open = toks[fn.open]!.pos;
    const body = masked.slice(open, toks[fn.close]!.pos);
    const endLine = lineOf(toks[fn.close]!.pos);
    const event = fn.params[0];
    if (event !== undefined) {
      const e = `(?<![\\w$.])${escaped(event)}`;
      if (!new RegExp(`${e}\\s*\\??\\.\\s*data(?![\\w$])|=\\s*${e}\\s*[;,\\n]`).test(body)) continue;
      let at = fn.open - 1;
      while (at > 0 && toks[at]!.t !== event) at--;
      const names = senderNames(body, e).map(escaped);
      const sender = [`${e}\\s*\\??\\.\\s*(?:origin|source)(?![\\w$])`, ...names.map((n) => `(?<![\\w$.])${n}(?![\\w$])`)].join('|');
      out.push({ line: lineOf(toks[at]!.pos), endLine, event, checksSender: checksSender(body, `(?:${sender})`) || givenToCheck(body, e) });
      continue;
    }
    // `({ data, origin }) => {`, `function ({ data }) {`
    const from = masked.lastIndexOf('({', open - 1);
    const pattern = from < 0 ? '' : masked.slice(from, open);
    const data = /^\(\{[^{}]*\}[^{}]*$/.test(pattern) ? boundAs(pattern, 'data') : undefined;
    if (data === undefined) continue;
    const senders = [boundAs(pattern, 'origin'), boundAs(pattern, 'source')].filter((n) => n !== undefined).map(escaped);
    out.push({
      line: lineOf(from + pattern.search(new RegExp(`(?<![\\w$])${escaped(data)}(?![\\w$])`))),
      endLine,
      data,
      checksSender: senders.length > 0 && checksSender(body, `(?<![\\w$.])(?:${senders.join('|')})(?![\\w$])`),
    });
  }
  return out;
}

/**
 * `sources` with the event parameter of each window `message` handler as a
 * source on its own line, however it is named and registered. A handler that
 * checks the sender has none, nor has a read of `data` in it.
 */
export function withWindowMessageSources(sources: TaintSource[], handlers: readonly WindowMessageHandler[]): TaintSource[] {
  if (handlers.length === 0) return sources;
  const checked = handlers.filter((h) => h.checksSender);
  const readsData = (s: TaintSource, h: WindowMessageHandler): boolean =>
    s.type === 'dom_input' && s.line >= h.line && s.line <= h.endLine && h.event !== undefined && (s.location ?? '').includes(`${h.event}.data`);
  const out = sources.filter((s) => !checked.some((h) => readsData(s, h)));
  for (const h of handlers) {
    if (h.checksSender || out.some((s) => s.type === 'dom_input' && s.line === h.line)) continue;
    out.push({
      type: 'dom_input', location: `${h.data ?? `${h.event}.data`} in a message handler`, severity: 'high', line: h.line, confidence: 1.0,
    });
  }
  return out;
}

/** Whether `path` (`e.data.html`, `data.html`), read from a parameter on `line`, is what one of the handlers was sent. */
export function readsMessageData(handlers: readonly WindowMessageHandler[], path: string, line: number): boolean {
  const [root, name] = path.split(/\??\./, 2);
  return handlers.some((h) => h.line === line && !h.checksSender && (h.data === root || (h.event === root && name === 'data')));
}
