/**
 * Pass 157: devserver-nestjs-cors-allow-list (CWE-942, category: security). Opt-in.
 *
 * Off by default: runs only with AnalyzerOptions.devserverNestjsCorsAllowList.
 * Reports explicit CORS configuration without an origin allow-list in Vite and
 * webpack / Vue CLI development servers, and in NestJS applications and gateways.
 */
import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import { isTestPath } from '../path-classification.js';
import { isMinified } from './_source-text.js';


/** A source token. */
interface Token { kind: 'id' | 'str' | 'punct' | 'other'; text: string; line: number }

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



interface Prop {
  key: string;
  start: number;
  end: number;
  line: number;
}

/** Findings of the development-server and NestJS CORS detector. */
export interface DevserverNestjsCorsAllowListResult {
  findings: Array<{ line: number; framework: string; shape: string }>;
}

function matchBrackets(t: Token[]): number[] {
  const match = new Array<number>(t.length).fill(-1);
  const stack: number[] = [];
  for (let i = 0; i < t.length; i++) {
    if (t[i]!.kind !== 'punct') continue;
    const s = t[i]!.text;
    if (s === '(' || s === '[' || s === '{') stack.push(i);
    else if (s === ')' || s === ']' || s === '}') {
      const open = stack.pop();
      if (open !== undefined) {
        match[open] = i;
        match[i] = open;
      }
    }
  }
  return match;
}

function collectConstants(t: Token[], match: number[]): Map<string, number> {
  const p = (i: number, s: string): boolean => t[i]?.kind === 'punct' && t[i]?.text === s;
  const constants = new Map<string, number>();
  for (let i = 0; i + 3 < t.length; i++) {
    if (t[i]!.kind === 'id' && t[i]!.text === 'const' && t[i + 1]!.kind === 'id') {
      let k = i + 2;
      if (p(k, ':')) {
        k++;
        const limit = Math.min(t.length, k + 20);
        while (k < limit && !p(k, '=') && !p(k, ';')) {
          if ((p(k, '{') || p(k, '(') || p(k, '[')) && match[k]! > k) k = match[k]! + 1;
          else k++;
        }
      }
      if (p(k, '=') && p(k + 1, '{')) {
        const end = match[k + 1]!;
        const next = t[end + 1];
        if (end > k && (!next || next.text === ';' || next.text === 'as' || next.text === 'satisfies' || next.line > t[end]!.line ||
            next.text === 'const' || next.text === 'export')) {
          const name = t[i + 1]!.text;
          constants.set(name, constants.has(name) ? -1 : k + 1);
        }
      }
    }
  }
  return constants;
}

function objectReader(t: Token[], match: number[]): (open: number) => Map<string, Prop> | null {
  const p = (i: number, s: string): boolean => t[i]?.kind === 'punct' && t[i]?.text === s;
  const objects = new Map<number, Map<string, Prop> | null>();
  const propsOf = (open: number): Map<string, Prop> | null => {
    if (objects.has(open)) return objects.get(open) ?? null;
    if (!p(open, '{') || match[open]! <= open) return null;
    const props = new Map<string, Prop>();
    const close = match[open]!;
    let k = open + 1;
    let unknown = false;
    while (k < close) {
      if (p(k, ',')) { k++; continue; }
      const start = k;
      if (p(k, '.') && p(k + 1, '.') && p(k + 2, '.')) unknown = true;
      if (p(k, '[')) unknown = true;
      do {
        if ((p(k, '(') || p(k, '[') || p(k, '{')) && match[k]! > k) k = match[k]! + 1;
        else k++;
      } while (k < close && !p(k, ','));
      const key = t[start]!;
      if (key.kind === 'id' || key.kind === 'str') {
        if (p(start + 1, ':')) props.set(key.text, { key: key.text, start: start + 2, end: k, line: key.line });

        else props.set(key.text, { key: key.text, start, end: k, line: key.line });
      }
    }
    const result = unknown ? null : props;
    objects.set(open, result);
    return result;
  };
  return propsOf;
}

/** Opt-in detector for broad CORS settings in frontend development servers and NestJS. */
export class DevserverNestjsCorsAllowListPass implements AnalysisPass<DevserverNestjsCorsAllowListResult> {
  readonly name = 'devserver-nestjs-cors-allow-list';
  readonly category = 'security' as const;

  run(ctx: PassContext): DevserverNestjsCorsAllowListResult {
    const findings: DevserverNestjsCorsAllowListResult['findings'] = [];
    if (ctx.language !== 'javascript' && ctx.language !== 'typescript') return { findings };
    const file = ctx.graph.ir.meta.file;
    const code = ctx.code;
    if (isTestPath(file) || isMinified(file, code)) return { findings };
    const segments = file.split(String.fromCharCode(92)).join('/').split('/');
    const base = (segments[segments.length - 1] ?? file).toLowerCase();
    const t = lex(code);
    const p = (i: number, s: string): boolean => t[i]?.kind === 'punct' && t[i]?.text === s;
    const modules = new Set(t.filter((x) => x.kind === 'str').map((x) => x.text));
    const hasModule = (prefix: string): boolean => {
      for (const m of modules) if (m === prefix || m.startsWith(prefix + '/')) return true;
      return false;
    };
    const vite = base.startsWith('vite.config.') || base.startsWith('vitest.config.') || hasModule('vite') || hasModule('vitest/config');
    const webpack = base.startsWith('vue.config.') || base.startsWith('webpack.config.') || base.startsWith('webpackfile') ||
      (base.startsWith('webpack') && base.includes('.config.')) ||
      hasModule('webpack') || hasModule('webpack-dev-server') || hasModule('@vue/cli-service');
    const nest = hasModule('@nestjs/core') || hasModule('@nestjs/common') || hasModule('@nestjs/platform-express') ||
      hasModule('@nestjs/platform-fastify') || hasModule('@nestjs/platform-socket.io') || hasModule('@nestjs/websockets');
    if (!vite && !webpack && !nest) return { findings };

    const match = matchBrackets(t);

    const propsOf = objectReader(t, match);

    // Follow a single const binding to an object literal.
    const constants = collectConstants(t, match);

    const objectAt = (start: number, end: number): Map<string, Prop> | null => {
      if (p(start, '{') && match[start]! > start && match[start]! + 1 === end) return propsOf(start);
      if (end === start + 1 && t[start]?.kind === 'id') {
        const open = constants.get(t[start]!.text);
        if (open !== undefined && open >= 0) return propsOf(open);
      }
      return null;
    };
    const obj = (pr: Prop | undefined): Map<string, Prop> | null => pr ? objectAt(pr.start, pr.end) : null;
    const text = (pr: Prop | undefined): string => {
      if (!pr) return '';
      return t.slice(pr.start, pr.end).map((x) => x.kind === 'str' ? JSON.stringify(x.text) : x.text).join('');
    };

    const seen = new Set<number>();
    const emit = (line: number, framework: string, shape: string, credentials = false): void => {
      if (seen.has(line)) return;
      seen.add(line);
      findings.push({ line, framework, shape });
      ctx.addFinding({
        id: this.name + '-' + file + '-' + line,
        pass: this.name,
        category: this.category,
        rule_id: this.name,
        cwe: 'CWE-942',
        severity: credentials ? 'high' : 'medium',
        level: 'warning',
        message: framework + ' CORS is configured without an origin allow-list (' + shape + '). Other sites may be able to read responses.',
        file,
        line,
        fix: 'Set CORS to an explicit list of trusted origins, or disable CORS for this server.',
        evidence: { framework, shape, language: ctx.language },
      });
    };

    const classify = (options: Map<string, Prop> | null): string | null => {
      if (!options) return null;
      const origin = options.get('origin');
      if (!origin) return 'no origin allow-list';
      const v = text(origin);
      if (v === 'true') return 'origin: true';
      if (v === '"*"') return "origin: '*'";
      if (p(origin.start, '[') && match[origin.start] === origin.end - 1) {
        for (let k = origin.start + 1; k < origin.end - 1; k++) {
          if (t[k]!.kind === 'str' && t[k]!.text === '*' &&
              (k === origin.start + 1 || p(k - 1, ',')) &&
              (k + 1 === origin.end - 1 || p(k + 1, ','))) return "origin includes '*'";
        }
      }
      return null;
    };
    const checkOptions = (line: number, framework: string, options: Map<string, Prop> | null): void => {
      const shape = classify(options);
      if (shape && options) {
        const credentials = text(options.get('credentials')) === 'true';
        emit(line, framework, shape, credentials);
      }
    };
    const corsValue = (pr: Prop, framework: string): void => {
      if (text(pr) === 'true') {
        emit(pr.line, framework, 'cors: true');
        return;
      }
      checkOptions(pr.line, framework, obj(pr));
    };
    const headers = (pr: Prop | undefined, framework: string): void => {
      const h = obj(pr);
      if (!h) return;
      let wildcard: Prop | undefined;
      let credentials = false;
      for (const [key, value] of h) {
        if (key.toLowerCase() === 'access-control-allow-origin' && text(value) === '"*"') wildcard = value;
        if (key.toLowerCase() === 'access-control-allow-credentials' && text(value) === '"true"') credentials = true;
      }
      if (wildcard) emit(wildcard.line, framework, 'Access-Control-Allow-Origin: *', credentials);
    };

    for (let i = 0; i < t.length; i++) {
      if (p(i, '{')) {
        const props = propsOf(i);
        if (props) {
          if (vite) {
            for (const key of ['server', 'preview']) {
              const section = obj(props.get(key));
              if (!section) continue;
              const cors = section.get('cors');
              if (cors) corsValue(cors, 'Vite');
              headers(section.get('headers'), 'Vite');
            }
          }
          if (webpack) headers(obj(props.get('devServer'))?.get('headers'), 'Webpack / Vue');
        }
        continue;
      }
      if (!nest || t[i]!.kind !== 'id' || !p(i + 1, '(')) continue;
      const name = t[i]!.text;
      const open = i + 1;
      const close = match[open]!;
      if (close <= open) continue;

      const args: Array<[number, number]> = [];
      let start = open + 1;
      let k = start;
      while (k < close) {
        if (p(k, ',')) {
          args.push([start, k]);
          start = k + 1;
          k++;
        } else if ((p(k, '(') || p(k, '[') || p(k, '{')) && match[k]! > k) k = match[k]! + 1;
        else k++;
      }
      if (start < close) args.push([start, close]);
      const line = t[i]!.line;

      if (name === 'enableCors' && p(i - 1, '.')) {
        if (args.length === 0) emit(line, 'NestJS', 'enableCors()');
        else if (args.length === 1 && !p(args[0]![0], '.')) {
          checkOptions(line, 'NestJS', objectAt(args[0]![0], args[0]![1]));
        }
      } else if ((name === 'create' || name === 'createMicroservice') && i >= 2 && t[i - 2]!.text === 'NestFactory' && p(i - 1, '.')) {
        const options = args[1] ? objectAt(args[1][0], args[1][1]) : null;
        const cors = options?.get('cors');
        if (cors) corsValue(cors, 'NestJS');
      } else if ((name === 'WebSocketGateway' || name === 'Gateway') && p(i - 1, '@')) {
        for (const [a, b] of args) {
          const cors = objectAt(a, b)?.get('cors');
          if (cors) corsValue(cors, 'NestJS');
        }
      }
    }
    findings.sort((a, b) => a.line - b.line);
    return { findings };
  }
}
