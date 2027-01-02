/**
 * Pass 154: hardcoded-credential-csharp-go (CWE-798, category: security). Opt-in.
 *
 * Off by default: runs only with AnalyzerOptions.hardcodedCredentialCsharpGo.
 * Reports C# and Go assignments, typed declarations, dictionary and composite
 * entries, comparisons and C# null-coalescing fallbacks whose name is a
 * credential and whose value is a plain string literal. Findings never contain
 * the literal value. Test, generated, minified and translation files are skipped.
 */
import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import { credentialKind, isCredentialValue } from './hardcoded-credential-value-pass.js';
import { applyDemoDowngrade, isGeneratedFile, isTestFile } from './scan-secrets-pass.js';
import { DEMO_PATH_RE } from './source-semantics-pass.js';
import { identifierWords, isMinified } from './_source-text.js';

interface Token {
  kind: 'id' | 'str' | 'punct' | 'other';
  text: string;
  line: number;
  start: number;
}

const isStart = (c: string | undefined): boolean => c !== undefined && (/[A-Za-z_]/.test(c) || c.charCodeAt(0) > 127);
const isPart = (c: string | undefined): boolean => isStart(c) || (c !== undefined && c >= '0' && c <= '9');
const MULTI = ['??=', '===', '!==', ':=', '==', '!=', '??', '=>', '<=', '>=', '+=', '-=', '&&', '||'];
const ACTIONS = new Set([
  'reset', 'forgot', 'forget', 'change', 'update', 'show', 'hide', 'toggle', 'set', 'edit', 'save', 'send',
  'request', 'recover', 'confirm', 'check', 'verify', 'validate', 'enter', 'create', 'generate', 'remove',
  'clear', 'submit', 'fetch', 'load', 'require', 'has', 'is', 'use', 'with', 'without', 'skip', 'allow',
  'needs', 'no', 'on', 'handle',
]);
const TRANSLATIONS = new Set(['i18n', 'l10n', 'locales', 'locale', 'lang', 'langs', 'translations', 'translation', 'messages']);

const WHITESPACE = new Set([' ', String.fromCharCode(9), String.fromCharCode(13), String.fromCharCode(10)]);

/** Cursor over C# or Go source text. */
class SourceCursor {
  i = 0;
  line = 1;
  constructor(readonly code: string) {}

  advance(): void {
    if (this.code[this.i] === '\n') this.line++;
    this.i++;
  }
}

function skipBlockComment(cur: SourceCursor): void {
  const code = cur.code;
  cur.advance(); cur.advance();
  let depth = 1;
  while (cur.i < code.length && depth > 0) {
    if (code[cur.i] === '/' && code[cur.i + 1] === '*') { cur.advance(); cur.advance(); depth++; }
    else if (code[cur.i] === '*' && code[cur.i + 1] === '/') { cur.advance(); cur.advance(); depth--; }
    else cur.advance();
  }
}

function readString(cur: SourceCursor, go: boolean, c: string, out: Token[]): boolean {
  const code = cur.code;
  const start = cur.i;
  const at = cur.line;
  // C# string prefixes: @"...", $"...", $@"...", @$"...".
  let prefixEnd = cur.i;
  let verbatim = false;
  let interpolated = false;
  if (!go && (c === '@' || c === '$')) {
    while (code[prefixEnd] === '@' || code[prefixEnd] === '$') {
      if (code[prefixEnd] === '@') verbatim = true; else interpolated = true;
      prefixEnd++;
    }
  }
  const quoteAt = prefixEnd;
  const q = code[quoteAt];
  if (q === '"' || (q === '\x60' && go && quoteAt === cur.i)) {
    cur.i = quoteAt;
    let rawCount = 0;
    if (!go && !verbatim && code.startsWith('"""', cur.i)) {
      rawCount = 3;
      while (code[cur.i + rawCount] === '"') rawCount++;
    }
    if (rawCount > 0) { for (let k = 0; k < rawCount; k++) cur.advance(); }
    else cur.advance();
    const bodyStart = cur.i;
    let bodyEnd = -1;
    while (cur.i < code.length) {
      if (rawCount > 0) {
        if (code[cur.i] === '"') {
          let count = 0;
          while (code[cur.i + count] === '"') count++;
          if (count >= rawCount) {
            bodyEnd = cur.i;
            for (let k = 0; k < count; k++) cur.advance();
            break;
          }
          for (let k = 0; k < count; k++) cur.advance();
          continue;
        }
      } else if (code[cur.i] === q) {
        if (verbatim && code[cur.i + 1] === '"') { cur.advance(); cur.advance(); continue; }
        bodyEnd = cur.i;
        cur.advance();
        break;
      } else if (code[cur.i] === '\\' && !verbatim && q !== '\x60') {
        cur.advance();
        if (cur.i >= code.length) break;
      } else if (code[cur.i] === '\n' && !verbatim && q !== '\x60') {
        break;
      }
      cur.advance();
    }
    let value = bodyEnd >= 0 ? code.slice(bodyStart, bodyEnd) : '';
    if (verbatim) value = value.split('""').join('"');
    out.push({ kind: bodyEnd >= 0 && !interpolated ? 'str' : 'other', text: value, line: at, start });
    return true;
  }

  return false;
}

function readCharacter(cur: SourceCursor, out: Token[]): void {
  const code = cur.code;
  const start = cur.i;
  const at = cur.line;
  cur.advance();
  while (cur.i < code.length && code[cur.i] !== '\n') {
    if (code[cur.i] === '\\') { cur.advance(); if (cur.i < code.length && code[cur.i] !== '\n') cur.advance(); continue; }
    if (code[cur.i] === "'") { cur.advance(); break; }
    cur.advance();
  }
  out.push({ kind: 'other', text: '', line: at, start });
  return;
}

function tokenize(code: string, go: boolean): Token[] {
  const out: Token[] = [];
  const cur = new SourceCursor(code);
  const advance = (): void => cur.advance();
  while (cur.i < code.length) {
    const c = code[cur.i]!;
    if (WHITESPACE.has(c)) {
      advance();
      continue;
    }
    const start = cur.i;
    const at = cur.line;
    if (c === '/' && code[cur.i + 1] === '/') {
      while (cur.i < code.length && code[cur.i] !== '\n') advance();
      continue;
    }
    if (c === '/' && code[cur.i + 1] === '*') {
      skipBlockComment(cur);
      continue;
    }
    if (readString(cur, go, c, out)) continue;
    if (c === "'") {
      readCharacter(cur, out);
      continue;
    }
    if (isStart(c)) {
      cur.advance();
      while (cur.i < code.length && isPart(code[cur.i])) cur.advance();
      out.push({ kind: 'id', text: code.slice(start, cur.i), line: at, start });
      continue;
    }
    if (c >= '0' && c <= '9') {
      cur.advance();
      while (cur.i < code.length && isPart(code[cur.i])) cur.advance();
      out.push({ kind: 'other', text: code.slice(start, cur.i), line: at, start });
      continue;
    }
    const multi = MULTI.find((m) => code.startsWith(m, cur.i));
    const text = multi ?? c;
    cur.i += text.length;
    out.push({ kind: 'punct', text, line: at, start });
  }
  return out;
}

export interface HardcodedCredentialCsharpGoResult {
  findings: Array<{ line: number; shape: string; name: string }>;
}

export class HardcodedCredentialCsharpGoPass implements AnalysisPass<HardcodedCredentialCsharpGoResult> {
  readonly name = 'hardcoded-credential-csharp-go';
  readonly category = 'security' as const;

  run(ctx: PassContext): HardcodedCredentialCsharpGoResult {
    const findings: HardcodedCredentialCsharpGoResult['findings'] = [];
    const { language } = ctx;
    if (language !== 'csharp' && language !== 'go') return { findings };
    const go = language === 'go';
    const file = ctx.graph.ir.meta.file;
    if (isTestFile(file) || isGeneratedFile(file) || isMinified(file, ctx.code)) return { findings };
    if (file.split(/[\\/]/).some((p) => TRANSLATIONS.has(p.toLowerCase()))) return { findings };
    const t = tokenize(ctx.code, go);
    const seen = new Set<number>();
    for (const f of ctx.getFindings?.() ?? []) {
      if (f.file === file && (f.cwe === 'CWE-798' || f.rule_id === 'hardcoded-credential' || f.rule_id === 'hardcoded-credential-entropy')) seen.add(f.line);
    }
    const isName = (k: number): boolean => t[k]?.kind === 'id' || (t[k]?.kind === 'str');
    const assignment = (s: string | undefined): boolean => s === '=' || s === '??=' || (go && s === ':=');
    const entry = (s: string | undefined): boolean => s === ':';

    // Name on the left of an operator. Handles typed Go declarations and
    // dictionary indexers: values["password"] = "...".
    const leftName = (op: number): number => {
      let k = op - 1;
      if (t[k]?.text === ']' && t[k]?.kind === 'punct' && t[k - 1]?.kind === 'str' && t[k - 2]?.text === '[') return k - 1;
      if (go && t[k]?.text === 'byte' && t[k - 1]?.text === ']' && t[k - 2]?.text === '[' && t[op]?.text === '=') k -= 3;
      if (go && t[k]?.kind === 'id' && (t[k]?.text === 'string') && t[k - 1]?.kind === 'id' && t[op]?.text !== ':=') k--;
      return isName(k) ? k : -1;
    };

    // C# tertiary expressions can also have "password : value".
    const inTernary = (colon: number): boolean => {
      let depth = 0;
      for (let k = colon - 1; k >= 0 && k >= colon - 100; k--) {
        const s = t[k]!;
        if (s.kind !== 'punct') continue;
        if (s.text === ')' || s.text === ']' || s.text === '}') depth++;
        else if (s.text === '(' || s.text === '[' || s.text === '{') {
          if (depth === 0) return false;
          depth--;
        } else if (depth === 0) {
          if (s.text === ';') return false;
          if (s.text === '?') return true;
        }
      }
      return false;
    };

    for (let i = 0; i < t.length; i++) {
      const lit = t[i]!;
      if (lit.kind !== 'str') continue;
      let first = i;
      let last = i;

      // Go []byte("...") conversions.
      if (go && t[i - 1]?.text === '(' && t[i - 2]?.text === 'byte' && t[i - 3]?.text === ']' && t[i - 4]?.text === '[' && t[i + 1]?.text === ')') {
        first = i - 4;
        last = i + 1;
      }
      const before = t[first - 1];
      const after = t[last + 1];
      const goCondition = go && after?.kind === 'punct' && after.text === '{' &&
        (before?.text === '==' || before?.text === '!=');
      const literalEnded = goCondition || !after || (after.kind === 'punct' && [';', ',', ')', '}', ']', '&&', '||', '==', '!='].includes(after.text)) ||
        (last + 1 < t.length && after.line > t[last]!.line && !['+', '.', '(', '[', '??'].includes(after.text));
      if (!literalEnded) continue;

      let nameIndex = -1;
      let shape = '';
      const b = before?.kind === 'punct' ? before.text : '';
      if (assignment(b)) {
        nameIndex = leftName(first - 1);
        shape = 'named';
      } else if (entry(b)) {
        const prev = t[first - 2];
        if (prev && (prev.kind === 'id' || prev.kind === 'str')) {
          if (go || !inTernary(first - 1)) {
            nameIndex = first - 2;
            shape = 'keyed';
          }
        }
      } else if (!go && b === '=>') {
        const prev = t[first - 2];
        if (prev?.kind === 'id') { nameIndex = first - 2; shape = 'named'; }
      } else if (b === '==' || b === '!=') {
        const prev = t[first - 2];
        if (prev?.kind === 'id') { nameIndex = first - 2; shape = 'comparison'; }
      } else if (!go && b === '??') {
        // A literal fallback for a value read from configuration.
        for (let k = first - 2; k >= 0 && k >= first - 60; k--) {
          const s = t[k]!;
          if (s.kind === 'punct' && [';', '{', '}', ','].includes(s.text)) break;
          if (s.kind === 'punct' && (assignment(s.text) || s.text === '=>' || s.text === ':')) {
            nameIndex = leftName(k);
            shape = 'fallback';
            break;
          }
        }
      } else if (!go && b === '(' && t[first - 2]?.kind === 'id' &&
          (t[first - 2]?.text === 'Equals' || t[first - 2]?.text === 'equals') &&
          t[first - 3]?.text === '.' && t[first - 4]?.kind === 'id' && after?.text === ')') {
        nameIndex = first - 4;
        shape = 'comparison';
      }

      // Reversed comparison: "winter24" == user.Password
      if (nameIndex < 0 && after?.kind === 'punct' && (after.text === '==' || after.text === '!=')) {
        let k = last + 2;
        if (t[k]?.kind === 'id') {
          while (t[k + 1]?.text === '.' && t[k + 2]?.kind === 'id') k += 2;
          const end = t[k + 1];
          if (!end || [')', ';', '&&', '||', ',', '}', '?'].includes(end.text) || (go && end.text === '{')) {
            nameIndex = k;
            shape = 'comparison';
          }
        }
      }
      if (nameIndex < 0) continue;
      const nameToken = t[nameIndex]!;
      const name = nameToken.text;
      // Only dictionary keys and Go map entries should take a string as their name.
      if (nameToken.kind === 'str' && b !== ':' && t[nameIndex - 1]?.text !== '[') continue;
      const kind = credentialKind(name);
      if (!kind || !isCredentialValue(lit.text, kind)) continue;
      const words = identifierWords(name);
      if (ACTIONS.has(words[0] ?? '') && !/[0-9]|[^\w]/.test(lit.text)) continue;
      // Safely restrict names copied into a finding.
      if (name.length > 100) continue;
      if (seen.has(lit.line)) continue;
      seen.add(lit.line);
      findings.push({ line: lit.line, shape, name: nameToken.kind === 'str' ? 'credential entry' : name });
      const reported = findings[findings.length - 1]!.name;
      const { severity, level } = applyDemoDowngrade(DEMO_PATH_RE.test(file), 'high', 'error');
      ctx.addFinding({
        id: this.name + '-' + file + '-' + lit.line,
        pass: this.name,
        category: this.category,
        rule_id: this.name,
        cwe: 'CWE-798',
        severity,
        level,
        message: 'Hardcoded credential: ' + reported + (shape === 'comparison' ? ' is compared with a literal value.' : ' holds a literal value.') +
          ' Move the value to configuration or a secrets manager and rotate the exposed credential.',
        file,
        line: lit.line,
        fix: 'Load the value from configuration or a secrets manager, store only a salted hash of a user password, rotate the exposed value, and remove it from version history.',
        evidence: { kind: 'credential-value', shape, name: reported, language },
      });
    }
    return { findings };
  }
}
