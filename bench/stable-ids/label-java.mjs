// Expected labels for the Java stable-ids conformance set.
//
// Parses Java sources with JDK 17's standard javac Compiler Tree API
// (JavaAst.java), never with the engine's parser and never calling the engine.
// Feeds the resulting declarations into the exact same stable-labels@1 rule
// implemented in label.mjs.

import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { LABEL_RULE, labelFromDeclarations, summarize } from './label.mjs';

export { LABEL_RULE, summarize };

const HERE = dirname(fileURLToPath(import.meta.url));
const JAVA_AST_SRC = join(HERE, 'JavaAst.java');

let javacCache = null;

/**
 * Compile JavaAst.java once into a content-addressed cache under os.tmpdir()
 * and return { version, classDir }. Throws if JDK 17+ javac/java are missing.
 */
export function loadJavaCompiler() {
  if (javacCache) return javacCache;
  const srcBytes = readFileSync(JAVA_AST_SRC);
  const hash = createHash('sha256').update(srcBytes).digest('hex').slice(0, 16);
  const classDir = join(tmpdir(), 'stable-ids-java-ast-' + hash);
  const classFile = join(classDir, 'JavaAst.class');
  if (!existsSync(classFile)) {
    mkdirSync(classDir, { recursive: true });
    try {
      execFileSync('javac', ['-d', classDir, JAVA_AST_SRC], { encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] });
    } catch (e) {
      throw new Error('stable-ids java labeller: failed to compile JavaAst.java with javac (JDK 17+ required): ' + (e.stderr || e.message), { cause: e });
    }
  }
  let version;
  try {
    version = execFileSync('java', ['-cp', classDir, 'JavaAst', '--version'], { encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] }).trim();
  } catch (e) {
    throw new Error('stable-ids java labeller: failed to run JavaAst with java: ' + (e.stderr || e.message), { cause: e });
  }
  javacCache = { version, classDir };
  return javacCache;
}

/** Files the Java set labels: Java sources. */
export function isLabelledJavaPath(path) {
  return /\.java$/.test(path) && !/(^|\/)node_modules\//.test(path);
}

/** The module path of a Java file: its repository-relative path without .java. */
export function javaModulePath(path) {
  return path.replace(/\\/g, '/').replace(/\.java$/, '');
}

// ---------------------------------------------------------------------------
// Java lexical tokenizer (JLS §3). Used on source slices bounded by javac's
// exact SourcePositions offsets. Comments and whitespace are trivia (kept only
// in r); trailing commas before closing delimiters are dropped in f.

const MULTI_OPS = [
  '>>>=', '>>>', '>>=', '<<=', '...',
  '->', '::', '==', '!=', '<=', '>=', '&&', '||', '++', '--',
  '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=', '<<', '>>',
];

function isIdentStart(c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c === '_' || c === '$' || c.charCodeAt(0) >= 0x80;
}

function isIdentPart(c) {
  return isIdentStart(c) || (c >= '0' && c <= '9');
}

function isDigit(c) {
  return c >= '0' && c <= '9';
}

function isHexDigit(c) {
  return isDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

function tokenizeSpan(text, start, end, exclude, replacements) {
  const out = [];
  let i = Math.max(0, start);
  const limit = Math.min(text.length, end);
  let repIdx = 0;
  while (repIdx < replacements.length && replacements[repIdx].end <= i) repIdx++;

  while (i < limit) {
    const triviaStart = i;
    while (i < limit) {
      if (repIdx < replacements.length && i === replacements[repIdx].start) break;
      if (exclude && i === exclude[0]) break;
      const c = text[i];
      if (c === ' ' || c === '\t' || c === '\r' || c === '\n' || c === '\f') {
        i++;
        continue;
      }
      if (c === '/' && i + 1 < limit && text[i + 1] === '/') {
        i += 2;
        while (i < limit && text[i] !== '\n') i++;
        continue;
      }
      if (c === '/' && i + 1 < limit && text[i + 1] === '*') {
        i += 2;
        while (i + 1 < limit && !(text[i] === '*' && text[i + 1] === '/')) i++;
        i = Math.min(limit, i + 2);
        continue;
      }
      break;
    }
    const trivia = text.slice(triviaStart, i);

    if (i >= limit) {
      if (trivia) out.push({ w: null, f: null, r: trivia });
      break;
    }

    if (repIdx < replacements.length && i === replacements[repIdx].start) {
      const rep = replacements[repIdx++];
      if (trivia) out.push({ w: null, f: null, r: trivia });
      out.push({ w: rep.placeholder, f: rep.placeholder, r: rep.placeholder });
      i = Math.min(limit, rep.end);
      while (repIdx < replacements.length && replacements[repIdx].end <= i) repIdx++;
      continue;
    }

    if (exclude && i === exclude[0]) {
      if (trivia) out.push({ w: null, f: null, r: trivia });
      i = Math.min(limit, exclude[1]);
      continue;
    }

    const tokStart = i;
    const c = text[i];
    if (c === '"' && i + 2 < limit && text[i + 1] === '"' && text[i + 2] === '"') {
      i += 3;
      while (i + 2 < limit && !(text[i] === '"' && text[i + 1] === '"' && text[i + 2] === '"')) {
        if (text[i] === '\\' && i + 1 < limit) i += 2; else i++;
      }
      i = Math.min(limit, i + 3);
    } else if (c === '"' || c === '\'') {
      const q = c;
      i++;
      while (i < limit && text[i] !== q) {
        if (text[i] === '\\' && i + 1 < limit) i += 2; else i++;
      }
      if (i < limit) i++;
    } else if (isDigit(c) || (c === '.' && i + 1 < limit && isDigit(text[i + 1]))) {
      if (c === '0' && i + 1 < limit && (text[i + 1] === 'x' || text[i + 1] === 'X')) {
        i += 2;
        while (i < limit && (isHexDigit(text[i]) || text[i] === '_' || text[i] === '.')) i++;
        if (i < limit && (text[i] === 'p' || text[i] === 'P')) {
          i++;
          if (i < limit && (text[i] === '+' || text[i] === '-')) i++;
          while (i < limit && (isDigit(text[i]) || text[i] === '_')) i++;
        }
      } else {
        while (i < limit && (isDigit(text[i]) || text[i] === '_' || text[i] === '.' || text[i] === 'b' || text[i] === 'B')) i++;
        if (i < limit && (text[i] === 'e' || text[i] === 'E')) {
          i++;
          if (i < limit && (text[i] === '+' || text[i] === '-')) i++;
          while (i < limit && (isDigit(text[i]) || text[i] === '_')) i++;
        }
      }
      if (i < limit && /[lLfFdD]/.test(text[i])) i++;
    } else if (isIdentStart(c)) {
      i++;
      while (i < limit && isIdentPart(text[i])) i++;
    } else {
      let matched = false;
      for (const op of MULTI_OPS) {
        if (text.startsWith(op, i) && i + op.length <= limit) {
          i += op.length;
          matched = true;
          break;
        }
      }
      if (!matched) i++;
    }

    const tok = text.slice(tokStart, i);
    out.push({ w: tok, f: tok, r: trivia + tok });
  }
  return out;
}

function tokensOfSpans(text, spans, exclude = null, replacements = []) {
  const sortedReps = [...replacements].sort((a, b) => a.start - b.start);
  const raw = [];
  for (const [s, e] of spans) {
    raw.push(...tokenizeSpan(text, s, e, exclude, sortedReps));
  }
  const w = [];
  const f0 = [];
  const r = [];
  for (const t of raw) {
    if (t.w !== null) w.push(t.w);
    if (t.f !== null) f0.push(t.f);
    r.push(t.r);
  }
  const f = [];
  for (let i = 0; i < f0.length; i++) {
    if (f0[i] === ',' && i + 1 < f0.length && /^[)\]}>]$/.test(f0[i + 1])) continue;
    f.push(f0[i]);
  }
  return { w, f, r: r.join('') };
}

function joinTokens(tokens) {
  let out = '';
  for (const t of tokens) {
    if (out && /\w$/.test(out) && /^\w/.test(t)) out += ' ';
    out += t;
  }
  return out;
}

function spanText(text, span) {
  if (!span) return '_';
  return joinTokens(tokensOfSpans(text, [span]).f);
}

function canonSpanText(text, span) {
  const s = spanText(text, span);
  if (!s.includes('&')) return s;
  const parts = [];
  let depth = 0;
  let cur = '';
  for (const ch of s) {
    if (ch === '<' || ch === '(' || ch === '[') depth++;
    else if (ch === '>' || ch === ')' || ch === ']') depth = Math.max(0, depth - 1);
    if (ch === '&' && depth === 0) {
      parts.push(cur);
      cur = '';
    } else {
      cur += ch;
    }
  }
  parts.push(cur);
  return parts.length > 1 ? parts.sort().join('&') : s;
}

function formatSignature(text, d, canonical) {
  const fmt = canonical ? canonSpanText : spanText;
  if (d.kind === 'module') return '';
  if (d.kind === 'type') {
    return d.typeParamSpans.length > 0 ? '<' + d.typeParamSpans.map(s => fmt(text, s)).join(',') + '>' : '';
  }
  const stat = d.isStatic ? 'static ' : '';
  if (d.kind === 'field') {
    if (d.subkind === 'enum_constant') return '';
    return stat + (d.fieldTypeSpan ? fmt(text, d.fieldTypeSpan) : '_');
  }
  const tp = d.typeParamSpans.length > 0 ? '<' + d.typeParamSpans.map(s => fmt(text, s)).join(',') + '>' : '';
  let params;
  if (d.subkind === 'compact_constructor') {
    params = '<compact>';
  } else {
    params = '(' + d.params.map(p => {
      const t = fmt(text, [p.start, p.end]).replace(/\.\.\.$/, '');
      return (p.varargs ? '...' : '') + t;
    }).join(',') + ')';
  }
  const ret = d.returnTypeSpan ? ':' + fmt(text, d.returnTypeSpan) : '';
  return stat + tp + params + ret;
}

function placeholder(d) {
  return '@@' + d.kind + ' ' + d.name + ' ' + d.signature + '@@';
}

function buildFileDecls(path, text, rawFile) {
  const mod = javaModulePath(path);
  const rawDecls = rawFile.decls;
  const built = [];
  for (let i = 0; i < rawDecls.length; i++) {
    const rd = rawDecls[i];
    const parent = rd.parentIndex >= 0 ? built[rd.parentIndex] : null;
    const isFile = rd.subkind === 'file';
    const chain = parent ? (parent.isFile ? [] : [...parent.chain, parent.name]) : [];
    const signature = formatSignature(text, rd, false);
    const canonSignature = formatSignature(text, rd, true);
    const key = [mod, chain.join('.'), rd.kind, rd.name, signature].join('\u0000');
    const d = {
      file: path,
      module: mod,
      kind: rd.kind,
      isFile,
      name: rd.name,
      signature,
      canonSignature,
      chain,
      key,
      line: rd.nameLine,
      start: rd.startLine,
      end: rd.endLine,
      container: !!rd.container,
      parentKey: parent ? parent.key : null,
      index: i,
      _raw: rd,
      _members: [],
    };
    if (parent) parent._members.push(d);
    built.push(d);
  }

  for (const d of built) {
    const rd = d._raw;
    const reps = d._members.map(m => ({ start: m._raw.startPos, end: m._raw.endPos, placeholder: placeholder(m) }));
    const excl = rd.nameStart >= 0 && rd.nameEnd > rd.nameStart ? [rd.nameStart, rd.nameEnd] : null;
    d.full = tokensOfSpans(text, [[rd.startPos, rd.endPos]], excl, reps);
    d.inner = tokensOfSpans(text, rd.innerSpans, excl, reps);
    if (d.container) {
      const phs = new Set(d._members.map(placeholder));
      d.innerNoMembers = d.inner.f.filter(t => !phs.has(t));
      d.memberOrder = d.inner.f.filter(t => phs.has(t));
    }
    delete d._raw;
    delete d._members;
  }

  return { file: path, module: mod, decls: built, partial: !!rawFile.partial };
}

/**
 * Parse a batch of Java files in a single JDK 17 javac invocation.
 * entries: [{ path, text }, ...].
 */
export function declarationsOfJavaBatch(entries) {
  if (entries.length === 0) return [];
  const { classDir } = loadJavaCompiler();
  const chunks = [Buffer.from(entries.length + '\n', 'utf8')];
  for (const e of entries) {
    const pb = Buffer.from(e.path, 'utf8');
    const tb = Buffer.from(e.text, 'utf8');
    chunks.push(Buffer.from(pb.length + '\n', 'utf8'), pb, Buffer.from(tb.length + '\n', 'utf8'), tb);
  }
  const stdout = execFileSync('java', ['-cp', classDir, 'JavaAst'], {
    input: Buffer.concat(chunks),
    encoding: 'utf8',
    maxBuffer: 1 << 28,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  const parsed = JSON.parse(stdout);
  return parsed.files.map((rf, i) => buildFileDecls(entries[i].path, entries[i].text, rf));
}

/** Parse one Java file and return its declarations with token views. */
export function declarationsOfJava(path, text) {
  return declarationsOfJavaBatch([{ path, text }])[0];
}

/**
 * Label one Java commit pair using the exact same stable-labels@1 rule as
 * label.mjs. Parses all files of the pair in a single javac invocation.
 */
export function labelJavaPair(files, read) {
  const entries = [];
  const map = [];
  for (const f of files) {
    if (f.before) {
      map.push({ side: 'before', path: f.before });
      entries.push({ path: f.before, text: read('before', f.before) });
    }
    if (f.after) {
      map.push({ side: 'after', path: f.after });
      entries.push({ path: f.after, text: read('after', f.after) });
    }
  }
  const results = declarationsOfJavaBatch(entries);
  const before = [];
  const after = [];
  const partialBefore = new Set();
  const partialAfter = new Set();
  for (let i = 0; i < results.length; i++) {
    const r = results[i];
    if (map[i].side === 'before') {
      if (r.partial) partialBefore.add(r.file);
      before.push(...r.decls);
    } else {
      if (r.partial) partialAfter.add(r.file);
      after.push(...r.decls);
    }
  }
  return labelFromDeclarations(files, { before, after, partialBefore, partialAfter });
}

