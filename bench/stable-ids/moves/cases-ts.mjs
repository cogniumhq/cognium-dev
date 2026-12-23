// Seeded move and rename cases, TypeScript. Synthetic code written for this
// set; see ../README.md ("Move and rename set").
//
// A case is two versions of a few files and the author's answer: `pairs`
// lists each declaration of the earlier version with its true counterpart
// in the later one, and `removed` / `added` list declarations that have no
// counterpart (a deleted function, an unrelated new one that looks alike).
// A declaration is named `<file>#<enclosing names>.<name>`, the file's own
// module as `<file>#`. Nothing here was derived from engine output.

const SLUGIFY = `export function slugify(title: string): string {
  return title.trim().toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
}
`;

const CHUNK = `export function chunk<T>(items: T[], size: number): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += size) out.push(items.slice(i, i + size));
  return out;
}
`;

const PARSE_DURATION = `export function parseDuration(text: string): number {
  const m = /^(\\d+)(ms|s|m|h)$/.exec(text.trim());
  if (!m) throw new Error(\`bad duration: \${text}\`);
  const unit = { ms: 1, s: 1000, m: 60000, h: 3600000 }[m[2] as 'ms' | 's' | 'm' | 'h'];
  return Number(m[1]) * unit;
}
`;

const RETRY_DELAY = `export function retryDelay(attempt: number, base = 100, cap = 5000): number {
  const exp = Math.min(cap, base * 2 ** attempt);
  return Math.floor(exp / 2 + Math.random() * (exp / 2));
}
`;

const GROUP_BY = `export function groupByKey<T>(rows: T[], key: (row: T) => string): Map<string, T[]> {
  const groups = new Map<string, T[]>();
  for (const row of rows) {
    const k = key(row);
    const list = groups.get(k);
    if (list) list.push(row);
    else groups.set(k, [row]);
  }
  return groups;
}
`;

const BUCKET = `export class TokenBucket {
  private tokens: number;
  constructor(private readonly capacity: number, private readonly refillPerSecond: number) {
    this.tokens = capacity;
  }
  take(now: number, last: number): boolean {
    const refill = ((now - last) / 1000) * this.refillPerSecond;
    this.tokens = Math.min(this.capacity, this.tokens + refill);
    if (this.tokens < 1) return false;
    this.tokens -= 1;
    return true;
  }
  remaining(): number {
    return Math.floor(this.tokens);
  }
}
`;

const FORMAT_BYTES = `export function formatBytes(n: number): string {
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024;
    i++;
  }
  return \`\${n.toFixed(i === 0 ? 0 : 1)} \${units[i]}\`;
}
`;

const ESCAPE_HTML = `export function escapeHtml(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}
`;

const DEBOUNCE = `export function debounce<A extends unknown[]>(fn: (...args: A) => void, ms: number): (...args: A) => void {
  let timer: ReturnType<typeof setTimeout> | undefined;
  return (...args: A) => {
    if (timer !== undefined) clearTimeout(timer);
    timer = setTimeout(() => fn(...args), ms);
  };
}
`;

const VALIDATE_EMAIL = `export function validateEmail(input: string): string[] {
  const errors: string[] = [];
  const value = input.trim();
  if (value.length === 0) errors.push('email is required');
  if (value.length > 254) errors.push('email is too long');
  if (!/^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$/.test(value)) errors.push('email is malformed');
  return errors;
}
`;

const VALIDATE_PHONE = `export function validatePhone(input: string): string[] {
  const errors: string[] = [];
  const value = input.replace(/[\\s()-]/g, '');
  if (value.length === 0) errors.push('phone is required');
  if (value.length > 15) errors.push('phone is too long');
  if (!/^\\+?\\d{7,15}$/.test(value)) errors.push('phone is malformed');
  return errors;
}
`;

const SUM_PRICES = `export function totalPrice(lines: { price: number; qty: number }[]): number {
  let total = 0;
  for (const line of lines) {
    if (line.qty <= 0) continue;
    total += line.price * line.qty;
  }
  return Math.round(total * 100) / 100;
}
`;

const COUNT_UNITS = `export function totalUnits(lines: { price: number; qty: number }[]): number {
  let total = 0;
  for (const line of lines) {
    if (line.qty <= 0) continue;
    total += line.qty;
  }
  return total;
}
`;

const MAX_BY = `export function maxBy<T>(items: T[], score: (item: T) => number): T | undefined {
  let best: T | undefined;
  let bestScore = -Infinity;
  for (const item of items) {
    const s = score(item);
    if (s > bestScore) {
      best = item;
      bestScore = s;
    }
  }
  return best;
}
`;

const MIN_BY = `export function minBy<T>(items: T[], score: (item: T) => number): T | undefined {
  let best: T | undefined;
  let bestScore = Infinity;
  for (const item of items) {
    const s = score(item);
    if (s < bestScore) {
      best = item;
      bestScore = s;
    }
  }
  return best;
}
`;

const CSV_LINE = `export function parseCsvLine(line: string): string[] {
  const cells: string[] = [];
  let cell = '';
  let quoted = false;
  for (const ch of line) {
    if (ch === '"') quoted = !quoted;
    else if (ch === ',' && !quoted) {
      cells.push(cell);
      cell = '';
    } else cell += ch;
  }
  cells.push(cell);
  return cells;
}
`;

const OPTIONS_TYPE = `export type ClientOptions = {
  baseUrl: string;
  timeoutMs: number;
  retries: number;
  headers: Record<string, string>;
};
`;

const LEVEL_ENUM = `export enum LogLevel {
  Debug = 10,
  Info = 20,
  Warn = 30,
  Error = 40,
}
`;

const TO_TITLE = `export const toTitle = (s: string): string =>
  s.split(/\\s+/).filter(Boolean).map(w => w[0].toUpperCase() + w.slice(1).toLowerCase()).join(' ');
`;

const UNRELATED = `export function clamp(value: number, low: number, high: number): number {
  if (Number.isNaN(value)) return low;
  return Math.max(low, Math.min(high, value));
}
`;

const OTHER = 'export const VERSION = "1.4.0";\n';

/** Replace the first occurrence of each `[from, to]`, and fail loudly if one is missing. */
function edit(src, ...subs) {
  let out = src;
  for (const [from, to] of subs) {
    if (!out.includes(from)) throw new Error(`cases-ts: "${from}" not found`);
    out = out.replace(from, to);
  }
  return out;
}

export const cases = [
  {
    id: 'ts-01', kind: 'rename', note: 'function renamed in place, body unchanged',
    before: { 'src/text.ts': SLUGIFY + OTHER },
    after: { 'src/text.ts': edit(SLUGIFY, ['slugify', 'toSlug']) + OTHER },
    pairs: [['src/text.ts#slugify', 'src/text.ts#toSlug']],
  },
  {
    id: 'ts-02', kind: 'move', note: 'function moved to another file, body unchanged',
    before: { 'src/util.ts': CHUNK + OTHER, 'src/array.ts': UNRELATED },
    after: { 'src/util.ts': OTHER, 'src/array.ts': UNRELATED + CHUNK },
    pairs: [['src/util.ts#chunk', 'src/array.ts#chunk']],
  },
  {
    id: 'ts-03', kind: 'move-rename', note: 'function moved to a new file and renamed',
    before: { 'src/util.ts': PARSE_DURATION + OTHER },
    after: { 'src/util.ts': OTHER, 'src/time.ts': edit(PARSE_DURATION, ['parseDuration', 'parseMs']) },
    pairs: [['src/util.ts#parseDuration', 'src/time.ts#parseMs']],
  },
  {
    id: 'ts-04', kind: 'rename-edit', note: 'renamed; one local variable renamed in the body',
    before: { 'src/collections.ts': GROUP_BY },
    after: { 'src/collections.ts': edit(GROUP_BY, ['groupByKey', 'bucketBy'], ['const list = groups.get(k);\n    if (list) list.push(row);', 'const bucket = groups.get(k);\n    if (bucket) bucket.push(row);']) },
    pairs: [['src/collections.ts#groupByKey', 'src/collections.ts#bucketBy']],
  },
  {
    id: 'ts-05', kind: 'rename-edit', note: 'renamed; one more unit in a literal array',
    before: { 'src/format.ts': FORMAT_BYTES },
    after: { 'src/format.ts': edit(FORMAT_BYTES, ['formatBytes', 'humanSize'], ["'TB'];", "'TB', 'PB'];"]) },
    pairs: [['src/format.ts#formatBytes', 'src/format.ts#humanSize']],
  },
  {
    id: 'ts-06', kind: 'rename-rewrite', note: 'renamed and rewritten: same purpose, different code',
    before: { 'src/retry.ts': RETRY_DELAY },
    after: {
      'src/retry.ts': `export function backoff(attempt: number, base = 100, cap = 5000): number {
  let delay = base;
  for (let i = 0; i < attempt && delay < cap; i++) delay *= 2;
  delay = Math.min(delay, cap);
  const jitter = delay * 0.5 * Math.random();
  return Math.round(delay - jitter);
}
`,
    },
    pairs: [['src/retry.ts#retryDelay', 'src/retry.ts#backoff']],
  },
  {
    id: 'ts-07', kind: 'signature', note: 'optional parameter added, body unchanged',
    before: { 'src/util.ts': CHUNK },
    after: { 'src/util.ts': edit(CHUNK, ['size: number)', 'size: number, _pad?: T)']) },
    pairs: [['src/util.ts#chunk', 'src/util.ts#chunk']],
  },
  {
    id: 'ts-08', kind: 'signature', note: 'parameter added and used in the body',
    before: { 'src/util.ts': PARSE_DURATION },
    after: {
      'src/util.ts': edit(PARSE_DURATION, ['(text: string)', '(text: string, fallback?: number)'], ['if (!m) throw', "if (!m && fallback !== undefined) return fallback;\n  if (!m) throw"]),
    },
    pairs: [['src/util.ts#parseDuration', 'src/util.ts#parseDuration']],
  },
  {
    id: 'ts-09', kind: 'rename', note: 'class renamed; its members come along unchanged',
    before: { 'src/limit.ts': BUCKET },
    after: { 'src/limit.ts': edit(BUCKET, ['class TokenBucket', 'class RateLimiter']) },
    pairs: [
      ['src/limit.ts#TokenBucket', 'src/limit.ts#RateLimiter'],
      ['src/limit.ts#TokenBucket.take', 'src/limit.ts#RateLimiter.take'],
      ['src/limit.ts#TokenBucket.remaining', 'src/limit.ts#RateLimiter.remaining'],
      ['src/limit.ts#TokenBucket.tokens', 'src/limit.ts#RateLimiter.tokens'],
    ],
  },
  {
    id: 'ts-10', kind: 'rename', note: 'short method renamed (body under the settling size)',
    before: { 'src/limit.ts': BUCKET },
    after: { 'src/limit.ts': edit(BUCKET, ['remaining(): number', 'available(): number']) },
    pairs: [['src/limit.ts#TokenBucket.remaining', 'src/limit.ts#TokenBucket.available']],
  },
  {
    id: 'ts-11', kind: 'rename', note: 'long method renamed',
    before: { 'src/limit.ts': BUCKET },
    after: { 'src/limit.ts': edit(BUCKET, ['take(now', 'tryTake(now']) },
    pairs: [['src/limit.ts#TokenBucket.take', 'src/limit.ts#TokenBucket.tryTake']],
  },
  {
    id: 'ts-12', kind: 'move', note: 'method moved to another class in the same file',
    before: {
      'src/limit.ts': BUCKET + `export class Quota {
  constructor(readonly limit: number) {}
}
`,
    },
    after: {
      'src/limit.ts': edit(BUCKET, [`  take(now: number, last: number): boolean {
    const refill = ((now - last) / 1000) * this.refillPerSecond;
    this.tokens = Math.min(this.capacity, this.tokens + refill);
    if (this.tokens < 1) return false;
    this.tokens -= 1;
    return true;
  }
`, '']) + `export class Quota {
  constructor(readonly limit: number) {}
  take(now: number, last: number): boolean {
    const refill = ((now - last) / 1000) * this.refillPerSecond;
    this.tokens = Math.min(this.capacity, this.tokens + refill);
    if (this.tokens < 1) return false;
    this.tokens -= 1;
    return true;
  }
}
`,
    },
    pairs: [['src/limit.ts#TokenBucket.take', 'src/limit.ts#Quota.take']],
  },
  {
    id: 'ts-13', kind: 'kind-change', note: 'function turned into a static method of a new class',
    before: { 'src/text.ts': ESCAPE_HTML + OTHER },
    after: {
      'src/text.ts': `export class Html {
  static escape(s: string): string {
    return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }
}
` + OTHER,
    },
    pairs: [['src/text.ts#escapeHtml', 'src/text.ts#Html.escape']],
    added: ['src/text.ts#Html'],
  },
  {
    id: 'ts-14', kind: 'file-move', note: 'file moved to another directory',
    before: { 'src/a.ts': SLUGIFY + CHUNK },
    after: { 'src/lib/a.ts': SLUGIFY + CHUNK },
    pairs: [
      ['src/a.ts#', 'src/lib/a.ts#'],
      ['src/a.ts#slugify', 'src/lib/a.ts#slugify'],
      ['src/a.ts#chunk', 'src/lib/a.ts#chunk'],
    ],
  },
  {
    id: 'ts-15', kind: 'rename', note: 'two functions renamed in one commit',
    before: { 'src/text.ts': SLUGIFY + ESCAPE_HTML },
    after: { 'src/text.ts': edit(SLUGIFY, ['slugify', 'toSlug']) + edit(ESCAPE_HTML, ['escapeHtml', 'encodeHtml']) },
    pairs: [
      ['src/text.ts#slugify', 'src/text.ts#toSlug'],
      ['src/text.ts#escapeHtml', 'src/text.ts#encodeHtml'],
    ],
  },
  {
    id: 'ts-16', kind: 'rename', note: 'two functions swap names',
    before: { 'src/array.ts': CHUNK + GROUP_BY },
    after: { 'src/array.ts': edit(CHUNK, ['function chunk', 'function groupByKey']) + edit(GROUP_BY, ['function groupByKey', 'function chunk']) },
    // Both names survive, with other signatures; the bodies identify them.
    pairs: [
      ['src/array.ts#chunk', 'src/array.ts#groupByKey'],
      ['src/array.ts#groupByKey', 'src/array.ts#chunk'],
    ],
  },
  {
    id: 'ts-17', kind: 'rename', note: 'one-line function renamed (tiny body)',
    before: { 'src/num.ts': 'export function isEven(n: number): boolean {\n  return n % 2 === 0;\n}\n' + OTHER },
    after: { 'src/num.ts': 'export function isEvenNumber(n: number): boolean {\n  return n % 2 === 0;\n}\n' + OTHER },
    pairs: [['src/num.ts#isEven', 'src/num.ts#isEvenNumber']],
  },
  {
    id: 'ts-18', kind: 'rename', note: 'two functions with one identical short body, both renamed',
    before: {
      'src/names.ts': `export function firstName(v?: string): string {
  return v ?? '';
}
export function lastName(v?: string): string {
  return v ?? '';
}
`,
    },
    after: {
      'src/names.ts': `export function givenName(v?: string): string {
  return v ?? '';
}
export function familyName(v?: string): string {
  return v ?? '';
}
`,
    },
    pairs: [
      ['src/names.ts#firstName', 'src/names.ts#givenName'],
      ['src/names.ts#lastName', 'src/names.ts#familyName'],
    ],
  },
  {
    id: 'ts-19', kind: 'distractor', note: 'email validator removed, look-alike phone validator added',
    before: { 'src/validate.ts': VALIDATE_EMAIL + OTHER },
    after: { 'src/validate.ts': VALIDATE_PHONE + OTHER },
    removed: ['src/validate.ts#validateEmail'],
    added: ['src/validate.ts#validatePhone'],
  },
  {
    id: 'ts-20', kind: 'distractor', note: 'price total removed, unit count with the same loop added',
    before: { 'src/cart.ts': SUM_PRICES + OTHER },
    after: { 'src/cart.ts': COUNT_UNITS + OTHER },
    removed: ['src/cart.ts#totalPrice'],
    added: ['src/cart.ts#totalUnits'],
  },
  {
    id: 'ts-21', kind: 'distractor', note: 'function removed, unrelated function added',
    before: { 'src/misc.ts': FORMAT_BYTES + OTHER },
    after: { 'src/misc.ts': UNRELATED + OTHER },
    removed: ['src/misc.ts#formatBytes'],
    added: ['src/misc.ts#clamp'],
  },
  {
    id: 'ts-22', kind: 'rename', note: 'type alias renamed',
    before: { 'src/client.ts': OPTIONS_TYPE + OTHER },
    after: { 'src/client.ts': edit(OPTIONS_TYPE, ['ClientOptions', 'ClientSettings']) + OTHER },
    pairs: [['src/client.ts#ClientOptions', 'src/client.ts#ClientSettings']],
  },
  {
    id: 'ts-23', kind: 'rename', note: 'arrow function constant renamed',
    before: { 'src/text.ts': TO_TITLE + OTHER },
    after: { 'src/text.ts': edit(TO_TITLE, ['toTitle', 'toHeading']) + OTHER },
    pairs: [['src/text.ts#toTitle', 'src/text.ts#toHeading']],
  },
  {
    id: 'ts-24', kind: 'rename', note: 'renamed; comments and line breaks changed too',
    before: { 'src/format.ts': FORMAT_BYTES },
    after: {
      'src/format.ts': `/** Bytes as a short human-readable size. */
export function prettyBytes(n: number): string {
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  // divide down until it fits
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return \`\${n.toFixed(i === 0 ? 0 : 1)} \${units[i]}\`;
}
`,
    },
    pairs: [['src/format.ts#formatBytes', 'src/format.ts#prettyBytes']],
  },
  {
    id: 'ts-25', kind: 'move-edit', note: 'moved to another file; one string literal changed',
    before: { 'src/util.ts': PARSE_DURATION + OTHER },
    after: { 'src/util.ts': OTHER, 'src/time.ts': edit(PARSE_DURATION, ['bad duration', 'invalid duration']) },
    pairs: [['src/util.ts#parseDuration', 'src/time.ts#parseDuration']],
  },
  {
    id: 'ts-26', kind: 'rename', note: 'enum renamed',
    before: { 'src/log.ts': LEVEL_ENUM + OTHER },
    after: { 'src/log.ts': edit(LEVEL_ENUM, ['LogLevel', 'Severity']) + OTHER },
    pairs: [['src/log.ts#LogLevel', 'src/log.ts#Severity']],
  },
  {
    id: 'ts-27', kind: 'rename-signature', note: 'renamed and a parameter type widened, body unchanged',
    before: { 'src/format.ts': FORMAT_BYTES },
    after: { 'src/format.ts': edit(FORMAT_BYTES, ['formatBytes(n: number)', 'formatSize(n: number | bigint)']) },
    pairs: [['src/format.ts#formatBytes', 'src/format.ts#formatSize']],
  },
  {
    id: 'ts-28', kind: 'rename-edit', note: 'renamed with a small edit while a look-alike is added beside it',
    before: { 'src/csv.ts': CSV_LINE },
    after: {
      'src/csv.ts': edit(CSV_LINE, ['parseCsvLine', 'splitCsvLine'], ['cells.push(cell);\n  return cells;', 'cells.push(cell.trim());\n  return cells;'])
        + edit(CSV_LINE, ['parseCsvLine', 'splitTsvLine'], ["ch === ','", "ch === '\\t'"], ["ch === '\"'", "ch === \"'\""]),
    },
    pairs: [['src/csv.ts#parseCsvLine', 'src/csv.ts#splitCsvLine']],
    added: ['src/csv.ts#splitTsvLine'],
  },
  {
    id: 'ts-29', kind: 'move-rename', note: 'class moved to its own file; one method renamed on the way',
    before: { 'src/index.ts': BUCKET + OTHER },
    after: { 'src/index.ts': OTHER, 'src/bucket.ts': edit(BUCKET, ['take(now', 'consume(now']) },
    pairs: [
      ['src/index.ts#TokenBucket', 'src/bucket.ts#TokenBucket'],
      ['src/index.ts#TokenBucket.take', 'src/bucket.ts#TokenBucket.consume'],
      ['src/index.ts#TokenBucket.remaining', 'src/bucket.ts#TokenBucket.remaining'],
    ],
  },
  {
    id: 'ts-30', kind: 'rename-rewrite', note: 'renamed; half the body extracted into a new helper',
    before: { 'src/validate.ts': VALIDATE_EMAIL },
    after: {
      'src/validate.ts': `function lengthErrors(value: string, max: number): string[] {
  if (value.length === 0) return ['email is required'];
  return value.length > max ? ['email is too long'] : [];
}
export function checkEmail(input: string): string[] {
  const value = input.trim();
  const errors = lengthErrors(value, 254);
  if (!/^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$/.test(value)) errors.push('email is malformed');
  return errors;
}
`,
    },
    pairs: [['src/validate.ts#validateEmail', 'src/validate.ts#checkEmail']],
    added: ['src/validate.ts#lengthErrors'],
  },
  {
    id: 'ts-31', kind: 'rename', note: 'function with nested callbacks renamed',
    before: { 'src/timing.ts': DEBOUNCE + OTHER },
    after: { 'src/timing.ts': edit(DEBOUNCE, ['debounce', 'trailingDebounce']) + OTHER },
    pairs: [['src/timing.ts#debounce', 'src/timing.ts#trailingDebounce']],
  },
  {
    id: 'ts-32', kind: 'distractor', note: 'maxBy removed, minBy added (one operator and one constant differ)',
    before: { 'src/stats.ts': MAX_BY + OTHER },
    after: { 'src/stats.ts': MIN_BY + OTHER },
    removed: ['src/stats.ts#maxBy'],
    added: ['src/stats.ts#minBy'],
  },
];
