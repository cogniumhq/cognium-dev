/**
 * Pass 147: nextjs-route-without-auth (CWE-306, category: security). Opt-in.
 *
 * Off by default: it runs only with `AnalyzerOptions.nextjsRouteWithoutAuth`
 * (and is skipped by `disabledPasses: ['nextjs-route-without-auth']`), so a
 * default scan does not change. Issue #2084.
 *
 * Pattern pass for JavaScript and TypeScript (Next.js App Router), one route
 * file at a time. One decidable shape: a handler exported from a `route.ts`
 * file checks the caller's session, and a handler of the same file that
 * changes data checks none.
 *
 *   // app/api/notes/[id]/route.ts
 *   export async function GET(req, { params }) {
 *     const session = await auth();
 *     if (!session) return new Response(null, { status: 401 });
 *     ...
 *   }
 *   export async function DELETE(req, { params }) {          // reported
 *     await db.note.delete({ where: { id: params.id } });
 *   }
 *
 * Handlers: `export [async] function GET|POST|PUT|PATCH|DELETE(…) {…}` and
 * `export const POST = [async] (…) => {…}` in a route file, `app/<segments>/route.{js,ts}`
 * (also under `src/`). Reported: a `POST`, `PUT`, `PATCH` or `DELETE` handler whose
 * body writes to the data store and checks no session, when another handler of the
 * file checks one. A write is `.create(`, `.update(`, `.delete(`, `.upsert(`,
 * `.insert(`, … on a data receiver only: a chain whose first name is a database
 * or ORM client by name (`db`, `prisma`, `supabase`, `knex`, `tx`, …, or a name
 * ending in `Repository`, `Model`, `Collection`, …) or is imported from a data
 * module (`@/lib/db`, `@prisma/client`, `drizzle-orm`, `models/…`, …), or a
 * `sql` template; a client made in the file from one (`const client = new
 * PrismaClient()`) counts too. `cookies().delete(…)`, `createHash(…).update(…)`,
 * `searchParams.delete(…)` or a `Map` are not writes.
 *
 * A session check: `auth()`, `getServerSession(`, `getSession(`, `getToken(`,
 * `currentUser(`, `getAuth(`, `auth.getUser(`, `validateRequest(`,
 * `verifySession(`, `requireUser(` / `requireAuth(`, or the `authorization`
 * header.
 *
 * Precision (abstain rather than guess):
 *   - A handler wrapped in another function (`withAuth(…)`, `handler(…)`): the
 *     wrapper may check the caller. `export { handler as GET, … }` files.
 *   - The handler verifies a signature or a shared secret (a webhook or a cron
 *     call), reads a password, or answers `401` / `403` itself.
 *   - The handler calls a function whose name says it checks the caller: a name
 *     that starts with `require`, `ensure`, `assert`, `check` or `must`, or ends
 *     in `OrThrow`, and names `auth`, `session`, `user`, `admin`, `role`,
 *     `permission`, `owner`, `access` or a sign-in (`requireAdmin()`,
 *     `getSessionOrThrow()`, `ensureOwner()`). Such a call does not make the
 *     handler a guarded sibling of another.
 *   - A path public by name (`/api/auth/...`, `/webhooks/...`, `/cron/...`,
 *     `/login`, `/register`, `/health`, …), and test files.
 *
 * Known limits: protection in `middleware.ts` is in another file and is not
 * seen; Pages Router API routes (one handler per file) are not read.
 */

import type { AnalysisPass, PassContext } from '../../graph/analysis-pass.js';
import { isTestPath } from '../path-classification.js';

export interface NextjsRouteWithoutAuthResult {
  findings: Array<{ line: number; route: string; guardedBy: string }>;
}

const MUTATING: ReadonlySet<string> = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

const ROUTE_FILE_RE = /(?:^|\/)app\/((?:[^/]+\/)*)route\.(?:m?[jt]s|[jt]sx)$/;

const SESSION_RE =
  /\bauth\s*\(\s*\)|\bgetServerSession\s*\(|\bgetSession\s*\(|\bgetToken\s*\(|\bcurrentUser\s*\(|\bgetAuth\s*\(|\bauth\.getUser\s*\(|\bvalidateRequest\s*\(|\bverifySession\s*\(|\brequire(?:User|Auth|Session)\s*\(|\bgetCurrentUser\s*\(|\bheaders(?:\(\))?\.get\s*\(\s*['"`]authorization['"`]/i;

const WRITE_CALL_RE =
  /\.\s*(?:create|createMany|update|updateMany|upsert|delete|deleteMany|insert|insertOne|insertMany|updateOne|deleteOne|replaceOne|bulkWrite|destroy|remove|save|findByIdAndDelete|findByIdAndUpdate|findByIdAndRemove|findOneAndDelete|findOneAndUpdate|findOneAndReplace)\s*\(/g;

const SQL_WRITE_RE = /\bsql\s*`\s*(?:insert|update|delete)\b/i;

/** Receiver names that are a database or ORM client by themselves. */
const DATA_ROOT_NAMES: ReadonlySet<string> = new Set([
  'db', 'database', 'prisma', 'knex', 'kysely', 'sql', 'supabase', 'supabaseadmin', 'drizzle', 'tx', 'trx',
  'mongoose', 'sequelize', 'firestore', 'em', 'orm', 'redis', 'kv', 'pg', 'pool',
]);

/** Receiver names ending in one of these are data clients (`userRepository`, `NoteModel`, `notesCollection`). */
const DATA_ROOT_SUFFIX_RE = /(?:Db|DB|Repository|Repo|Model|Collection|Table|Prisma|Supabase)$/;

/** Modules a data client is imported from. */
const DATA_MODULE_RE =
  /(?:^|[/@-])(?:db|database|prisma|drizzle(?:-orm)?|supabase|mongo|mongodb|mongoose|models?|schema|knex|kysely|sequelize|typeorm|firebase|firebase-admin|firestore|postgres|neondatabase|pg|mysql|mysql2|redis|ioredis|kv|orm|repositor(?:y|ies))(?:$|[/.-])/i;

/** Constructors and factories of database clients, whatever they are imported from. */
const DATA_CLIENT_FACTORIES: ReadonlySet<string> = new Set([
  'PrismaClient', 'drizzle', 'createClient', 'createServerClient', 'createPool', 'Pool', 'Kysely', 'Sequelize',
  'knex', 'postgres', 'neon', 'MongoClient', 'createConnection', 'getDb', 'getDatabase',
]);

const CALL_NAME_RE = /\b([A-Za-z_$][\w$]*)\s*\(/g;
const CALLER_CHECK_PREFIX_RE = /^(?:require|ensure|assert|check|must)[A-Z_]/;
const CALLER_NOUNS = ['auth', 'session', 'user', 'admin', 'role', 'permission', 'owner', 'access', 'login', 'loggedin', 'signedin'];

/** Signature or shared-secret checks (webhooks, cron) and sign-in flows: the caller is checked another way. */
const OTHER_CHECK_RE =
  /constructEvent\s*\(|verifySignature|webhooks?\.verify|svix|x-hub-signature|stripe-signature|CRON_SECRET|timingSafeEqual|\bpassword\b|status\s*:\s*40[13]\b|\bUnauthorized\b|\bForbidden\b/;

const PUBLIC_SEGMENT_RE =
  /^(?:auth|login|logout|signin|sign-in|signup|sign-up|register|token|refresh|oauth|callback|forgot-password|reset-password|verify|verify-email|confirm|activate|webhook|webhooks|cron|health|healthz|ready|public|contact|subscribe|unsubscribe|og|\[\.\.\.nextauth\])$/i;

interface Handler {
  method: string;
  line: number;
  body: string;
  wrapped: boolean;
}

/** From the index of an opening `{`, the text up to its matching `}` (strings and comments skipped). */
function block(code: string, open: number): string {
  let depth = 0;
  for (let i = open; i < code.length; i++) {
    const ch = code[i];
    if (ch === '"' || ch === "'" || ch === '`') {
      for (i++; i < code.length && code[i] !== ch; i++) if (code[i] === '\\') i++;
      continue;
    }
    if (ch === '/' && code[i + 1] === '/') { const nl = code.indexOf('\n', i); if (nl < 0) break; i = nl; continue; }
    if (ch === '/' && code[i + 1] === '*') { const end = code.indexOf('*/', i + 2); if (end < 0) break; i = end + 1; continue; }
    if (ch === '{') depth++;
    else if (ch === '}') { depth--; if (depth === 0) return code.slice(open, i + 1); }
  }
  return code.slice(open);
}

function lineAt(code: string, index: number): number {
  let n = 1;
  for (let i = 0; i < index; i++) if (code.charCodeAt(i) === 10) n++;
  return n;
}

/** Local names bound by an import or a `require` of a data module. */
function dataImports(code: string): Set<string> {
  const out = new Set<string>();
  const add = (names: string, mod: string): void => {
    if (!DATA_MODULE_RE.test(mod)) return;
    for (const part of names.replace(/[{}]/g, ',').split(',')) {
      const words = part.trim().split(/\s+/);
      const name = words[words.length - 1];
      if (name && /^[A-Za-z_$][\w$]*$/.test(name)) out.add(name);
    }
  };
  for (const m of code.matchAll(/\bimport\b([^'";]*)['"]([^'"]*)['"]/g)) {
    const head = m[1].trim();
    if (head.endsWith('from')) add(head.slice(0, -4), m[2]);
  }
  for (const m of code.matchAll(/\b(?:const|let|var)\b([^=;]*)=\s*require\s*\(\s*['"]([^'"]*)['"]/g)) add(m[1], m[2]);
  // A client made in the file from one of those (`const client = new PrismaClient()`, `const sb = createClient(…)`).
  for (const m of code.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:await\s+)?(?:new\s+)?([A-Za-z_$][\w$]*)\s*\(/g)) {
    if (out.has(m[2]) || DATA_CLIENT_FACTORIES.has(m[2])) out.add(m[1]);
  }
  return out;
}

/**
 * The first name of the receiver chain that ends at `dot` (`db.note` in
 * `db.note.delete(`, `supabase` in `supabase.from('x').delete(`). Null when the
 * chain starts with a parenthesised expression or a literal.
 */
function receiverRoot(body: string, dot: number): string | null {
  const stop = Math.max(0, dot - 400);
  let i = dot - 1;
  let root: string | null = null;
  while (i >= stop) {
    while (i >= stop && /\s/.test(body[i])) i--;
    if (body[i] === '?') i--;
    const ch = body[i];
    if (ch === ')' || ch === ']') {
      const open = ch === ')' ? '(' : '[';
      let depth = 0;
      for (; i >= stop; i--) {
        if (body[i] === ch) depth++;
        else if (body[i] === open && --depth === 0) break;
      }
      if (i < stop) return null;
      i--;
      while (i >= stop && /\s/.test(body[i])) i--;
      if (!/[\w$]/.test(body[i] ?? '')) return null;
      continue;
    }
    const end = i;
    while (i >= stop && /[\w$]/.test(body[i])) i--;
    if (i === end) return root;
    root = body.slice(i + 1, end + 1);
    let j = i;
    while (j >= stop && /\s/.test(body[j])) j--;
    if (body[j] !== '.') return /^\d/.test(root) ? null : root;
    i = j - 1;
  }
  return root;
}

function isDataRoot(root: string, imported: ReadonlySet<string>): boolean {
  return DATA_ROOT_NAMES.has(root.toLowerCase()) || DATA_ROOT_SUFFIX_RE.test(root) || imported.has(root);
}

/** The handler writes to the data store: a write call on a data receiver, or a `sql` template. */
function writesData(body: string, imported: ReadonlySet<string>): boolean {
  if (SQL_WRITE_RE.test(body)) return true;
  for (const m of body.matchAll(WRITE_CALL_RE)) {
    const root = receiverRoot(body, m.index);
    if (root !== null && isDataRoot(root, imported)) return true;
  }
  return false;
}

/** The handler calls a function whose name says it checks the caller (`requireAdmin()`, `getSessionOrThrow()`). */
function checksCallerByName(body: string): boolean {
  for (const m of body.matchAll(CALL_NAME_RE)) {
    const name = m[1];
    if (!CALLER_CHECK_PREFIX_RE.test(name) && !name.endsWith('OrThrow')) continue;
    const lower = name.toLowerCase();
    if (CALLER_NOUNS.some((n) => lower.includes(n))) return true;
  }
  return false;
}

function handlersOf(code: string): Handler[] {
  const out: Handler[] = [];
  const fnRe = /\bexport\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\s*\(/g;
  for (const m of code.matchAll(fnRe)) {
    const open = code.indexOf('{', code.indexOf(')', m.index + m[0].length));
    if (open < 0) continue;
    out.push({ method: m[1], line: lineAt(code, m.index), body: block(code, open), wrapped: false });
  }
  const constRe = /\bexport\s+const\s+(GET|POST|PUT|PATCH|DELETE)\s*(?::[^=]+)?=\s*/g;
  for (const m of code.matchAll(constRe)) {
    const rest = code.slice(m.index + m[0].length);
    const arrow = /^(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*(?::[^=]+)?=>\s*\{/.exec(rest);
    const fn = /^(?:async\s+)?function\b[^{]*\{/.exec(rest);
    const head = arrow ?? fn;
    if (head) {
      const open = m.index + m[0].length + head[0].length - 1;
      out.push({ method: m[1], line: lineAt(code, m.index), body: block(code, open), wrapped: false });
    } else {
      out.push({ method: m[1], line: lineAt(code, m.index), body: '', wrapped: true });
    }
  }
  return out.sort((a, b) => a.line - b.line);
}

export class NextjsRouteWithoutAuthPass implements AnalysisPass<NextjsRouteWithoutAuthResult> {
  readonly name = 'nextjs-route-without-auth';
  readonly category = 'security' as const;

  run(ctx: PassContext): NextjsRouteWithoutAuthResult {
    const { graph, language, code } = ctx;
    const findings: NextjsRouteWithoutAuthResult['findings'] = [];
    if (language !== 'javascript' && language !== 'typescript') return { findings };
    const file = graph.ir.meta.file;
    if (isTestPath(file)) return { findings };
    const fm = ROUTE_FILE_RE.exec(file.replace(/\\/g, '/'));
    if (!fm) return { findings };
    const segments = fm[1].split('/').filter((s) => s !== '' && !/^\(.*\)$/.test(s));
    if (segments.some((s) => PUBLIC_SEGMENT_RE.test(s))) return { findings };
    if (/\bexport\s*\{[^}]*\bas\s+(?:GET|POST|PUT|PATCH|DELETE)\b/.test(code)) return { findings };
    const route = '/' + segments.join('/');

    const handlers = handlersOf(code);
    if (handlers.length < 2) return { findings };
    const guarded = (h: Handler) => !h.wrapped && SESSION_RE.test(h.body);
    const imported = dataImports(code);

    for (const h of handlers) {
      if (!MUTATING.has(h.method) || h.wrapped || guarded(h)) continue;
      if (!writesData(h.body, imported) || OTHER_CHECK_RE.test(h.body) || checksCallerByName(h.body)) continue;
      const sibling = handlers.find((s) => s !== h && guarded(s));
      if (!sibling) continue;
      findings.push({ line: h.line, route: `${h.method} ${route}`, guardedBy: `${sibling.method} ${route}` });
      ctx.addFinding({
        id: `${this.name}-${file}-${h.line}`,
        pass: this.name,
        category: this.category,
        rule_id: this.name,
        cwe: 'CWE-306',
        severity: 'high',
        level: 'error',
        message:
          `The route handler \`${h.method} ${route}\` changes data with no session check, while ` +
          `\`${sibling.method}\` in the same route file checks one. Anyone can call this handler.`,
        file,
        line: h.line,
        fix:
          `Check the session in \`${h.method}\` as \`${sibling.method}\` does, and answer 401 without one; ` +
          'or protect the path in `middleware.ts`.',
        evidence: { route: `${h.method} ${route}`, guardedSibling: `${sibling.method} ${route}`, language },
      });
    }
    return { findings };
  }
}
