import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const RULE = 'nextjs-route-without-auth';
const FILE = 'app/api/notes/[id]/route.ts';
const hits = (r: Awaited<ReturnType<typeof analyze>>) => (r.findings ?? []).filter((f) => f.rule_id === RULE);
const on = { nextjsRouteWithoutAuth: true };
const run = async (code: string, file = FILE) => hits(await analyze(code, file, 'typescript', on));

const notes = [
  "import { auth } from '@/auth';",
  "import { db } from '@/lib/db';",
  '',
  'export async function GET(req: Request, { params }: { params: { id: string } }) {',
  '  const session = await auth();',
  '  if (!session) return new Response(null, { status: 401 });',
  '  return Response.json(await db.note.findUnique({ where: { id: params.id } }));',
  '}',
  '',
  'export async function DELETE(req: Request, { params }: { params: { id: string } }) {',
  '  await db.note.delete({ where: { id: params.id } });',
  '  return new Response(null, { status: 204 });',
  '}',
  '',
].join('\n');

describe('NextjsRouteWithoutAuthPass (pass 147, CWE-306, opt-in)', () => {
  it('emits nothing when the option is omitted', async () => {
    expect(hits(await analyze(notes, FILE, 'typescript'))).toHaveLength(0);
  });

  it('respects disabledPasses when the option is on', async () => {
    expect(hits(await analyze(notes, FILE, 'typescript', { ...on, disabledPasses: [RULE] }))).toHaveLength(0);
  });

  it('reports a DELETE handler that writes with no session check beside a checked GET', async () => {
    const h = await run(notes);
    expect(h).toHaveLength(1);
    expect(h[0].cwe).toBe('CWE-306');
    expect(h[0].line).toBe(10);
    expect(h[0].evidence).toMatchObject({ route: 'DELETE /api/notes/[id]', guardedSibling: 'GET /api/notes/[id]' });
  });

  it('reads arrow handlers, src/app, route groups and other session calls', async () => {
    const code = [
      "import { getServerSession } from 'next-auth';",
      'export const GET = async (req: Request) => {',
      '  const session = await getServerSession(authOptions);',
      '  if (!session) return new Response(null, { status: 401 });',
      '  return Response.json(await prisma.post.findMany());',
      '};',
      'export const POST = async (req: Request) => {',
      '  const body = await req.json();',
      '  return Response.json(await prisma.post.create({ data: body }));',
      '};',
      '',
    ].join('\n');
    const h = await run(code, 'src/app/(dashboard)/api/posts/route.ts');
    expect(h).toHaveLength(1);
    expect(h[0].evidence).toMatchObject({ route: 'POST /api/posts' });
  });

  it('is quiet when every handler checks the session, or none does', async () => {
    const all = notes.replace('  await db.note.delete', '  const { userId } = await auth();\n  if (!userId) return new Response(null, { status: 401 });\n  await db.note.delete');
    expect(await run(all)).toHaveLength(0);
    const none = notes.replace('  const session = await auth();\n  if (!session) return new Response(null, { status: 401 });\n', '');
    expect(await run(none)).toHaveLength(0);
  });

  it('is quiet for a handler that does not write, or is wrapped, or for re-exported handlers', async () => {
    expect(await run(notes.replace('await db.note.delete({ where: { id: params.id } });', 'revalidatePath("/notes");'))).toHaveLength(0);
    const wrapped = notes.replace(/export async function DELETE[\s\S]*$/, 'export const DELETE = withAuth(async (req: Request) => {\n  await db.note.delete({ where: { id: "1" } });\n});\n');
    expect(await run(wrapped)).toHaveLength(0);
    expect(await run(notes + 'export { handler as PUT };\n')).toHaveLength(0);
  });

  it('is quiet for webhooks, cron calls, sign-up handlers and public paths', async () => {
    const signed = notes.replace('  await db.note.delete', '  const event = stripe.webhooks.constructEvent(await req.text(), sig, secret);\n  await db.note.delete');
    expect(await run(signed)).toHaveLength(0);
    const cron = notes.replace('  await db.note.delete', '  if (req.headers.get("x-cron") !== process.env.CRON_SECRET) return new Response(null, { status: 404 });\n  await db.note.delete');
    expect(await run(cron)).toHaveLength(0);
    const signup = notes.replace('export async function DELETE', 'export async function POST').replace('await db.note.delete({ where: { id: params.id } });', 'const { email, password } = await req.json();\n  await db.user.create({ data: { email, hash: await hash(password) } });');
    expect(await run(signup)).toHaveLength(0);
    expect(await run(notes, 'app/api/webhooks/stripe/route.ts')).toHaveLength(0);
    expect(await run(notes, 'app/api/auth/[...nextauth]/route.ts')).toHaveLength(0);
  });

  it('is quiet outside route files and in tests', async () => {
    expect(await run(notes, 'app/notes/page.tsx')).toHaveLength(0);
    expect(await run(notes, 'lib/notes.ts')).toHaveLength(0);
    expect(await run(notes, 'app/api/notes/[id]/route.test.ts')).toHaveLength(0);
    expect(await run(notes, 'tests/app/api/notes/route.ts')).toHaveLength(0);
  });

  // 800 helpers: with a finding of another pass on each, more than 1,000 findings make the analyzer drop the file (saturated-file).
  it('stays fast on a large route file', async () => {
    const parts = [notes];
    for (let i = 0; i < 800; i++) parts.push(`const helper${i} = (x: number) => { return x + ${i}; };`);
    const code = parts.join('\n');
    const t0 = Date.now();
    const h = await run(code);
    const ms = Date.now() - t0;
    expect(h).toHaveLength(1);
    expect(ms).toBeLessThan(30000);
  });
});
