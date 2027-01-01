import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const RULE = 'fastify-route-without-auth';
const hits = (r: Awaited<ReturnType<typeof analyze>>) => (r.findings ?? []).filter((f) => f.rule_id === RULE);
const on = { fastifyRouteWithoutAuth: true };
const run = async (code: string, file = 'src/routes/notes.js', lang: 'javascript' | 'typescript' = 'javascript') =>
  hits(await analyze(code, file, lang, on));

const HEAD = [
  "import Fastify from 'fastify';",
  'const fastify = Fastify();',
  '',
];

const notes = [
  ...HEAD,
  "fastify.get('/notes/:id', { preHandler: [fastify.authenticate] }, async (request) => {",
  '  return load(request.params.id);',
  '});',
  '',
  "fastify.delete('/notes/:id', async (request, reply) => {",
  '  await remove(request.params.id);',
  '  reply.code(204).send();',
  '});',
  '',
].join('\n');

describe('FastifyRouteWithoutAuthPass (pass 146, CWE-306, opt-in)', () => {
  it('emits nothing when the option is omitted', async () => {
    expect(hits(await analyze(notes, 'src/routes/notes.js', 'javascript'))).toHaveLength(0);
  });

  it('respects disabledPasses when the option is on', async () => {
    const r = await analyze(notes, 'src/routes/notes.js', 'javascript', { ...on, disabledPasses: [RULE] });
    expect(hits(r)).toHaveLength(0);
  });

  it('reports a DELETE route with no hook beside a guarded route on the same instance', async () => {
    const h = await run(notes);
    expect(h).toHaveLength(1);
    expect(h[0].cwe).toBe('CWE-306');
    expect(h[0].line).toBe(8);
    expect(h[0].evidence).toMatchObject({ route: 'DELETE /notes/:id', guardedSibling: 'GET /notes/:id', receiver: 'fastify' });
  });

  it('reads route() objects and TypeScript plugins, with onRequest and fastify.auth guards', async () => {
    const code = [
      "import type { FastifyInstance } from 'fastify';",
      'export default async function notes(app: FastifyInstance) {',
      "  app.route({ method: 'GET', url: '/notes', onRequest: app.auth([app.verifyJWT]), handler: async () => list() });",
      "  app.route({ method: ['PUT', 'PATCH'], url: '/notes/:id', handler: async (req) => save(req.params.id, req.body) });",
      "  app.post('/notes', { onRequest: [app.verifyJWT] }, async (req) => create(req.body));",
      '}',
      '',
    ].join('\n');
    const h = await run(code, 'src/plugins/notes.ts', 'typescript');
    expect(h).toHaveLength(1);
    expect(h[0].evidence).toMatchObject({ route: 'PUT,PATCH /notes/:id', receiver: 'app' });
  });

  it('is quiet when every route is guarded, or no route is', async () => {
    const all = notes.replace("fastify.delete('/notes/:id', async", "fastify.delete('/notes/:id', { preHandler: fastify.authenticate }, async");
    expect(await run(all)).toHaveLength(0);
    const none = notes.replace('{ preHandler: [fastify.authenticate] }, ', '');
    expect(await run(none)).toHaveLength(0);
  });

  it('does not take a route guarded only by a role check for the guarded sibling', async () => {
    // A role check presumes a caller authenticated elsewhere (an autoload autohooks file, say).
    const role = notes.replace('{ preHandler: [fastify.authenticate] }', '{ preHandler: (request, reply) => request.isAdmin(reply) }');
    expect(await run(role)).toHaveLength(0);
    const checkRole = notes.replace('{ preHandler: [fastify.authenticate] }', "{ preHandler: checkRole('admin') }");
    expect(await run(checkRole)).toHaveLength(0);
    // The role-checked route itself is guarded: beside an authenticated sibling, only the bare route is reported.
    const both = notes.replace("fastify.delete('/notes/:id', async", "fastify.put('/notes/:id', { preHandler: [checkRole('admin')] }, async (request) => save(request.params.id));\nfastify.delete('/notes/:id', async");
    const h = await run(both);
    expect(h).toHaveLength(1);
    expect(h[0].evidence).toMatchObject({ route: 'DELETE /notes/:id' });
  });

  it('is quiet when a hook on the instance may guard every route', async () => {
    const code = notes.replace('const fastify = Fastify();', "const fastify = Fastify();\nfastify.addHook('onRequest', fastify.authenticate);");
    expect(await run(code)).toHaveLength(0);
  });

  it('abstains on an unknown hook, options held in a variable, or a handler written elsewhere', async () => {
    const hook = notes.replace("fastify.delete('/notes/:id', async", "fastify.delete('/notes/:id', { preHandler: [rateLimit] }, async");
    expect(await run(hook)).toHaveLength(0);
    const opts = notes.replace("fastify.delete('/notes/:id', async", "fastify.delete('/notes/:id', routeOpts, async");
    expect(await run(opts)).toHaveLength(0);
    const named = [...HEAD,
      "fastify.get('/notes/:id', { preHandler: [fastify.authenticate] }, async (request) => load(request.params.id));",
      "fastify.delete('/notes/:id', removeNote);",
      ''].join('\n');
    expect(await run(named)).toHaveLength(0);
  });

  it('is quiet when the handler checks the caller, reads a password, or the path is public', async () => {
    const self = notes.replace('await remove(request.params.id);', 'await request.jwtVerify();\n  await remove(request.params.id);');
    expect(await run(self)).toHaveLength(0);
    const signup = notes.replace("fastify.delete('/notes/:id'", "fastify.post('/users'").replace('await remove(request.params.id);', 'await createUser(request.body.email, request.body.password);');
    expect(await run(signup)).toHaveLength(0);
    const hook = notes.replace("fastify.delete('/notes/:id'", "fastify.post('/webhooks/stripe'");
    expect(await run(hook)).toHaveLength(0);
  });

  it('is quiet for GET routes, Express files, test files, and files that do not name fastify', async () => {
    expect(await run(notes.replace("fastify.delete('/notes/:id'", "fastify.get('/notes/:id/raw'"))).toHaveLength(0);
    expect(await run(notes.replace("import Fastify from 'fastify';", "import Fastify from 'fastify';\nimport express from 'express';"))).toHaveLength(0);
    expect(await run(notes, 'test/routes/notes.test.js')).toHaveLength(0);
    const plain = notes.replace("import Fastify from 'fastify';\n", '').replace('Fastify()', 'makeServer()').replace(/fastify/g, 'server');
    expect(await run(plain)).toHaveLength(0);
  });

  it('keeps a file of 400 route pairs within its time budget', async () => {
    const lines = [...HEAD];
    for (let i = 0; i < 400; i++) {
      lines.push(`fastify.get('/n${i}/:id', { preHandler: [fastify.authenticate] }, async (request) => load(request.params.id));`);
      lines.push(`fastify.delete('/n${i}/:id', async (request) => remove(request.params.id));`);
    }
    const t0 = Date.now();
    const h = await run(lines.join('\n'));
    const ms = Date.now() - t0;
    expect(h).toHaveLength(400);
    expect(ms).toBeLessThan(30000);
  });
});
