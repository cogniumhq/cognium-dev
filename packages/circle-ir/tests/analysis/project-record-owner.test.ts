/**
 * `missing-owner-check` (CWE-639): a handler loads a record by an id from the
 * request, and the project ties the same records to the signed-in user elsewhere.
 */
import { beforeAll, describe, it, expect } from 'vitest';
import { analyzeProject, initAnalyzer } from '../../src/analyzer.js';
import { modelName, scanProjectRecordOwner } from '../../src/analysis/project-record-owner.js';

const ROUTES = `const router = require('express').Router()
const { requireLogin } = require('../auth')
const orders = require('../controllers/orders')
router.get('/', requireLogin, orders.list)
router.get('/:id', requireLogin, orders.show)
router.delete('/:id', requireLogin, orders.remove)
module.exports = router
`;
const LIST = `exports.list = async (req, res) => {
  res.json(await Order.find({ user: req.user.id }))
}
`;
const SHOW = `exports.show = async (req, res) => {
  const order = await Order.findById(req.params.id)
  res.json(order)
}
`;

function run(files: Record<string, string>): string[] {
  return scanProjectRecordOwner(Object.entries(files).map(([filePath, code]) => ({ filePath, code, language: filePath.endsWith('.ts') ? 'typescript' : 'javascript' })))
    .map((f) => `${f.file}:${f.line}`);
}
const app = (controller: string, routes = ROUTES, more: Record<string, string> = {}): Record<string, string> =>
  ({ 'src/routes/orders.js': routes, 'src/controllers/orders.js': controller, ...more });

describe('missing-owner-check', () => {
  it('names the model of a receiver', () => {
    for (const r of ['Order', 'db.Orders', 'order_1.default', 'prisma.order', 'this.orderRepository', 'OrderModel']) expect(modelName(r), r).toBe('order');
  });

  it('reports a read by id when the list is limited to the signed-in user', () => {
    expect(run(app(LIST + SHOW))).toEqual(['src/controllers/orders.js:5']);
  });

  it.each([
    ['id taken into a variable', "exports.show = async (req, res) => {\n  const { id } = req.params\n  res.json(await Order.findOne({ _id: id }))\n}\n", 6],
    ['delete', "exports.remove = async (req, res) => {\n  await Order.findByIdAndDelete(req.params.id)\n  res.end()\n}\n", 5],
    ['where clause', "exports.show = wrap(async (req, res) => {\n  res.json(await Order.findOne({ where: { id: req.params.id } }))\n})\n", 5],
    ['function declaration', "async function show (req, res) {\n  res.json(await Order.findByPk(req.params.orderId))\n}\nexports.show = show\n", 5],
  ])('reports a %s', (_n, code, line) => {
    expect(run(app(LIST + code))).toEqual([`src/controllers/orders.js:${line}`]);
  });

  it('takes an owner comparison in another handler as proof', () => {
    const update = 'exports.update = async (req, res) => {\n  const order = await Order.findById(req.params.id)\n  if (order.user.toString() !== req.user.id) return res.status(401).end()\n  res.json(await order.save())\n}\n';
    expect(run(app(update + SHOW))).toEqual(['src/controllers/orders.js:7']);
  });

  it('takes creation for the signed-in user as proof for a delete, not for a read', () => {
    const create = 'exports.create = async (req, res) => {\n  const userId = req.user.id\n  res.json(await Order.create({ text: req.body.text, userId }))\n}\n';
    const remove = 'exports.remove = async (req, res) => {\n  await Order.destroy({ where: { id: req.params.id } })\n  res.end()\n}\n';
    expect(run(app(create + SHOW))).toEqual([]);
    expect(run(app(create + remove))).toEqual(['src/controllers/orders.js:6']);
  });

  it('reads handlers written in the route', () => {
    const routes = "router.get('/', requireLogin, async (req, res) => { res.json(await Order.find({ user: req.user.id })) })\nrouter.get('/:id', requireLogin, async (req, res) => {\n  res.json(await Order.findById(req.params.id))\n})\n";
    expect(run({ 'src/routes/orders.js': routes })).toEqual(['src/routes/orders.js:3']);
  });

  it.each([
    ['owner in the query', 'exports.show = async (req, res) => {\n  res.json(await Order.findOne({ _id: req.params.id, user: req.user.id }))\n}\n'],
    ['owner compared after the read', 'exports.show = async (req, res) => {\n  const order = await Order.findById(req.params.id)\n  if (!order.user.equals(req.user.id)) return res.end()\n  res.json(order)\n}\n'],
    ['signed-in user handed on', 'exports.show = async (req, res) => {\n  const order = await Order.findById(req.params.id)\n  assertMine(order, req.user)\n  res.json(order)\n}\n'],
    ['role check in the handler', 'exports.show = async (req, res) => {\n  if (!isAdmin(req)) return res.end()\n  res.json(await Order.findById(req.params.id))\n}\n'],
    ['id that is not from the request', 'exports.show = async (req, res) => {\n  res.json(await Order.findById(config.defaultOrderId))\n}\n'],
  ])('leaves a read with %s', (_n, code) => {
    expect(run(app(LIST + code))).toEqual([]);
  });

  it.each([
    ['role middleware on the route', ROUTES.replace("'/:id', requireLogin, orders.show", "'/:id', requireLogin, requireRole('support'), orders.show")],
    ['role middleware on the router', ROUTES.replace("router.get('/',", "router.use(adminOnly)\nrouter.get('/',")],
    ['public read', ROUTES.replace("'/:id', requireLogin, orders.show", "'/:id', orders.show")],
    ['handler without a route', ROUTES.replace('orders.show', 'orders.other')],
  ])('leaves a %s', (_n, routes) => {
    expect(run(app(LIST + SHOW, routes))).toEqual([]);
  });

  it('leaves a router mounted behind an admin check', () => {
    const main = "const orders = require('./routes/orders')\napp.use('/orders', requireLogin, adminOnly, orders)\n";
    expect(run(app(LIST + SHOW, ROUTES, { 'src/app.js': main }))).toEqual([]);
  });

  it('leaves a middleware that loads the record, and a route with an owner check of its own', () => {
    const guards = "exports.isOpen = async (req, res, next) => {\n  const order = await Order.findById(req.params.id)\n  if (order.open) next()\n}\nexports.mine = async (req, res, next) => {\n  const order = await Order.findById(req.params.id)\n  if (order.user == req.user.id) next()\n}\n";
    const routes = ROUTES.replace("'/:id', requireLogin, orders.show", "'/:id', requireLogin, guards.isOpen, guards.mine, orders.show");
    expect(run(app(LIST + SHOW, routes, { 'src/guards.js': guards }))).toEqual([]);
  });

  it.each(['[order-id]', '[id]', 'c++', '(orders', 'a|b', 'order$'])('reads a route file named %s', (name) => {
    const files = { [`src/routes/${name}.js`]: ROUTES, 'src/controllers/orders.js': LIST + SHOW };
    expect(run(files)).toEqual(['src/controllers/orders.js:5']);
    const main = `const r = require('./routes/${name}')\napp.use('/orders', adminOnly, r)\n`;
    expect(run({ ...files, 'src/app.js': main })).toEqual([]);
  });

  const MINE = 'async (req, res, next) => {\n  const order = await Order.findById(req.params.id)\n  if (String(order.user) !== req.user.id) return res.status(404).end()\n  next()\n}\n';
  it.each([
    ['router.param with the check inline', "router.param('id', async (req, res, next, id) => {\n  const o = await Order.findById(id)\n  if (String(o.user) !== req.user.id) return res.status(404).end()\n  next()\n})\n"],
    ['router.param with a named check', "router.param('id', ensureMine)\n"],
    ['router.use with a named check', "router.use('/:id', requireLogin, ensureMine)\n"],
    ['router.use with the check inline', `router.use('/:id', ${MINE})\n`],
  ])('leaves a route guarded by %s', (_n, line) => {
    const routes = ROUTES.replace("router.get('/',", `${line}router.get('/',`);
    expect(run(app(LIST + SHOW, routes, { 'src/mine.js': `exports.ensureMine = ${MINE}` }))).toEqual([]);
  });

  it('reports a route whose router.param is for another parameter, or only loads the record', () => {
    for (const line of ["router.param('other', ensureMine)\n", "router.param('id', (req, res, next, id) => { log(id); next() })\n"]) {
      const routes = ROUTES.replace("router.get('/',", `${line}router.get('/',`);
      expect(run(app(LIST + SHOW, routes, { 'src/mine.js': `exports.ensureMine = ${MINE}` })), line).toEqual(['src/controllers/orders.js:5']);
    }
  });

  it.each([
    ['the user from a helper', 'exports.show = async (req, res) => {\n  const uid = await getUserId(req)\n  const order = await Order.findById(req.params.id)\n  if (!order.belongsTo(uid)) return res.end()\n  res.json(order)\n}\n'],
    ['the user in a filter built before', 'exports.show = async (req, res) => {\n  const { user } = req\n  const where = { _id: req.params.id, user }\n  res.json(await Order.findOne(where))\n}\n'],
    ['a destructured request', 'exports.show = async ({ user, params }, res) => {\n  const order = await Order.findById(params.id)\n  check(order, user)\n  res.json(order)\n}\n'],
    ['a secret from the request in the query', 'exports.show = async (req, res) => {\n  res.json(await Order.findOne({ _id: req.params.id, shareToken: req.query.key }))\n}\n'],
  ])('leaves a handler with %s', (_n, code) => {
    expect(run(app(LIST + code))).toEqual([]);
  });

  it('leaves a webhook that verifies a signature', () => {
    const routes = "router.post('/:id/paid', verifySignature, orders.paid)\n";
    const paid = 'exports.paid = async (req, res) => {\n  await Order.updateOne({ _id: req.params.id }, { paid: true })\n  res.end()\n}\n';
    expect(run(app(LIST + paid, routes))).toEqual([]);
    expect(run(app(LIST + paid, routes.replace('verifySignature', 'requireLogin')))).toEqual(['src/controllers/orders.js:5']);
  });

  it.each([
    ['a namespace', "const posts = require('../controllers/posts')\nrouter.get('/:id', posts.show)\n"],
    ['a named import', "import { show } from '../controllers/posts'\nrouter.get('/:id', show)\n"],
  ])('is not silenced by a public route to a handler of the same name through %s', (_n, routes) => {
    const posts = SHOW.replaceAll('Order', 'Post');
    expect(run(app(LIST + SHOW, ROUTES, { 'src/routes/posts.js': routes, 'src/controllers/posts.js': posts }))).toEqual(['src/controllers/orders.js:5']);
  });

  it('leaves a handler whose name several files have when no route clearly means it', () => {
    const files = {
      'src/routes/posts.js': "const posts = require('../controllers')\nrouter.get('/:id', requireLogin, posts.v1.show)\n",
      'src/controllers/posts.js': SHOW.replaceAll('Order', 'Post'),
      'src/lib/orders.js': LIST + SHOW,
    };
    expect(run(files)).toEqual([]);
  });

  it('stays fast when all controllers share a handler name', () => {
    const files: Record<string, string> = {};
    for (let i = 0; i < 400; i++) {
      files[`src/controllers/c${i}.js`] = (LIST + SHOW).replaceAll('Order', `Thing${i}x`);
      files[`src/routes/r${i}.js`] = ROUTES.replace('controllers/orders', `controllers/c${i}`);
    }
    const start = Date.now();
    expect(run(files)).toHaveLength(400);
    expect(Date.now() - start).toBeLessThan(5000);
  });

  it('leaves records the project lists for everyone, or never ties to a user', () => {
    expect(run(app(`${LIST}exports.all = async (req, res) => { res.json(await Order.find()) }\n${SHOW}`))).toEqual([]);
    expect(run(app(SHOW))).toEqual([]);
  });

  it('leaves test files', () => {
    expect(run({ 'test/orders.test.js': LIST + SHOW + ROUTES })).toEqual([]);
  });
});

describe('missing-owner-check in analyzeProject', () => {
  beforeAll(async () => { await initAnalyzer(); });
  const files = Object.entries(app(LIST + SHOW)).map(([filePath, code]) => ({ filePath, code, language: 'javascript' as const }));
  const hits = async (options: Parameters<typeof analyzeProject>[1]): Promise<number> =>
    ((await analyzeProject(files, options)).resource_findings ?? []).filter((f) => f.rule_id === 'missing-owner-check').length;

  it('is off by default, on with includeSpeculative, and can be disabled there', async () => {
    expect(await hits({})).toBe(0);
    expect(await hits({ includeSpeculative: true })).toBe(1);
    expect(await hits({ includeSpeculative: true, disabledPasses: ['record-owner'] })).toBe(0);
  });
});
