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
