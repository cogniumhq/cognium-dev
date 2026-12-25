/**
 * route-handlers.ts: handler shapes the route listing used to miss (#1671).
 *
 * Each case is a small source file with one or more lines marked `HIT`. A case
 * passes when the file is a route source file and, for every `HIT` line, some
 * listed handler's snippet spans it (first to last numbered line).
 */
import { describe, it, expect } from 'vitest';
import { findRouteHandlers, isRouteSourceFile } from '../../src/index.js';

/** Every `HIT` line of `src` that no listed handler snippet spans, as `path:line`. */
function uncovered(path: string, src: string): string[] {
  const hits = src.split('\n').flatMap((l, i) => (l.includes('HIT') ? [i + 1] : []));
  expect(hits.length, 'case has a HIT line').toBeGreaterThan(0);
  if (!isRouteSourceFile(path)) return hits.map((h) => `${path}:${h} (not a route source file)`);
  const facts = findRouteHandlers(path, src);
  const spans = (facts?.handlers ?? []).map((h) => {
    const nums = h.snippet.split('\n').map((l) => Number.parseInt(l, 10)).filter(Number.isFinite);
    return [Math.min(...nums), Math.max(...nums)] as const;
  });
  return hits.filter((v) => !spans.some(([a, b]) => a <= v && v <= b)).map((v) => `${path}:${v}`);
}

const lines = (...ls: string[]): string => ls.join('\n');

describe('route handler listing (#1671)', () => {
  it('control: Express router.get and Spring @GetMapping in an ordinary package', () => {
    expect(uncovered('routes/invoices.js', lines(
      "const router = require('express').Router();",
      "router.get('/invoices/:id', async (req, res) => {",
      '  res.json(await Invoice.findByPk(req.params.id)); // HIT',
      '});',
    ))).toEqual([]);
    expect(uncovered('src/main/java/com/shop/web/InvoiceController.java', lines(
      'package com.shop.web;',
      '@RestController',
      'public class InvoiceController {',
      '    @GetMapping("/invoices/{id}")',
      '    public Invoice one(@PathVariable Long id) {',
      '        return invoices.findById(id).orElseThrow(); // HIT',
      '    }',
      '}',
    ))).toEqual([]);
  });

  const springGet = (pkg: string, cls: string): string => lines(
    `package ${pkg};`,
    '',
    '@RestController',
    `public class ${cls} {`,
    '    @PostMapping("/items")',
    '    public String create(@RequestBody Item item) {',
    '        items.save(item); // HIT',
    '        return "ok";',
    '    }',
    '}',
  );

  it('A1: a Java package segment named samples is not a skipped directory', () => {
    const p = 'services/payments/src/main/java/io/samples/payments/PaymentController.java';
    expect(uncovered(p, springGet('io.samples.payments', 'PaymentController'))).toEqual([]);
  });

  it('A2: a demo module and a demo package segment are not skipped', () => {
    const p = 'platform/billing-demo/src/main/java/com/corp/modules/demo/cart/CartController.java';
    expect(uncovered(p, springGet('com.corp.modules.demo.cart', 'CartController'))).toEqual([]);
  });

  it('A3: the default org/example package is not skipped', () => {
    const p = 'src/main/java/org/example/api/TicketController.java';
    expect(uncovered(p, springGet('org.example.api', 'TicketController'))).toEqual([]);
  });

  it('A: directories above the source root and role directories are still skipped', () => {
    for (const p of [
      'samples/petstore/src/main/java/com/x/PetController.java',
      'demo/src/main/java/com/x/PetController.java',
      'src/test/java/com/x/PetControllerTest.java',
      'src/main/java/com/x/test/Fixtures.java',
      'build/generated/src/main/java/com/x/Gen.java',
      'src/examples/server.ts',
      'examples/app.py',
    ]) {
      expect(isRouteSourceFile(p), p).toBe(false);
    }
  });

  it('B1: a JSP scriptlet that reads the request is a handler', () => {
    expect(uncovered('web/account/profile.jsp', lines(
      '<%@ page import="com.shop.Accounts" %>',
      '<html><body>',
      '<h1>Profile</h1>',
      '<%',
      '    String uid = request.getParameter("uid");',
      '    Account acct = Accounts.load(Integer.parseInt(uid)); // HIT',
      '%>',
      '<p>Name: <%= acct.getName() %></p>',
      '</body></html>',
    ))).toEqual([]);
    expect(findRouteHandlers('web/about.jsp', '<html><body><p>static</p></body></html>')).toBeNull();
  });

  it('B2: Groovy service scripts reading parameters and Grails controller actions are handlers', () => {
    expect(uncovered('modules/billing/src/main/groovy/com/corp/billing/InvoiceServices.groovy', lines(
      'package com.corp.billing',
      '',
      'Map cancelInvoice() {',
      '    def inv = from("Invoice").where("invoiceId", parameters.invoiceId).queryOne() // HIT',
      '    inv.statusId = "CANCELLED"',
      '    return success()',
      '}',
      '',
      'String formatAmount(BigDecimal x) {',
      '    return x.toPlainString()',
      '}',
    ))).toEqual([]);
    const util = findRouteHandlers('scripts/Util.groovy', 'String formatAmount(BigDecimal x) {\n    return x.toPlainString()\n}');
    expect(util).toBeNull();
    // A Jenkins shared-library step reads `params`, not OFBiz `parameters`: not a handler.
    expect(findRouteHandlers('scripts/deployApp.groovy', 'def call(Map params) {\n    sh "deploy ${params.env}"\n}')).toBeNull();
    expect(isRouteSourceFile('vars/deployApp.groovy')).toBe(false);
    expect(isRouteSourceFile('ci/shared/vars/notify.groovy')).toBe(false);
    expect(uncovered('grails-app/controllers/shop/ProductController.groovy', lines(
      'package shop',
      'class ProductController {',
      '    def delete(Long id) {',
      '        Product.get(id).delete() // HIT',
      '        redirect action: "index"',
      '    }',
      '}',
    ))).toEqual([]);
  });

  it('C1: a long handler is shown to its end, not cut 40 lines after the annotation', () => {
    const steps = Array.from({ length: 70 }, (_, i) => `        audit.record(${i}, accountId);`);
    expect(uncovered('src/main/java/com/bank/api/AccountsResource.java', lines(
      'package com.bank.api;',
      '@Path("/accounts")',
      'public class AccountsResource {',
      '    @PUT',
      '    @Path("{accountId}/close")',
      '    public String close(@PathParam("accountId") final Long accountId) {',
      ...steps,
      '        return closer.close(accountId); // HIT',
      '    }',
      '}',
    ))).toEqual([]);
  });

  it('D1: a controller with only a class-level mapping lists that mapping', () => {
    expect(uncovered('src/main/java/com/shop/promo/CouponController.java', lines(
      'package com.shop.promo;',
      '',
      '@RestController',
      '@RequestMapping("/coupons") // HIT',
      'public class CouponController extends BaseCrudController<Coupon, Long> {',
      '}',
    ))).toEqual([]);
  });

  it('E1: verbs chained after router.route(path) are handlers', () => {
    const src = lines(
      "const tickets = require('../controllers/tickets');",
      'module.exports = function (router) {',
      "  router.route('/v2/tickets/:id')",
      '    .get(tickets.show) // HIT',
      '    .put(tickets.update); // HIT',
      "  router.route('/v2/tags').get(tags.list); // HIT",
      '};',
    );
    expect(uncovered('routes/tickets.js', src)).toEqual([]);
    const f = findRouteHandlers('routes/tickets.js', src)!;
    expect(f.handlers.find((h) => h.line === 5)!.snippet.split('\n')[0]).toBe("3:   router.route('/v2/tickets/:id')");
  });

  it('F1: a Next.js verb exported as an alias shows the function it names', () => {
    expect(uncovered('app/api/teams/[teamId]/members/route.ts', lines(
      'import { NextResponse } from "next/server";',
      '',
      'async function removeMember(req: Request, { params }: { params: { teamId: string } }) {',
      '  await db.member.deleteMany({ where: { teamId: params.teamId } }); // HIT',
      '  return NextResponse.json({ ok: true });',
      '}',
      '',
      'export const DELETE = removeMember;',
    ))).toEqual([]);
    expect(uncovered('app/api/auth/[...nextauth]/route.ts', lines(
      'const handler = NextAuth({ providers: [] }); // HIT',
      'export { handler as GET, handler as POST };',
    ))).toEqual([]);
  });

  it('G1: an exported (req, res) handler in its own module is listed', () => {
    expect(uncovered('controllers/profile.js', lines(
      "const { Profile } = require('../models');",
      '',
      'exports.updateProfile = async (req, res) => {',
      '  await Profile.update({ bio: req.body.bio }, { where: { id: req.body.profileId } }); // HIT',
      '  res.sendStatus(204);',
      '};',
      '',
      'module.exports.showProfile = function showProfile(req, res, next) {',
      '  res.json(req.profile); // HIT',
      '};',
    ))).toEqual([]);
    expect(findRouteHandlers('lib/math.ts', 'export function add(a: number, b: number) { return a + b; }')).toBeNull();
  });

  it('G2: a handler returned by an exported factory is listed', () => {
    expect(uncovered('routes/wallet.ts', lines(
      "import { type Request, type Response } from 'express'",
      '',
      'export function getWallet () {',
      '  return async (req: Request, res: Response) => {',
      '    const wallet = await Wallet.findOne({ where: { owner: req.params.owner } }) // HIT',
      '    res.json(wallet)',
      '  }',
      '}',
    ))).toEqual([]);
  });

  it('I1: public controller methods taking servlet / model parameters without a mapping are listed', () => {
    const src = lines(
      'package com.store.web.account;',
      '',
      'public class BaseOrderHistoryController extends AbstractAccountController {',
      '',
      '    public String viewOrder(HttpServletRequest request, Model model, Long orderId) {',
      '        model.addAttribute("order", orders.find(orderId)); // HIT',
      '        return "account/order";',
      '    }',
      '',
      '    public String label(Long orderId) {',
      '        return "Order " + orderId;',
      '    }',
      '}',
    );
    const p = 'core/web/account/BaseOrderHistoryController.java';
    expect(uncovered(p, src)).toEqual([]);
    expect(findRouteHandlers(p, src)!.handlers.map((h) => h.line)).toEqual([5]);
    // A plain service class with the same method is not a controller.
    expect(findRouteHandlers('core/OrderService.java', src.replace('BaseOrderHistoryController', 'OrderService'))).toBeNull();
  });

  it('I1: @ExceptionHandler / @InitBinder / @ModelAttribute methods are not listed', () => {
    const src = lines(
      'package com.store.web;',
      '@Controller',
      'public class CheckoutController {',
      '    @ExceptionHandler(IllegalStateException.class)',
      '    public String onError(HttpServletRequest request, Model model) {',
      '        return "error";',
      '    }',
      '    @InitBinder',
      '    public void bind(WebDataBinder binder, HttpServletRequest request) {',
      '    }',
      '    @ModelAttribute("cart")',
      '    public Cart cart(HttpSession session) {',
      '        return carts.of(session);',
      '    }',
      '}',
    );
    expect(findRouteHandlers('src/main/java/com/store/web/CheckoutController.java', src)).toBeNull();
  });

  it('a multi-line annotation above a mapped method keeps one handler with mapping and body', () => {
    const src = lines(
      'package com.acme.users;',
      '@RestController',
      'public class UserController {',
      '    @GetMapping("/users/{id}")',
      '    @PreAuthorize("isAuthenticated()")',
      '    @ApiOperation(value = "Fetch a user",',
      '        notes = "by id")',
      '    public User get(@PathVariable Long id, HttpServletRequest request) {',
      '        return users.findById(id).orElseThrow();',
      '    }',
      '}',
    );
    const f = findRouteHandlers('src/main/java/com/acme/users/UserController.java', src)!;
    expect(f.handlers.map((h) => h.line)).toEqual([4]);
    expect(f.handlers[0].snippet).toContain('4:     @GetMapping("/users/{id}")');
    expect(f.handlers[0].snippet).toContain('9:         return users.findById(id).orElseThrow();');
  });

  it('a method closing brace ends the decoration walk (Java, NestJS)', () => {
    const java = lines(
      'package com.acme.web;',
      '@Controller',
      'public class PageController {',
      '    @GetMapping("/a")',
      '    public String a(HttpServletRequest r) {',
      '        return "a";',
      '    }',
      '    public String b(HttpServletRequest r) {',
      '        return "b";',
      '    }',
      '    @Override',
      '    public String c(Model m) {',
      '        return "c";',
      '    }',
      '    /**',
      '     * Steps: 1) read the id',
      '     */',
      '    @GetMapping("/d")',
      '    public String d(@PathVariable Long id) {',
      '        return "d";',
      '    }',
      '}',
    );
    const f = findRouteHandlers('src/main/java/com/acme/web/PageController.java', java)!;
    expect(f.handlers.map((h) => h.line)).toEqual([4, 8, 12, 18]);
    expect(f.handlers[1].snippet.split('\n')[0]).toBe('8:     public String b(HttpServletRequest r) {');
    expect(f.handlers[2].snippet.split('\n')[0]).toBe('11:     @Override');
    expect(f.handlers[3].snippet.split('\n')[0]).toBe('15:     /**');
    const nest = lines(
      "@Controller('notes')",
      'export class NotesController {',
      '  @Get()',
      '  findAll() {',
      '    return this.notes.all();',
      '  }',
      "  @Get(':id')",
      '  findOne(@Param() p) {',
      '    return this.notes.one(p.id);',
      '  }',
      '}',
    );
    const n = findRouteHandlers('src/notes.controller.ts', nest)!;
    expect(n.handlers.map((h) => h.line)).toEqual([3, 7]);
    expect(n.handlers[1].snippet.split('\n')[0]).toBe("7:   @Get(':id')");
  });

  it('a multi-line route decorator above a Flask view keeps one handler with decorator and body', () => {
    const src = lines(
      'from flask import request',
      '',
      "@app.route('/notes',",
      "           methods=['POST'])",
      '@login_required',
      'def create_note():',
      "    db.add(Note(text=request.form['text']))",
      "    return 'ok'",
    );
    const f = findRouteHandlers('app/notes.py', src)!;
    expect(f.handlers.map((h) => h.line)).toEqual([3]);
    expect(f.handlers[0].snippet).toContain("3: @app.route('/notes',");
    expect(f.handlers[0].snippet).toContain("7:     db.add(Note(text=request.form['text']))");
  });

  it('J1: an async view taking request is listed', () => {
    expect(uncovered('notes/views.py', lines(
      'from aiohttp import web',
      '',
      'async def show_note(request: web.Request):',
      "    note = await request.app['db'].note(request.match_info['id'])  # HIT",
      '    return web.json_response(note)',
    ))).toEqual([]);
  });

  it('K1: verb methods of a Tornado RequestHandler are listed', () => {
    const src = lines(
      'import tornado.web',
      '',
      'class ProfileHandler(tornado.web.RequestHandler):',
      '    def post(self):',
      '        uid = self.get_argument("uid")',
      '        self.write(store.profile(uid))  # HIT',
      '',
      'class Formatter(object):',
      '    def get(self):',
      '        return "x"',
    );
    expect(uncovered('app/handlers.py', src)).toEqual([]);
    expect(findRouteHandlers('app/handlers.py', src)!.handlers.map((h) => h.line)).toEqual([4]);
  });

  it('L1: graphene mutate and resolve_* methods are listed', () => {
    expect(uncovered('api/schema.py', lines(
      'import graphene',
      '',
      'class DeleteNote(graphene.Mutation):',
      '    class Arguments:',
      '        note_id = graphene.Int()',
      '',
      '    ok = graphene.Boolean()',
      '',
      '    def mutate(self, info, note_id):',
      '        Note.query.filter_by(id=note_id).delete()  # HIT',
      '        return DeleteNote(ok=True)',
      '',
      'class Query(graphene.ObjectType):',
      '    note = graphene.Field(NoteType, note_id=graphene.Int())',
      '',
      '    def resolve_note(self, info, note_id):',
      '        return Note.query.get(note_id)  # HIT',
    ))).toEqual([]);
  });

  it('M1: Spring WebFlux handler methods taking ServerRequest are listed', () => {
    expect(uncovered('src/main/java/com/billing/endpoint/InvoiceEndpoint.java', lines(
      'package com.billing.endpoint;',
      '',
      'public class InvoiceEndpoint {',
      '    public RouterFunction<ServerResponse> routes() {',
      '        return RouterFunctions.route().GET("/invoices/{id}", this::fetchInvoice).build();',
      '    }',
      '',
      '    Mono<ServerResponse> fetchInvoice(ServerRequest req) {',
      '        String id = req.pathVariable("id");',
      '        return invoices.byId(id).flatMap(i -> ServerResponse.ok().bodyValue(i)); // HIT',
      '    }',
      '}',
    ))).toEqual([]);
  });

  it('N1: undecorated Flask / Connexion views reading request are listed', () => {
    const src = lines(
      'from flask import jsonify, request',
      '',
      '',
      'def change_email(user_id):',
      '    body = request.get_json()',
      '    account = Account.query.get(user_id)  # HIT',
      "    account.email = body['email']",
      '    return jsonify(ok=True)',
      '',
      '',
      'def _normalize(value):',
      '    return value.strip().lower()',
    );
    expect(uncovered('api_views/accounts.py', src)).toEqual([]);
    expect(findRouteHandlers('api_views/accounts.py', src)!.handlers.map((h) => h.line)).toEqual([4]);
    // Decorator definitions, private helpers and helpers called in the module are not views.
    const helpers = lines(
      'from functools import wraps',
      'from flask import request, abort',
      '',
      'def login_required(f):',
      '    @wraps(f)',
      '    def wrapper(*args, **kwargs):',
      "        if not request.headers.get('Authorization'):",
      '            abort(401)',
      '        return f(*args, **kwargs)',
      '    return wrapper',
      '',
      'def require_token(handler):',
      '    def check(*a):',
      "        token = request.args.get('t')",
      '        return handler(*a)',
      '    return check',
      '',
      'def _payload():',
      '    return request.get_json()',
      '',
      'def read_page():',
      "    return int(request.args.get('page', 1))",
      '',
      "@app.route('/notes')",
      'def list_notes():',
      '    page = read_page()',
      '    return jsonify(notes(page))',
    );
    // Only the decorated route is listed: read_page() is a helper the module calls.
    expect(findRouteHandlers('api_views/helpers.py', helpers)!.handlers.map((h) => h.line)).toEqual([24]);
    // A Connexion module (no route decorators): a view that calls another view keeps both listed.
    const connexion = lines(
      'from flask import request',
      '',
      'def get_note(note_id):',
      "    fmt = request.args.get('fmt')",
      '    return render(Note.query.get(note_id), fmt)',
      '',
      'def update_note(note_id):',
      "    Note.query.get(note_id).text = request.get_json()['text']",
      '    return get_note(note_id)',
    );
    expect(findRouteHandlers('api_views/notes.py', connexion)!.handlers.map((h) => h.line)).toEqual([3, 7]);
    // A function named only in a docstring or a comment is not a called helper.
    const mixed = lines(
      'from flask import request',
      '',
      "@app.route('/health')",
      'def health():',
      '    """Liveness. See also delete_note() below."""',
      "    return 'ok'",
      '',
      '# delete_note() is wired by add_url_rule',
      'def delete_note(note_id):',
      '    """',
      '    Removes a note; compare delete_note() in the admin module.',
      '    """',
      "    Note.query.filter_by(id=note_id, owner=request.args['u']).delete()",
      "    return '', 204",
    );
    expect(findRouteHandlers('app/notes.py', mixed)!.handlers.map((h) => h.line)).toEqual([3, 9]);
    // Without a flask / connexion request import, an undecorated function is not a view.
    expect(findRouteHandlers('lib/a.py', src.replace('from flask import jsonify, request', 'import json'))).toBeNull();
  });

  it('stays fast on large generated files', () => {
    const n = 19_000;
    const cases: Array<[string, string]> = [
      ['app/api/a/route.ts', Array.from({ length: n }, (_, i) => `export const GET = h${i};`).join('\n')],
      ['app/api/b/route.ts', Array.from({ length: n }, (_, i) => `export { h${i} as GET };`).join('\n')],
      ['app/api/c/route.ts', `async function h(req) {\n${Array.from({ length: n }, () => 'export const GET = h;').join('\n')}`],
      ['blank.js', `${'\n'.repeat(n)}module.exports.x = function (req, res) {}`],
      ['blank.py', `from flask import request\n${'\n'.repeat(n)}def v():\n    return request.json`],
      ['min.js', `app.get('/x', (req, res) => { ${'/* '.repeat(100_000)} });`],
      ['handlers.py', `class H(tornado.web.RequestHandler):\n${Array.from({ length: 9000 }, () => '    def get(self):\n        pass').join('\n')}`],
    ];
    for (const [file, src] of cases) {
      const t = Date.now();
      findRouteHandlers(file, src);
      expect(Date.now() - t, file).toBeLessThan(2000);
    }
  });
});
