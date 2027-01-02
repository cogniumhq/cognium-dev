
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const hits = (r: Awaited<ReturnType<typeof analyze>>) =>
  (r.findings ?? []).filter((f) => f.rule_id === 'csharp-action-without-auth');
const on = { csharpActionWithoutAuth: true };

const sibling = [
  'using Microsoft.AspNetCore.Authorization;',
  'using Microsoft.AspNetCore.Mvc;',
  'public class OrdersController : Controller {',
  '  [Authorize]',
  '  [HttpGet]',
  '  public IActionResult Details(int id) { return View(); }',
  '',
  '  [HttpPost]',
  '  public IActionResult Delete(int id) { return Ok(); }',
  '',
  '  [AllowAnonymous]',
  '  public IActionResult Login() { return View(); }',
  '}',
  '',
].join('\n');

describe('CsharpActionWithoutAuthPass (CWE-306, opt-in)', () => {
  it('emits nothing when the option is omitted', async () => {
    const r = await analyze(sibling, 'OrdersController.cs', 'csharp');
    expect(hits(r)).toHaveLength(0);
  });

  it('respects disabledPasses when the option is on', async () => {
    const r = await analyze(sibling, 'OrdersController.cs', 'csharp', {
      csharpActionWithoutAuth: true,
      disabledPasses: ['csharp-action-without-auth'],
    });
    expect(hits(r)).toHaveLength(0);
  });

  it('reports a state-changing action with no [Authorize] next to one with it', async () => {
    const r = await analyze(sibling, 'OrdersController.cs', 'csharp', on);
    expect(hits(r).map((f) => f.line)).toEqual([8]);
    expect(hits(r)[0].cwe).toBe('CWE-306');
  });

  it('reports a same-line attribute and an expression-bodied action', async () => {
    const same = [
      'public class OrdersController : Controller {',
      '  [Authorize] public IActionResult Details(int id) { return View(); }',
      '  [HttpPost] public IActionResult Delete(int id) { return Ok(); }',
      '}',
      '',
    ].join('\n');
    const expr = [
      'public class OrdersController : Controller {',
      '  [Authorize]',
      '  public IActionResult Details(int id) => View();',
      '  [HttpPost]',
      '  public IActionResult Delete(int id) => Ok();',
      '}',
      '',
    ].join('\n');
    expect(hits(await analyze(same, 'A.cs', 'csharp', on))).toHaveLength(1);
    expect(hits(await analyze(expr, 'A.cs', 'csharp', on))).toHaveLength(1);
  });

  it('quiet when the class has [Authorize]', async () => {
    const code = [
      '[Authorize]',
      'public class OrdersController : Controller {',
      '  [HttpPost]',
      '  public IActionResult Delete(int id) { return Ok(); }',
      '}',
      '',
    ].join('\n');
    expect(hits(await analyze(code, 'A.cs', 'csharp', on))).toHaveLength(0);
  });

  it('quiet when every action has [Authorize]', async () => {
    const code = [
      'public class OrdersController : Controller {',
      '  [Authorize]',
      '  [HttpPost]',
      '  public IActionResult Delete(int id) { return Ok(); }',
      '  [Authorize]',
      '  [HttpPost]',
      '  public IActionResult Update(int id) { return Ok(); }',
      '}',
      '',
    ].join('\n');
    expect(hits(await analyze(code, 'A.cs', 'csharp', on))).toHaveLength(0);
  });

  it('quiet for a read-only action and for [AllowAnonymous]', async () => {
    const code = [
      'public class PagesController : Controller {',
      '  [Authorize]',
      '  public IActionResult Dashboard() { return View(); }',
      '  public IActionResult About() { return View(); }',
      '  [AllowAnonymous]',
      '  [HttpPost]',
      '  public IActionResult Login() { return View(); }',
      '}',
      '',
    ].join('\n');
    expect(hits(await analyze(code, 'A.cs', 'csharp', on))).toHaveLength(0);
  });

  it('does not use an [Authorize] action in another class as evidence', async () => {
    const code = [
      'public class AController : Controller {',
      '  [Authorize]',
      '  [HttpPost]',
      '  public IActionResult Delete(int id) { return Ok(); }',
      '}',
      'public class BController : Controller {',
      '  [HttpPost]',
      '  public IActionResult Delete(int id) { return Ok(); }',
      '}',
      '',
    ].join('\n');
    expect(hits(await analyze(code, 'A.cs', 'csharp', on))).toHaveLength(0);
  });

  it('quiet when a public class has [Authorize]', async () => {
    const code = [
      '[Authorize]',
      'public class OrdersController : Controller {',
      '  [Authorize(Roles = "Admin")]',
      '  [HttpGet]',
      '  public IActionResult Details(int id) { return View(); }',
      '  [HttpPost]',
      '  public IActionResult Delete(int id) { return Ok(); }',
      '}',
      '',
    ].join('\n');
    expect(hits(await analyze(code, 'A.cs', 'csharp', on))).toHaveLength(0);
  });

  it('sees [Authorize] in a combined attribute list and beside a route token', async () => {
    const combined = [
      'public class OrdersController : Controller {',
      '  [HttpPost, Authorize]',
      '  public IActionResult Delete(int id) { return Ok(); }',
      '  [HttpPost, Authorize]',
      '  public IActionResult Update(int id) { return Ok(); }',
      '}',
      '',
    ].join('\n');
    expect(hits(await analyze(combined, 'A.cs', 'csharp', on))).toHaveLength(0);
    const route = [
      'public class OrdersController : Controller {',
      '  [Authorize]',
      '  [Route("api/[controller]")]',
      '  [HttpGet]',
      '  public IActionResult Details(int id) { return View(); }',
      '  [HttpPost]',
      '  public IActionResult Delete(int id) { return Ok(); }',
      '}',
      '',
    ].join('\n');
    expect(hits(await analyze(route, 'A.cs', 'csharp', on)).map((f) => f.evidence?.method)).toEqual(['Delete']);
  });

  it('does not use an [Authorize] action in a nested class as evidence', async () => {
    const code = [
      'public class Outer {',
      '  public class A {',
      '    [Authorize]',
      '    [HttpPost]',
      '    public IActionResult Delete(int id) { return Ok(); }',
      '  }',
      '  public class B {',
      '    [HttpPost]',
      '    public IActionResult Delete(int id) { return Ok(); }',
      '  }',
      '}',
      '',
    ].join('\n');
    expect(hits(await analyze(code, 'A.cs', 'csharp', on))).toHaveLength(0);
  });

  it('reports the unguarded action in a CRLF file and skips the constructor', async () => {
    const code = [
      'public class AdminController : Controller {',
      '  public AdminController() { }',
      '  [Authorize]',
      '  [HttpGet]',
      '  public IActionResult Details(int id) { return View(); }',
      '  [HttpPost]',
      '  public IActionResult Delete(int id) { return Ok(); }',
      '}',
      '',
    ].join('\n');
    const lf = hits(await analyze(code, 'AdminController.cs', 'csharp', on));
    const crlf = hits(await analyze(code.replace(/\n/g, '\r\n'), 'AdminController.cs', 'csharp', on));
    expect(lf.map((f) => f.evidence?.method)).toEqual(['Delete']);
    expect(crlf.map((f) => f.evidence?.method)).toEqual(['Delete']);
  });

  it('recognizes multiline/comment-separated, qualified, and custom Authorize attributes', async () => {
    const code = [
      'public class ItemsController : Controller {',
      '  [Microsoft.AspNetCore.Authorization.Authorize]',
      '  // comment between attributes',
      '',
      '  [HttpPost]',
      '  public IActionResult UpdateItem() { return Ok(); }',
      '  [AuthorizeRoles("Admin")]',
      '  [HttpDelete]',
      '  public IActionResult DeleteItem() { return Ok(); }',
      '  [AuthorizeAttribute]',
      '  [HttpPut]',
      '  public IActionResult SaveItem() { return Ok(); }',
      '}',
    ].join('\n');
    const res = await analyze(code, 'ItemsController.cs', 'csharp', { csharpActionWithoutAuth: true });
    expect(res.findings.filter((f) => f.rule_id === 'csharp-action-without-auth')).toEqual([]);
  });

  it('skips HttpGet/NonAction, public auth Async actions, and generated mock stubs', async () => {
    const code = [
      'public class AccountController : Controller {',
      '  [Authorize]',
      '  [HttpPost]',
      '  public IActionResult UpdateProfile() { return Ok(); }',
      '  [HttpGet]',
      '  public IActionResult Edit(int id) { return View(); }',
      '  [NonAction]',
      '  public void DeleteHelper() { }',
      '  [HttpPost]',
      '  public Task<IActionResult> LoginAsync() { return Task.FromResult<IActionResult>(Ok()); }',
      '  [HttpPost]',
      '  public IActionResult ForgotPassword() { return Ok(); }',
      '  [HttpPost]',
      '  public IActionResult CreateStub() { throw new NotImplementedException(); }',
      '  [HttpPost]',
      '  public IActionResult AddPetStub() { var example = new object(); return new ObjectResult(example); }',
      '}',
    ].join('\n');
    const res = await analyze(code, 'AccountController.cs', 'csharp', { csharpActionWithoutAuth: true });
    expect(res.findings.filter((f) => f.rule_id === 'csharp-action-without-auth')).toEqual([]);
  });
});
