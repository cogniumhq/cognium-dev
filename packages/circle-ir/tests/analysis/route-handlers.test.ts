/**
 * route-handlers.ts: HTTP handler facts and auth configuration lines for the
 * route audit (RealVuln study fix 1).
 */
import { describe, it, expect } from 'vitest';
import {
  findRouteHandlers, findAuthConfigLines, buildRouteAuditBatches, isRouteSourceFile, isRouteConfigFile,
  MAX_HANDLER_BODY_LINES,
} from '../../src/index.js';

describe('findRouteHandlers', () => {
  it('lists Express routes with their middleware lines', () => {
    const src = [
      "const express = require('express');",
      'const router = express.Router();',
      "router.get('/health', (req, res) => res.send('ok'));",
      '// admin only',
      "router.delete('/users/:id', requireAdmin, async (req, res) => {",
      '  await User.destroy({ where: { id: req.params.id } });',
      '});',
    ].join('\n');
    const f = findRouteHandlers('src/routes\\users.js', src)!;
    expect(f.file).toBe('src/routes/users.js');
    expect(f.handlers.map((h) => h.line)).toEqual([3, 5]);
    expect(f.handlers[1].snippet.split('\n')[0]).toBe('4: // admin only');
    expect(f.handlers[1].snippet).toContain('6:   await User.destroy');
    expect(f.handlers[1].mutating).toBe(true);
    expect(f.header).toContain("1: const express = require('express');");
  });

  it('keeps Blueprint( lines in the header, and stays fast on long whitespace lines', () => {
    const src = [
      "users_bp = Blueprint('users', __name__)",
      "x = make(Blueprint('a'))",
      "@users_bp.get('/u')",
      'def u(): pass',
      ' '.repeat(5000) + 'z',
    ].join('\n');
    const t = Date.now();
    const f = findRouteHandlers('a.py', src)!;
    expect(Date.now() - t).toBeLessThan(500);
    expect(f.header).toContain("1: users_bp = Blueprint('users', __name__)");
    expect(f.header).toContain("2: x = make(Blueprint('a'))");
  });

  it('lists Spring and Nest method handlers but not a class-level mapping', () => {
    const java = [
      '@RestController',
      '@RequestMapping("/api/orders")',
      'public class OrderController {',
      '  @PreAuthorize("hasRole(\'ADMIN\')")',
      '  @GetMapping("/{id}")',
      '  public Order get(@PathVariable Long id) { return repo.findById(id).get(); }',
      '}',
    ].join('\n');
    const j = findRouteHandlers('OrderController.java', java)!;
    expect(j.handlers.map((h) => h.line)).toEqual([5]);
    expect(j.handlers[0].snippet).toContain('4:   @PreAuthorize');
    expect(j.header).toContain('2: @RequestMapping("/api/orders")');
    const nest = "@Controller('t')\nexport class T {\n  @UseGuards(AuthGuard)\n  @Get(':id')\n  get() {}\n}";
    expect(findRouteHandlers('t.controller.ts', nest)!.handlers.map((h) => h.line)).toEqual([4]);
  });

  it('lists Flask, FastAPI, Django and Next.js handlers', () => {
    const py = "@app.route('/a')\ndef a():\n    pass\n\n@router.post('/b')\nasync def b():\n    pass\n\ndef view(request, pk):\n    pass\n";
    expect(findRouteHandlers('app.py', py)!.handlers.map((h) => h.line)).toEqual([1, 5, 9]);
    const next = 'export async function GET(req) {}\nexport const POST = async () => {}\n';
    expect(findRouteHandlers('app/api/x/route.ts', next)!.handlers.map((h) => h.line)).toEqual([1, 2]);
    const action = "'use server'\nexport async function deleteNote(id) {}\n";
    expect(findRouteHandlers('app/actions.ts', action)!.handlers.map((h) => h.line)).toEqual([2]);
    expect(findRouteHandlers('util.ts', 'export function f() {}')).toBeNull();
  });

  it('ends a handler snippet at the end of the handler, within the next handler and the hard cap', () => {
    const body = Array.from({ length: 60 }, (_, i) => `  x${i}();`);
    const src = ["app.get('/a', (req, res) => {", ...body, '});', "app.get('/b', h);"].join('\n');
    const f = findRouteHandlers('a.js', src)!;
    expect(f.handlers[0].snippet.split('\n')).toHaveLength(62);
    expect(f.handlers[0].snippet.split('\n')[61]).toBe('62: });');
    expect(f.handlers[1].line).toBe(63);
    const long = Array.from({ length: 400 }, (_, i) => `  y${i}();`);
    const big = findRouteHandlers('b.js', ["app.get('/c', (req, res) => {", ...long, '});'].join('\n'))!;
    expect(big.handlers[0].snippet.split('\n')).toHaveLength(MAX_HANDLER_BODY_LINES + 1);
  });
});

describe('route audit paths and config', () => {
  it('skips tests, vendored and sample code', () => {
    expect(isRouteSourceFile('src/routes/a.ts')).toBe(true);
    for (const p of ['test/a.ts', 'src/__tests__/a.ts', 'node_modules/x/a.js', 'examples/a.py', 'a/.cognium/x.ts', 'README.md']) {
      expect(isRouteSourceFile(p), p).toBe(false);
    }
    expect(isRouteConfigFile('src/main/webapp/WEB-INF/web.xml')).toBe(true);
    expect(isRouteConfigFile('pom.xml')).toBe(false);
  });

  it('finds project-wide auth configuration lines', () => {
    const src = 'http.authorizeHttpRequests(a -> a.anyRequest().authenticated());\nint x = 1;\napp.use(passport.initialize());';
    expect(findAuthConfigLines('Sec.java', src)).toEqual([
      'Sec.java:1: http.authorizeHttpRequests(a -> a.anyRequest().authenticated());',
      'Sec.java:3: app.use(passport.initialize());',
    ]);
  });
});

describe('buildRouteAuditBatches', () => {
  it('splits per file, puts mutating batches first and caps the count', () => {
    const h = (line: number, mutating: boolean) => ({ line, snippet: `${line}: x`, mutating });
    const files = [
      { file: 'a.js', header: '', handlers: Array.from({ length: 8 }, (_, i) => h(i + 1, false)) },
      { file: 'b.js', header: '', handlers: [h(1, true)] },
    ];
    const all = buildRouteAuditBatches(files);
    expect(all.total).toBe(3);
    expect(all.batches.map((b) => [b.file, b.handlers.length])).toEqual([['b.js', 1], ['a.js', 6], ['a.js', 2]]);
    const capped = buildRouteAuditBatches(files, { maxBatches: 1 });
    expect(capped.total).toBe(3);
    expect(capped.batches.map((b) => b.file)).toEqual(['b.js']);
    const bySize = buildRouteAuditBatches([{ file: 'c.js', header: '', handlers: [h(1, false), h(2, false)] }], { maxChars: 4 });
    expect(bySize.batches).toHaveLength(2);
  });
});
