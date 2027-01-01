import { describe, it, expect, beforeAll } from 'vitest';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { initAnalyzer, analyze } from '../../../src/analyzer.js';

const here = dirname(fileURLToPath(import.meta.url));
const fixture = (rel: string) => readFileSync(join(here, '../../fixtures', rel), 'utf8');

type Result = Awaited<ReturnType<typeof analyze>>;
const hits = (r: Result) => (r.findings ?? []).filter((f) => f.rule_id === 'express-route-without-auth');
const missingAuth = (r: Result) => (r.findings ?? []).filter((f) => f.rule_id === 'missing-auth-middleware');
const flagLines = (code: string) =>
  code.split('\n').map((l, i) => (l.includes('// FLAG') ? i + 1 : 0)).filter((n) => n > 0);
const on = { expressRouteWithoutAuth: true };

describe('ExpressRouteWithoutAuthPass (CWE-306, opt-in)', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  const vulnerable = `
import express from 'express';
const router = express.Router();
router.get('/notes/:id', requireAuth, showNote);
router.get('/notes/:id/history', historyNote); // FLAG
router.post('/notes', createNote); // FLAG
router.put('/notes/:id', validate, updateNote); // FLAG
router.delete('/notes/:id', removeNote);
export default router;
`;

  describe('opt-in gating (off by default)', () => {
    it('emits nothing when expressRouteWithoutAuth is omitted', async () => {
      const r = await analyze(vulnerable, 'notes.js', 'javascript');
      expect(hits(r)).toHaveLength(0);
    });

    it('emits nothing when expressRouteWithoutAuth is false', async () => {
      const r = await analyze(vulnerable, 'notes.js', 'javascript', { expressRouteWithoutAuth: false });
      expect(hits(r)).toHaveLength(0);
    });

    it('respects disabledPasses even when expressRouteWithoutAuth is true', async () => {
      const r = await analyze(vulnerable, 'notes.js', 'javascript', {
        expressRouteWithoutAuth: true,
        disabledPasses: ['express-route-without-auth'],
      });
      expect(hits(r)).toHaveLength(0);
    });

    it('leaves the default findings unchanged', async () => {
      const off = await analyze(vulnerable, 'notes.js', 'javascript');
      const onRun = await analyze(vulnerable, 'notes.js', 'javascript', on);
      const strip = (r: Result) => (r.findings ?? []).filter((f) => f.rule_id !== 'express-route-without-auth');
      expect(strip(onRun)).toEqual(strip(off));
      expect(hits(onRun).length).toBeGreaterThan(0);
    });
  });

  describe('positive shapes', () => {
    it('reports exactly the FLAG lines: unguarded GET, POST without :param, PUT with only validate', async () => {
      const r = await analyze(vulnerable, 'notes.js', 'javascript', on);
      const lines = hits(r).map((f) => f.line).sort((a, b) => a - b);
      expect(lines).toEqual(flagLines(vulnerable));
      for (const f of hits(r)) {
        expect(f.cwe).toBe('CWE-306');
        expect(f.severity).toBe('medium');
      }
    });

    it('works in TypeScript', async () => {
      const code = `
import { Router } from 'express';
const r: Router = Router();
r.get('/orders/:id', requireAuth, (req, res) => { res.json({}); });
r.post('/orders', (req, res) => { res.json(req.body); }); // FLAG
`;
      const res = await analyze(code, 'orders.ts', 'typescript', on);
      expect(hits(res).map((f) => f.line)).toEqual(flagLines(code));
    });

    it('accepts a middleware array as the guard of the sibling', async () => {
      const code = `
router.get('/items/:id', [requireAuth, loadItem], showItem);
router.delete('/items', clearItems); // FLAG
`;
      const r = await analyze(code, 'items.js', 'javascript', on);
      expect(hits(r).map((f) => f.line)).toEqual(flagLines(code));
    });
  });

  describe('abstains', () => {
    it('quiet when every route is guarded', async () => {
      const code = fixture('missing-auth-middleware-express/fixed.js');
      const r = await analyze(code, 'fixed.js', 'javascript', on);
      expect(hits(r)).toHaveLength(0);
    });

    it('quiet when no route on the router has an authentication middleware', async () => {
      const code = `
router.get('/notes/:id', showNote);
router.delete('/notes/:id', removeNote);
`;
      const r = await analyze(code, 'notes.js', 'javascript', on);
      expect(hits(r)).toHaveLength(0);
    });

    it('quiet when the guarded route is on another router', async () => {
      const code = `
admin.get('/admin/:id', requireAuth, showAdmin);
publicApi.get('/notes/:id', showNote);
`;
      const r = await analyze(code, 'app.js', 'javascript', on);
      expect(hits(r)).toHaveLength(0);
    });

    it('quiet for a file with a router-level auth guard', async () => {
      const code = fixture('missing-auth-middleware/router-level.ts');
      const r = await analyze(code, 'router-level.ts', 'typescript', on);
      expect(hits(r)).toHaveLength(0);
    });

    it('quiet when the handler checks the caller itself', async () => {
      const code = `
router.get('/notes/:id', requireAuth, showNote);
router.get('/notes', (req, res) => {
  if (!req.session || !req.session.user) return res.sendStatus(401);
  res.json(listNotes());
});
`;
      const r = await analyze(code, 'notes.js', 'javascript', on);
      expect(hits(r)).toHaveLength(0);
    });

    it('quiet when a named handler declared in the file checks the caller itself', async () => {
      const code = `
router.get('/notes/:id', requireAuth, showNote);
router.get('/notes', listNotes);

function listNotes(req, res) {
  if (!req.user) return res.status(401).end();
  res.json([]);
}
`;
      const r = await analyze(code, 'notes.js', 'javascript', on);
      expect(hits(r)).toHaveLength(0);
    });

    it('quiet for routes that are public by name', async () => {
      const code = `
app.get('/account', requireAuth, account);
app.post('/login', login);
app.post('/signup', signup);
app.get('/health', health);
app.post('/webhooks/stripe', stripeHook);
app.get('/', home);
app.post('/auth/refresh', refresh);
app.post('/password/reset', resetPassword);
`;
      const r = await analyze(code, 'app.js', 'javascript', on);
      expect(hits(r)).toHaveLength(0);
    });

    it('quiet for a route guarded by a role middleware', async () => {
      const code = `
router.get('/users/:id', requireAuth, showUser);
router.delete('/users/:id', requireAdmin, removeUser);
`;
      const r = await analyze(code, 'users.js', 'javascript', on);
      expect(hits(r)).toHaveLength(0);
    });

    it('does not repeat a line that missing-auth-middleware already reports', async () => {
      const code = fixture('missing-auth-middleware-express/vulnerable.js');
      const base = await analyze(code, 'vulnerable.js', 'javascript');
      const reported = missingAuth(base).map((f) => f.line);
      expect(reported.length).toBeGreaterThan(0);
      const r = await analyze(code, 'vulnerable.js', 'javascript', on);
      for (const f of hits(r)) expect(reported).not.toContain(f.line);
    });

    it('ignores other languages', async () => {
      const code = `
@app.route('/notes/<id>')
def show(id):
    return ''
`;
      const r = await analyze(code, 'app.py', 'python', on);
      expect(hits(r)).toHaveLength(0);
    });

    it('quiet when a guarded /api/* catch-all covers the routes after it', async () => {
      const code = [
        "app.all('/api/*', requireAuth);",
        "app.get('/api/notes', listNotes);",
        "app.post('/api/notes', createNote);",
        '',
      ].join('\n');
      const r = await analyze(code, 'app.js', 'javascript', on);
      expect(hits(r)).toHaveLength(0);
    });

    it('quiet when a guarded /* catch-all covers the routes after it', async () => {
      const code = [
        "router.all('/*', requireAuth);",
        "router.get('/notes/:id', requireAuth, showNote);",
        "router.get('/items', listItems);",
        '',
      ].join('\n');
      const r = await analyze(code, 'app.js', 'javascript', on);
      expect(hits(r)).toHaveLength(0);
    });

    it('quiet when a guarded bare * catch-all covers the routes after it', async () => {
      const code = [
        "app.all('*', requireAuth);",
        "app.get('/orders/:id', requireAuth, showOrder);",
        "app.get('/orders', listOrders);",
        '',
      ].join('\n');
      const r = await analyze(code, 'app.js', 'javascript', on);
      expect(hits(r)).toHaveLength(0);
    });

    it('does not report an unguarded bare * fallback route', async () => {
      const code = [
        "app.get('/orders/:id', requireAuth, showOrder);",
        "app.get('/orders', listOrders); // FLAG",
        "app.get('*', notFound);",
        '',
      ].join('\n');
      const r = await analyze(code, 'app.js', 'javascript', on);
      expect(hits(r).map((f) => f.line)).toEqual(flagLines(code));
    });

    it('quiet when a bare * catch-all uses an authentication name the guard list does not know', async () => {
      const code = [
        "app.all('*', authenticateToken);",
        "app.get('/orders/:id', requireAuth, showOrder);",
        "app.get('/orders', listOrders);",
        '',
      ].join('\n');
      const r = await analyze(code, 'app.js', 'javascript', on);
      expect(hits(r)).toHaveLength(0);
    });

    it('does not treat a login route as the guarded sibling', async () => {
      const code = [
        "app.post('/login', passport.authenticate('local'));",
        "app.get('/orders', listOrders);",
        "app.get('/items', listItems);",
        "app.get('/users', listUsers);",
        '',
      ].join('\n');
      const r = await analyze(code, 'app.js', 'javascript', on);
      expect(hits(r)).toHaveLength(0);
    });

    it('still reports when a guarded login route has no handler after the guard', async () => {
      const code = [
        "app.post('/login', passport.authenticate('local'));",
        "app.get('/orders/:id', requireAuth, showOrder);",
        "app.get('/orders', listOrders); // FLAG",
        "app.delete('/orders', clearOrders); // FLAG",
        '',
      ].join('\n');
      const r = await analyze(code, 'orders.js', 'javascript', on);
      expect(hits(r).map((f) => f.line).sort((a, b) => a - b)).toEqual(flagLines(code));
    });

    it('quiet when a route uses an authentication middleware the name list does not know', async () => {
      const code = [
        "router.get('/notes/:id', requireAuth, showNote);",
        "router.get('/notes', authenticateToken, listNotes);",
        "router.post('/notes', auth.required, createNote);",
        "router.put('/notes/:id', apiKeyAuth, updateNote);",
        "router.delete('/notes/:id', requireApiKey, removeNote);",
        "router.post('/notes', createNote); // FLAG",
        '',
      ].join('\n');
      const r = await analyze(code, 'notes.js', 'javascript', on);
      expect(hits(r).map((f) => f.line)).toEqual(flagLines(code));
    });
  });

    it('quiet when router.use carries an authentication name the guard list does not know', async () => {
      const code = [
        "router.use(authenticateToken);",
        "router.get('/notes/:id', requireAuth, showNote);",
        "router.get('/notes', listNotes);",
        '',
      ].join('\n');
      const r = await analyze(code, 'notes.js', 'javascript', on);
      expect(hits(r)).toHaveLength(0);
    });

    it('still reports when the file only sets up session middleware', async () => {
      const code = [
        "app.use(session({ secret: 'x' }));",
        "app.use(passport.session());",
        "app.get('/notes/:id', requireAuth, showNote);",
        "app.get('/notes', listNotes); // FLAG",
        '',
      ].join('\n');
      const r = await analyze(code, 'notes.js', 'javascript', on);
      expect(hits(r).map((f) => f.line)).toEqual(flagLines(code));
    });

    it('reports a line missing-auth-middleware would report when that pass is disabled', async () => {
      const code = fixture('missing-auth-middleware-express/vulnerable.js');
      const r = await analyze(code, 'vulnerable.js', 'javascript', {
        expressRouteWithoutAuth: true,
        disabledPasses: ['missing-auth-middleware'],
      });
      expect(hits(r).map((f) => f.line)).toEqual([12]);
      expect(missingAuth(r)).toHaveLength(0);
    });

    it('quiet when a catch-all has an authentication-looking middleware before the handler', async () => {
      const code = [
        "app.all('/api/*', authenticateToken, next);",
        "app.get('/api/notes/:id', requireAuth, showNote);",
        "app.get('/api/notes', listNotes);",
        '',
      ].join('\n');
      const r = await analyze(code, 'app.js', 'javascript', on);
      expect(hits(r)).toHaveLength(0);
    });

    it('quiet for forgotpw and resetpw routes', async () => {
      const code = [
        "router.get('/notes/:id', requireAuth, showNote);",
        "router.get('/forgotpw', forgot);",
        "router.get('/resetpw', reset);",
        "router.get('/notes', listNotes); // FLAG",
        '',
      ].join('\n');
      const r = await analyze(code, 'notes.js', 'javascript', on);
      expect(hits(r).map((f) => f.line)).toEqual(flagLines(code));
    });

  it('still reports when a mounted auth router or cors options mention authentication', async () => {
    const code = [
      "app.use('/api/auth', authRoutes);",
      "app.use(cors({ allowedHeaders: ['Authorization'] }));",
      "router.get('/notes/:id', requireAuth, showNote);",
      "router.get('/notes', listNotes); // FLAG",
      '',
    ].join('\n');
    const r = await analyze(code, 'notes.js', 'javascript', on);
    expect(hits(r).map((f) => f.line)).toEqual(flagLines(code));
  });

  it('still reports when a .use argument looks like auth but is not a guard', async () => {
    const prefixes = [
      "app.use('/auth', authRoute);",
      "app.use('/auth', authController);",
      "app.use('/api/auth', authLimiter);",
      "app.use(loginLimiter);",
      "app.use(sessionMiddleware);",
      "app.use(sessions({}));",
      "passport.use(jwtStrategy);",
      "api.interceptors.request.use(addAuthToken);",
      "app.use(csrfToken);",
    ];
    for (const prefix of prefixes) {
      const code = [prefix, "router.get('/notes/:id', requireAuth, showNote);", "router.get('/notes', listNotes); // FLAG", ''].join('\n');
      const r = await analyze(code, 'notes.js', 'javascript', on);
      expect(hits(r).map((f) => f.line), prefix).toEqual(flagLines(code));
    }
  });

  it('quiet when a known guard is on a chained or member .use', async () => {
    const prefixes = [
      "const r2 = express.Router().use(requireAuth);",
      "router.use(cors()).use(requireAuth);",
      "this.app.use(requireAuth);",
    ];
    for (const prefix of prefixes) {
      const code = [prefix, "router.get('/notes/:id', requireAuth, showNote);", "router.get('/notes', listNotes);", ''].join('\n');
      const r = await analyze(code, 'notes.js', 'javascript', on);
      expect(hits(r), prefix).toHaveLength(0);
    }
  });

  it('quiet when an auth-looking middleware is on a chained or member .use', async () => {
    const prefixes = [
      "this.app.use(authenticateToken);",
      "router.use(cors()).use(authenticateToken);",
      "const r2 = express.Router().use(authenticateToken);",
    ];
    for (const prefix of prefixes) {
      const code = [prefix, "router.get('/notes/:id', requireAuth, showNote);", "router.get('/notes', listNotes);", ''].join('\n');
      const r = await analyze(code, 'notes.js', 'javascript', on);
      expect(hits(r), prefix).toHaveLength(0);
    }
  });
});
