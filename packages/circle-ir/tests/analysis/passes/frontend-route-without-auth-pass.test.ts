import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const RULE = 'frontend-route-without-auth';
const on = { frontendRouteWithoutAuth: true };

const vue = (routes: string, extra = ''): string =>
  ["import { createRouter } from 'vue-router';", "const routes = [",
   "  { path: '/admin', component: Admin, meta: { requiresAuth: true } },",
   routes, "];", "const router = createRouter({ routes });", extra, ""].join('\n');

const angular = (routes: string): string =>
  ["import { Routes } from '@angular/router';", "export const routes: Routes = [",
   "  { path: 'admin', component: AdminComponent, canActivate: [authGuard] },",
   routes, "];", ""].join('\n');

const reactObjects = (routes: string): string =>
  ["import { createBrowserRouter } from 'react-router-dom';",
   "export const router = createBrowserRouter([",
   "  { path: '/admin', element: <ProtectedRoute><Admin /></ProtectedRoute> },",
   routes, "]);", ""].join('\n');

const reactJsx = (routes: string): string =>
  ["import { Route, Routes } from 'react-router-dom';",
   "export function App() {", "  return <Routes>",
   '    <Route path="/admin" element={<ProtectedRoute><Admin /></ProtectedRoute>} />',
   routes, "  </Routes>;", "}", ""].join('\n');

async function hits(code: string, file = 'src/router.ts', options: Record<string, unknown> = on) {
  const language = file.endsWith('.js') || file.endsWith('.jsx') ? 'javascript' : 'typescript';
  const r = await analyze(code, file, language, options as any);
  return (r.findings ?? []).filter((f) => f.rule_id === RULE);
}

describe('FrontendRouteWithoutAuthPass (pass 156, CWE-306, opt-in)', () => {
  it.each([
    ['Vue', vue("  { path: '/profile', component: Profile },"), 'src/router.ts', '/profile', 'Vue'],
    ['Angular', angular("  { path: 'settings', component: SettingsComponent },"), 'src/app.routes.ts', '/settings', 'Angular'],
    ['Angular empty guard', angular("  { path: 'settings', component: SettingsComponent, canActivate: [] },"), 'src/app.routes.ts', '/settings', 'Angular'],
    ['Vue disabled metadata', vue("  { path: '/profile', component: Profile, meta: { requiresAuth: false } },"), 'src/router.ts', '/profile', 'Vue'],
    ['React objects', reactObjects("  { path: '/dashboard', element: <Dashboard /> },"), 'src/router.tsx', '/dashboard', 'React'],
    ['React JSX', reactJsx('    <Route path="/dashboard" element={<Dashboard />} />'), 'src/App.jsx', '/dashboard', 'React'],
    ['React nested', reactJsx('    <Route path="/admin2"><Route path="users" component={Users} /></Route>'), 'src/App.tsx', '/admin2/users', 'React'],
  ])('reports %s', async (_name, code, file, path, framework) => {
    const found = await hits(code, file);
    expect(found).toHaveLength(1);
    expect(found[0]!.cwe).toBe('CWE-306');
    expect(found[0]!.message).toContain(framework + ' route ' + path + ' ');
  });

  it.each([
    ['Vue inherited', vue("  { path: '/account', meta: { requiresAuth: true }, children: [{ path: 'profile', component: Profile }] },"), 'src/router.ts'],
    ['Vue route guard', vue("  { path: '/profile', component: Profile, beforeEnter: requireLogin },"), 'src/router.ts'],
    ['Vue redirect', vue("  { path: '/profile', redirect: '/admin' },"), 'src/router.ts'],
    ['Vue public', vue("  { path: '/about', component: About },\n  { path: '/login', component: Login },"), 'src/router.ts'],
    ['Vue explicit public', vue("  { path: '/profile', component: Profile, meta: { public: true } },"), 'src/router.ts'],
    ['Vue global guard', vue("  { path: '/profile', component: Profile },",
      "router.beforeEach((to) => { if (!isAuthenticated()) return '/login'; });"), 'src/router.ts'],
    ['Vue imported global guard', vue("  { path: '/profile', component: Profile },", "router.beforeEach(authGuard);"), 'src/router.ts'],
    ['Vue spread', vue("  { path: '/profile', component: Profile, ...shared },"), 'src/router.ts'],
    ['Angular child guard', angular("  { path: 'account', canActivateChild: [authGuard], children: [{ path: 'profile', component: ProfileComponent }] },"), 'src/app.routes.ts'],
    ['Angular match guard', angular("  { path: 'settings', component: SettingsComponent, canMatch: [authGuard] },"), 'src/app.routes.ts'],
    ['Angular redirect', angular("  { path: 'settings', redirectTo: 'admin' },"), 'src/app.routes.ts'],
    ['React parent JSX', reactJsx('    <Route element={<ProtectedRoute />}><Route path="/dashboard" element={<Dashboard />} /></Route>'), 'src/App.tsx'],
    ['React wrapper JSX', reactJsx('    <RequireAuth><Route path="/dashboard" element={<Dashboard />} /></RequireAuth>'), 'src/App.tsx'],
    ['React parent object', reactObjects("  { element: <ProtectedRoute />, children: [{ path: '/dashboard', element: <Dashboard /> }] },"), 'src/router.tsx'],
    ['React loader', reactObjects("  { path: '/dashboard', element: <Dashboard />, loader: requireUser },"), 'src/router.tsx'],
    ['React redirect', reactJsx('    <Route path="/dashboard" element={<Navigate to="/admin" />} />'), 'src/App.tsx'],
    ['comment', angular("  // { path: 'settings', component: SettingsComponent },"), 'src/app.routes.ts'],
    ['unrelated file', "export const routes = [{ path: '/admin', component: Admin, canActivate: [authGuard] }, { path: '/profile', component: Profile }];", 'src/router.ts'],
    ['test file', angular("  { path: 'settings', component: SettingsComponent },"), 'src/app.routes.test.ts'],
  ])('ignores %s', async (_name, code, file) => {
    expect(await hits(code, file)).toHaveLength(0);
  });

  it('reports an unguarded Vue route when a global guard only checks route metadata', async () => {
    const code = vue("  { path: '/profile', component: Profile },",
      "router.beforeEach((to) => { if (to.meta.requiresAuth && !isAuthenticated()) return '/login'; });");
    expect(await hits(code)).toHaveLength(1);
  });

  it('is off by default and respects disabledPasses', async () => {
    const code = angular("  { path: 'settings', component: SettingsComponent },");
    expect(await hits(code, 'src/app.routes.ts', {})).toHaveLength(0);
    expect(await hits(code, 'src/app.routes.ts', { ...on, disabledPasses: [RULE] })).toHaveLength(0);
  });

  it('stays quiet when the file shows no guarded routes', async () => {
    expect(await hits("import { Routes } from '@angular/router';\nexport const routes: Routes = [{ path: 'settings', component: SettingsComponent }];")).toHaveLength(0);
  });
});
