import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const RULE = 'django-cors-allow-all';
const FILE = 'mysite/settings.py';
const hits = (r: Awaited<ReturnType<typeof analyze>>) => (r.findings ?? []).filter((f) => f.rule_id === RULE);
const on = { djangoCorsAllowAll: true };
const run = async (code: string, file = FILE) => hits(await analyze(code, file, 'python', on));
const settings = (...lines: string[]) => ['INSTALLED_APPS = ["django.contrib.admin", "corsheaders"]', 'DEBUG = False', ...lines, ''].join('\n');

describe('DjangoCorsAllowAllPass (pass 151, CWE-942, opt-in)', () => {
  it('emits nothing when the option is omitted', async () => {
    expect(hits(await analyze(settings('CORS_ALLOW_ALL_ORIGINS = True'), FILE, 'python'))).toHaveLength(0);
  });

  it('respects disabledPasses when the option is on', async () => {
    expect(hits(await analyze(settings('CORS_ALLOW_ALL_ORIGINS = True'), FILE, 'python', { ...on, disabledPasses: [RULE] }))).toHaveLength(0);
  });

  it('reports CORS_ALLOW_ALL_ORIGINS and the old CORS_ORIGIN_ALLOW_ALL, high with credentials', async () => {
    const h = await run(settings('CORS_ALLOW_ALL_ORIGINS = True'));
    expect(h).toHaveLength(1);
    expect(h[0].line).toBe(3);
    expect(h[0].cwe).toBe('CWE-942');
    expect(h[0].severity).toBe('medium');
    expect(await run(settings('CORS_ORIGIN_ALLOW_ALL = True  # for now'))).toHaveLength(1);
    const c = await run(settings('CORS_ALLOW_CREDENTIALS = True', 'CORS_ALLOW_ALL_ORIGINS = True'));
    expect(c).toHaveLength(1);
    expect(c[0].severity).toBe('high');
  });

  it('reports an origin regex list that matches every origin', async () => {
    expect(await run(settings('CORS_ALLOWED_ORIGIN_REGEXES = [r".*"]'))).toHaveLength(1);
    expect(await run(settings("CORS_ORIGIN_REGEX_WHITELIST = (r'^https?://.*$',)"))).toHaveLength(1);
    expect(await run(settings('CORS_ALLOWED_ORIGIN_REGEXES = [r"^https://\\w+\\.example\\.com$"]'))).toHaveLength(0);
  });

  it('reads a regex list over several lines, brackets inside a pattern included', async () => {
    const h = await run(settings('CORS_ALLOWED_ORIGIN_REGEXES = [', '    r"^https://[a-z]+\\.example\\.com$",  # staff [sites]', '    r"^.*$",', ']', 'CORS_ALLOW_CREDENTIALS = True'));
    expect(h).toHaveLength(1);
    expect(h[0].line).toBe(3);
    expect(h[0].severity).toBe('high');
    expect(await run(settings('CORS_ORIGIN_REGEX_WHITELIST = (', "    r'^https://[a-z0-9-]+\\.example\\.com$',", "    r'^https://example\\.com$',", ')'))).toHaveLength(0);
  });

  it('reports a scheme alone, since django-cors-headers matches a regex at the start only', async () => {
    expect(await run(settings('CORS_ALLOWED_ORIGIN_REGEXES = [r"^https://"]'))).toHaveLength(1);
    expect(await run(settings('CORS_ALLOWED_ORIGIN_REGEXES = [r"^https?://"]'))).toHaveLength(1);
    expect(await run(settings('CORS_ALLOWED_ORIGIN_REGEXES = [r"^https://(.*)$"]'))).toHaveLength(1);
  });

  it('reports a host wildcard left open as a look-alike, and not one under the own domain', async () => {
    const h = await run(settings('CORS_ALLOWED_ORIGIN_REGEXES = [r"^https://.*example\\.com$"]'));
    expect(h).toHaveLength(1);
    expect(h[0].evidence).toMatchObject({ reason: 'look-alike' });
    expect(h[0].message).toContain('ends in the allowed name');
    expect(await run(settings('CORS_ALLOWED_ORIGIN_REGEXES = [r"^https://.*--site\\.netlify\\.app$"]'))).toHaveLength(1);
    expect(await run(settings('CORS_ALLOWED_ORIGIN_REGEXES = [r"^https://.*\\.example\\.com$"]'))).toHaveLength(0);
    expect(await run(settings('CORS_ALLOWED_ORIGIN_REGEXES = [r"^https://.*-preview\\.example\\.com$"]'))).toHaveLength(0);
    const all = await run(settings('CORS_ALLOWED_ORIGIN_REGEXES = [r".*"]'));
    expect(all[0].evidence).toMatchObject({ reason: 'every-origin' });
  });

  it('abstains on a list that never closes', async () => {
    expect(await run(settings('CORS_ALLOWED_ORIGIN_REGEXES = [', '    r".*",'))).toHaveLength(0);
  });

  it('reads split settings folders and files that name corsheaders', async () => {
    expect(await run('CORS_ALLOW_ALL_ORIGINS = True\n', 'config/settings/production.py')).toHaveLength(1);
    expect(await run('MIDDLEWARE = ["corsheaders.middleware.CorsMiddleware"]\nCORS_ALLOW_ALL_ORIGINS = True\n', 'config/base.py')).toHaveLength(1);
  });

  it('is quiet for explicit origins, values it cannot read, and assignments in a block', async () => {
    expect(await run(settings('CORS_ALLOWED_ORIGINS = ["https://app.example.com"]', 'CORS_ALLOW_CREDENTIALS = True'))).toHaveLength(0);
    expect(await run(settings('CORS_ALLOW_ALL_ORIGINS = False'))).toHaveLength(0);
    expect(await run(settings('CORS_ALLOW_ALL_ORIGINS = DEBUG'))).toHaveLength(0);
    expect(await run(settings('CORS_ALLOW_ALL_ORIGINS = env.bool("CORS_ALLOW_ALL", default=False)'))).toHaveLength(0);
    expect(await run(settings('if DEBUG:', '    CORS_ALLOW_ALL_ORIGINS = True'))).toHaveLength(0);
  });

  it('is quiet for comments, strings, development and test settings, and other files', async () => {
    expect(await run(settings('# CORS_ALLOW_ALL_ORIGINS = True', 'NOTE = "CORS_ALLOW_ALL_ORIGINS = True"'))).toHaveLength(0);
    expect(await run(settings('"""', 'Example:', 'CORS_ALLOW_ALL_ORIGINS = True', '"""'))).toHaveLength(0);
    expect(await run('CORS_ALLOW_ALL_ORIGINS = True\n', 'config/settings/local.py')).toHaveLength(0);
    expect(await run('CORS_ALLOW_ALL_ORIGINS = True\n', 'config/settings/dev.py')).toHaveLength(0);
    expect(await run('CORS_ALLOW_ALL_ORIGINS = True\n', 'config/settings/test.py')).toHaveLength(0);
    expect(await run('CORS_ALLOW_ALL_ORIGINS = True\n', 'app/views.py')).toHaveLength(0);
    expect(await run(settings('CORS_ALLOW_ALL_ORIGINS = True'), 'tests/settings.py')).toHaveLength(0);
    expect(hits(await analyze('const CORS_ALLOW_ALL_ORIGINS = true;\n', 'settings.js', 'javascript', on))).toHaveLength(0);
  });

  it('stays fast on a large settings file', async () => {
    const lines = ['INSTALLED_APPS = ["corsheaders"]'];
    for (let i = 0; i < 3000; i++) lines.push(`SETTING_${i} = "value ${i}"`);
    lines.push('CORS_ALLOW_ALL_ORIGINS = True', '');
    const t0 = Date.now();
    const h = await run(lines.join('\n'));
    const ms = Date.now() - t0;
    expect(h).toHaveLength(1);
    expect(ms).toBeLessThan(30000);
  });
});
