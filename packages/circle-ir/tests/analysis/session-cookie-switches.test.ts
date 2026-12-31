/** Session cookies set up with a protection switched off by name (CWE-614, CWE-1004). */

import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';
import type { SupportedLanguage } from '../../src/index.js';

beforeAll(async () => { await initAnalyzer(); });

async function switches(code: string, lang: SupportedLanguage, file = lang === 'python' ? 'app.py' : 'app.js'): Promise<string[]> {
  const r = await analyze(code, file, lang);
  return (r.findings ?? []).filter(f => f.rule_id === 'insecure-cookie-config' || f.rule_id === 'cookie-httponly-disabled').map(f => `${f.cwe}@${f.line}`).sort();
}

describe('JavaScript', () => {
  const express = "const session = require('express-session');\n";
  it.each([
    ['in the call', `${express}app.use(session({ secret: s, cookie: { secure: false, httpOnly: false } }));\n`, ['CWE-1004@2', 'CWE-614@2']],
    ['cookie in a constant', `${express}const c = {\n  secure: false,\n  httpOnly: false };\napp.use(session({ secret: s, cookie: c }));\n`, ['CWE-1004@4', 'CWE-614@3']],
    ['all options in a constant', `import session from 'express-session';\nconst options = { secret: s, cookie: { httpOnly: false } };\napp.use(session(options));\n`, ['CWE-1004@2']],
    ['cookie-session', "const cookieSession = require('cookie-session');\napp.use(cookieSession({ keys: [k], httpOnly: false }));\n", ['CWE-1004@2']],
    ['Fastify', "import session from '@fastify/session';\nfastify.register(session, { secret: s, cookie: { secure: false } });\n", ['CWE-614@2']],
  ])('%s', async (_n, code, expected) => { expect(await switches(code, 'javascript')).toEqual(expected); });

  it.each([
    ['flags on', `${express}app.use(session({ secret: s, cookie: { secure: true, httpOnly: true } }));\n`],
    ['a computed flag', `${express}app.use(session({ secret: s, cookie: { secure: isProduction } }));\n`],
    ['no flags', `${express}app.use(session({ secret: s }));\n`],
    ['turned on for the outside', `${express}const o = { cookie: { secure: false } };\nif (prod) o.cookie.secure = true;\napp.use(session(o));\n`],
    ['a flag beside the cookie, which is not read', `${express}app.use(session({ secret: s, httpOnly: false }));\n`],
    ['the options of something else', `${express}mailer({ cookie: { secure: false } });\napp.use(session({ secret: s }));\n`],
    ['another library', "const session = require('./session');\napp.use(session({ cookie: { secure: false } }));\n"],
  ])('quiet: %s', async (_n, code) => { expect(await switches(code, 'javascript')).toEqual([]); });
});

describe('Python', () => {
  it.each([
    ['aiohttp_session', 'from aiohttp_session.redis_storage import RedisStorage\ns = RedisStorage(pool, httponly=False)\n', ['CWE-1004@2']],
    ['Flask, by key', "from flask import Flask\napp.config['SESSION_COOKIE_SECURE'] = False\napp.config['SESSION_COOKIE_HTTPONLY'] = False\n", ['CWE-1004@3', 'CWE-614@2']],
    ['Flask, by update', 'from flask import Flask\napp.config.update(\n    SESSION_COOKIE_SECURE=False,\n    SESSION_COOKIE_HTTPONLY=False)\n', ['CWE-1004@4', 'CWE-614@3']],
  ])('%s', async (_n, code, expected) => { expect(await switches(code, 'python')).toEqual(expected); });

  it.each([
    ['flags on', 'from aiohttp_session.redis_storage import RedisStorage\ns = RedisStorage(pool, httponly=True, secure=True)\n'],
    ['a comment', "from flask import Flask\n# app.config['SESSION_COOKIE_SECURE'] = False\n"],
    ['computed', "from flask import Flask\napp.config['SESSION_COOKIE_SECURE'] = not app.debug\n"],
    ['no session', 'from store import RedisStorage\ns = RedisStorage(pool, httponly=False)\n'],
  ])('quiet: %s', async (_n, code) => { expect(await switches(code, 'python')).toEqual([]); });

  it('quiet in a test', async () => {
    expect(await switches("from flask import Flask\napp.config['SESSION_COOKIE_SECURE'] = False\n", 'python', 'tests/test_app.py')).toEqual([]);
  });
});
