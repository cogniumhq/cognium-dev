import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../../src/analyzer.js';

describe('jwt-missing-expiry', () => {
  beforeAll(async () => { await initAnalyzer(); });

  const lines = async (code: string, language: 'javascript' | 'typescript' | 'java', file?: string): Promise<number[]> => {
    const { findings } = await analyze(code, file ?? (language === 'java' ? 'src/A.java' : 'src/a.js'), language);
    return (findings ?? []).filter((f) => f.rule_id === 'jwt-missing-expiry').map((f) => f.line);
  };
  const js = (body: string, head = "const jwt = require('jsonwebtoken');"): string => `${head}\n${body}\n`;

  it.each([
    'const t = jwt.sign({ id: user.id }, KEY);',
    "const t = jwt.sign({ id: user.id }, KEY, { algorithm: 'HS256' });",
    'jwt.sign({ id: user.id }, KEY, (err, t) => done(t));',
    'const claims = { id: user.id }; const t = jwt.sign(claims, KEY);',
    'const t = jwt.sign({ id: user.id, expires: 5 }, KEY);',
    'const claims = { user: { id: user.id } }; log(claims.user); const t = jwt.sign(claims, KEY, (err, t) => done(t));',
  ])('reports %s', async (body) => {
    expect(await lines(js(body), 'javascript')).toEqual([2]);
  });

  it('knows every way to import the library', async () => {
    const sign = 'export const t = (u) => jwt.sign({ id: u.id }, KEY);';
    expect(await lines(js(sign, "import jwt from 'jsonwebtoken';"), 'typescript')).toEqual([2]);
    expect(await lines(js(sign, "import * as jwt from 'jsonwebtoken';"), 'typescript')).toEqual([2]);
    expect(await lines(js(sign.replace('jwt.sign', 'sign'), "import { sign } from 'jsonwebtoken';"), 'typescript')).toEqual([2]);
  });

  it.each([
    "const t = jwt.sign({ id: user.id }, KEY, { expiresIn: '1h' });",
    'const t = jwt.sign({ id: user.id, exp: soon() }, KEY);',
    "const options = { expiresIn: '1h' }; const t = jwt.sign({ id: user.id }, KEY, options);",
    // Not readable here: a parameter, a call, a spread, an imported object, a later write.
    'module.exports = (claims) => jwt.sign(claims, KEY);',
    'const t = jwt.sign(user.toJSON(), KEY);',
    'const t = jwt.sign({ ...claims }, KEY);',
    'const t = jwt.sign({ id: user.id }, KEY, config.jwt);',
    'const claims = { id: 1 }; claims.exp = soon(); const t = jwt.sign(claims, KEY);',
    'let options = {}; if (ttl) options = { expiresIn: ttl }; const t = jwt.sign({ id: 1 }, KEY, options);',
    'let options = {}; options = withExpiry(options); const t = jwt.sign({ id: 1 }, KEY, options);',
    'const claims = { id: 1 }; claims.exp ||= soon(); const t = jwt.sign(claims, KEY);',
    'const claims = { id: 1 }; claims.exp ??= soon(); const t = jwt.sign(claims, KEY);',
    "const claims = { id: 1 }; claims['exp'] = soon(); const t = jwt.sign(claims, KEY);",
    "const options = {}; _.extend(options, { expiresIn: '1h' }); const t = jwt.sign({ id: 1 }, KEY, options);",
    'const options = {}; merge(options, defaults); const t = jwt.sign({ id: 1 }, KEY, options);',
    'const claims = { id: 1 }; addExpiry(claims); const t = jwt.sign(claims, KEY);',
    'const claims = { id: 1 }; const sign = (claims) => jwt.sign(claims, KEY);',
    // The reader limits the age.
    "const t = jwt.sign({ id: 1 }, KEY); jwt.verify(t, KEY, { maxAge: '1h' });",
  ])('stays silent on %s', async (body) => {
    expect(await lines(js(body), 'javascript')).toEqual([]);
  });

  it('leaves other `sign` calls and test code alone', async () => {
    expect(await lines(js('const s = signer.sign({ id: 1 }, KEY);'), 'javascript')).toEqual([]);
    expect(await lines(js('const s = jwt.sign({ id: 1 }, KEY);', "const jwt = require('./own-jwt');"), 'javascript')).toEqual([]);
    expect(await lines(js('const t = jwt.sign({ id: 1 }, KEY);'), 'javascript', 'test/login.test.js')).toEqual([]);
  });

  const java = (chain: string, before = ''): string =>
    `import io.jsonwebtoken.Jwts;\nclass A {\n  String token(String user) {\n    ${before}\n    return Jwts.builder()${chain}.signWith(KEY).compact();\n  }\n}\n`;

  it('reports a jjwt token without an expiry', async () => {
    expect(await lines(java('.setSubject(user)'), 'java')).toEqual([5]);
    expect(await lines(java('.setClaims(claims)', 'Map<String, Object> claims = Map.of("user", user);'), 'java')).toEqual([5]);
  });

  it('accepts a jjwt expiry on the builder or in the claims', async () => {
    expect(await lines(java('.setSubject(user).setExpiration(soon())'), 'java')).toEqual([]);
    expect(await lines(java('.subject(user).expiration(soon())'), 'java')).toEqual([]);
    expect(await lines(java('.setClaims(claims)', 'claims.put("exp", soon());'), 'java')).toEqual([]);
  });

  it('follows jjwt claims only when they are built in the method', async () => {
    const put = 'Claims claims = Jwts.claims().setSubject(user); claims.put("user", user);';
    expect(await lines(java('.setClaims(claims)', put), 'java')).toEqual([5]);
    expect(await lines(java('.setClaims(claims)', 'Map<String, Object> claims = new HashMap<>(); claims.put("a", 1);'), 'java')).toEqual([5]);
    expect(await lines(java('.setClaims(claims)'), 'java')).toEqual([]);
    expect(await lines(java('.claims(claims)'), 'java')).toEqual([]);
    expect(await lines(java('.setClaims(factory.forUser(user))'), 'java')).toEqual([]);
    expect(await lines(java('.setPayload(json)'), 'java')).toEqual([]);
    expect(await lines(java('.setClaims(claims)', `${put} fill(claims);`), 'java')).toEqual([]);
    expect(await lines(java('.setClaims(claims)', `${put} claims.put(KEY_NAME, 1);`), 'java')).toEqual([]);
    expect(await lines(java('.claim(CLAIM_EXP, soon())'), 'java')).toEqual([]);
  });
});
