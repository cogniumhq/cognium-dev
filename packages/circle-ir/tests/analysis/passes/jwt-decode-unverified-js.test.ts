import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const RULE = 'jwt-verify-disabled';
const FILE = 'src/server/auth.ts';
const on = { jsJwtDecodeUnverified: true };
const reads = (r: Awaited<ReturnType<typeof analyze>>) =>
  (r.findings ?? []).filter((f) => f.rule_id === RULE && (f.evidence as { kind?: string } | undefined)?.kind === 'unverified-read');
const run = async (code: string, file = FILE, lang: 'typescript' | 'javascript' = 'typescript') => reads(await analyze(code, file, lang, on));

const DEFAULT_IMPORT = [
  "import jwt from 'jsonwebtoken';",
  'export function currentUser(req: any) {',
  "  const claims: any = jwt.decode(req.headers.authorization.slice(7));",
  '  return claims.sub;',
  '}',
  '',
].join('\n');

describe('jwt-verify-disabled, JS/TS unverified read (pass 93 shape, CWE-347, opt-in, #2174)', () => {
  it('emits nothing when the option is omitted, and the pass is skipped by disabledPasses', async () => {
    expect(reads(await analyze(DEFAULT_IMPORT, FILE, 'typescript'))).toHaveLength(0);
    expect(reads(await analyze(DEFAULT_IMPORT, FILE, 'typescript', { ...on, disabledPasses: [RULE] }))).toHaveLength(0);
  });

  it('reports jsonwebtoken decode with no verify in the file, medium', async () => {
    const h = await run(DEFAULT_IMPORT);
    expect(h).toHaveLength(1);
    expect(h[0].line).toBe(3);
    expect(h[0].cwe).toBe('CWE-347');
    expect(h[0].severity).toBe('medium');
    expect(h[0].level).toBe('warning');
    expect(h[0].message).toContain('never verified');
  });

  it('follows the import shapes: namespace, require, named and aliased decode', async () => {
    expect(await run("import * as jsonwebtoken from 'jsonwebtoken';\nconst c = jsonwebtoken.decode(t);\n")).toHaveLength(1);
    expect(await run("const jwt = require('jsonwebtoken');\nconst c = jwt.decode(t);\n", 'src/auth.js', 'javascript')).toHaveLength(1);
    expect(await run("import { decode } from 'jsonwebtoken';\nconst c = decode(t);\n")).toHaveLength(1);
    expect(await run("import { decode as readToken } from 'jsonwebtoken';\nconst c = readToken(t);\n")).toHaveLength(1);
  });

  it('reports jose decodeJwt with no jwtVerify in the file', async () => {
    const h = await run("import { decodeJwt } from 'jose';\nexport const role = (t: string) => decodeJwt(t).role;\n");
    expect(h).toHaveLength(1);
    expect(h[0].evidence).toMatchObject({ api: 'decodeJwt' });
  });

  it('is quiet when the file verifies a token', async () => {
    expect(await run([
      "import jwt from 'jsonwebtoken';",
      'const { header } = jwt.decode(t, { complete: false }) as any;',
      'const claims = jwt.verify(t, keyFor(header.kid), { algorithms: ["RS256"] });',
      '',
    ].join('\n'))).toHaveLength(0);
    expect(await run("import { decodeJwt, jwtVerify } from 'jose';\nconst a = decodeJwt(t);\nconst b = await jwtVerify(t, key);\n")).toHaveLength(0);
  });

  it('is quiet for the header read with complete: true, a client file, another module and tests', async () => {
    expect(await run("import jwt from 'jsonwebtoken';\nconst d = jwt.decode(t, { complete: true });\nconst kid = d?.header.kid;\n")).toHaveLength(0);
    expect(await run("'use client';\nimport { decodeJwt } from 'jose';\nexport const name = (t: string) => decodeJwt(t).name;\n", 'app/profile/page.tsx')).toHaveLength(0);
    expect(await run("import { useMemo } from 'react';\nimport { decodeJwt } from 'jose';\nexport const useName = (t: string) => useMemo(() => decodeJwt(t).name, [t]);\n", 'src/hooks/useName.ts')).toHaveLength(0);
    expect(await run("import { decode } from './base64';\nconst c = decode(t);\n")).toHaveLength(0);
    expect(await run("import jwt from './my-jwt';\nconst c = jwt.decode(t);\n")).toHaveLength(0);
    expect(await run("const buf = Buffer.from(s, 'base64');\nconst c = JSON.parse(buf.toString());\nconst d = querystring.decode(s);\n")).toHaveLength(0);
    expect(await run(DEFAULT_IMPORT, 'src/server/auth.test.ts')).toHaveLength(0);
  });

  it('leaves the default findings of the pass as they were', async () => {
    const code = "import jwt from 'jsonwebtoken';\nconst c = jwt.verify(t, null);\n";
    const off = (await analyze(code, FILE, 'typescript')).findings?.filter((f) => f.rule_id === RULE) ?? [];
    const onF = (await analyze(code, FILE, 'typescript', on)).findings?.filter((f) => f.rule_id === RULE) ?? [];
    expect(off).toHaveLength(1);
    expect(onF.map((f) => [f.line, f.severity])).toEqual(off.map((f) => [f.line, f.severity]));
  });
});
