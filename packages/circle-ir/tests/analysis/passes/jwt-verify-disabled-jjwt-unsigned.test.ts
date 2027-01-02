import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../../src/analyzer.js';

/**
 * #2161: the jjwt unsigned-parse shape of jwt-verify-disabled (pass 93,
 * CWE-347), off by default behind `AnalyzerOptions.javaJwtUnsignedParse`.
 * Before it, `main`'s pass read none of these methods.
 */

beforeAll(async () => { await initAnalyzer(); });

const RULE = 'jwt-verify-disabled';
const FILE = 'src/main/java/app/AuthService.java';
const java = (body: string, imports = ['io.jsonwebtoken.Claims', 'io.jsonwebtoken.Jwts', 'io.jsonwebtoken.JwtParser']): string => [
  'package app;',
  ...imports.map((i) => `import ${i};`),
  'public class AuthService {',
  '  private JwtParser parser;',
  '  private java.security.Key key;',
  '  Object read(String token) {',
  `    ${body}`,
  '  }',
  '}',
  '',
].join('\n');
const bodyLine = (imports = 3): number => imports + 6;

const scan = async (code: string, file = FILE, extra: Record<string, unknown> = { javaJwtUnsignedParse: true }) =>
  ((await analyze(code, file, 'java', extra)).findings ?? []);
const hits = async (code: string, file = FILE, extra?: Record<string, unknown>) =>
  (await scan(code, file, extra)).filter((f) => f.rule_id === RULE);

describe('jwt-verify-disabled, jjwt unsigned parse (CWE-347, opt-in, #2161)', () => {
  it('is off by default: the default scan reports no unsigned parse', async () => {
    const code = java('return Jwts.parser().setSigningKey(key).parseClaimsJwt(token).getBody();');
    expect(await hits(code, FILE, {})).toHaveLength(0);
    expect(await hits(code, FILE, { javaJwtUnsignedParse: true, disabledPasses: [RULE] })).toHaveLength(0);
  });

  it.each([
    ['return Jwts.parser().setSigningKey(key).parseClaimsJwt(token).getBody();', 'parseClaimsJwt'],
    ['return Jwts.parserBuilder().build().parseClaimsJwt(token).getBody();', 'parseClaimsJwt'],
    ['return parser.parseClaimsJwt(token).getBody();', 'parseClaimsJwt'],
    ['return Jwts.parser().parsePlaintextJwt(token).getBody();', 'parsePlaintextJwt'],
    ['return Jwts.parser().unsecured().build().parseUnsecuredClaims(token).getPayload();', 'parseUnsecuredClaims'],
    ['return Jwts.parser().unsecured().build().parseUnsecuredContent(token).getPayload();', 'parseUnsecuredContent'],
  ])('reports %s', async (body, method) => {
    const found = await hits(java(body));
    expect(found).toHaveLength(1);
    expect(found[0]!.cwe).toBe('CWE-347');
    expect(found[0]!.severity).toBe('critical');
    expect(found[0]!.line).toBe(bodyLine());
    expect(found[0]!.evidence).toMatchObject({ api: `JwtParser.${method}`, language: 'java' });
  });

  it('reports a fully qualified chain without an import', async () => {
    const code = java('return io.jsonwebtoken.Jwts.parser().parseClaimsJwt(token).getBody();', []);
    const found = await hits(code);
    expect(found).toHaveLength(1);
    expect(found[0]!.line).toBe(bodyLine(0));
  });

  it.each([
    'return Jwts.parser().setSigningKey(key).parseClaimsJws(token).getBody();',
    'return Jwts.parser().verifyWith(key).build().parseSignedClaims(token).getPayload();',
    'return parser.parseClaimsJws(token).getBody();',
  ])('is quiet for a verifying parse: %s', async (body) => {
    expect(await hits(java(body))).toHaveLength(0);
  });

  it('is quiet for a method of the same name outside jjwt', async () => {
    const code = java('return new TokenReader().parseClaimsJwt(token);', ['java.util.Map']);
    expect(await hits(code)).toHaveLength(0);
  });

  it('is quiet in test files', async () => {
    const code = java('return Jwts.parser().parseClaimsJwt(token).getBody();');
    expect(await hits(code, 'src/test/java/app/AuthServiceTest.java')).toHaveLength(0);
  });

  it('keeps the existing jjwt parse() finding the same with the option on', async () => {
    const code = java('return Jwts.parser().setSigningKey(key).parse(token).getBody();');
    const off = await hits(code, FILE, {});
    const on = await hits(code);
    expect(off).toHaveLength(1);
    expect(on).toEqual(off);
  });
});
