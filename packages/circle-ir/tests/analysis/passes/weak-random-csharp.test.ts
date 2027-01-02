import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../../src/analyzer.js';

/**
 * #2160: the C# shape of weak-random (pass 16, CWE-330), off by default behind
 * `AnalyzerOptions.csharpWeakRandom`. Before it, `main`'s pass read no C#.
 */

beforeAll(async () => { await initAnalyzer(); });

const RULE = 'weak-random';
const FILE = 'src/Accounts/Tokens.cs';
const cs = (body: string, head = ''): string => [
  'using System;',
  'namespace Accounts {',
  '  public class Tokens {',
  head,
  '    public string Make(int n) {',
  body,
  '      return "";',
  '    }',
  '  }',
  '}',
  '',
].join('\n');
const BODY_LINE = 6;

const scan = async (code: string, file = FILE, extra: Record<string, unknown> = { csharpWeakRandom: true }) =>
  ((await analyze(code, file, 'csharp', extra)).findings ?? []);
const hits = async (code: string, file = FILE, extra?: Record<string, unknown>) =>
  (await scan(code, file, extra)).filter((f) => f.rule_id === RULE);

describe('weak-random, C# shape (CWE-330, opt-in, #2160)', () => {
  it('is off by default: the default scan reports no C# weak random', async () => {
    const code = cs('      var r = new Random(); int a = r.Next(n); double d = Random.Shared.NextDouble();');
    expect((await hits(code, FILE, {}))).toHaveLength(0);
    expect((await hits(code, FILE, { csharpWeakRandom: true, disabledPasses: [RULE] }))).toHaveLength(0);
  });

  it.each([
    ['var r = new Random();', 'new Random'],
    ['var r = new System.Random(42);', 'new Random'],
    ['int a = new Random().Next(n);', 'new Random.Next'],
    ['double d = Random.Shared.NextDouble();', 'Random.Shared.NextDouble'],
    ['int a = Random.Shared.Next(0, n);', 'Random.Shared.Next'],
    ['long l = System.Random.Shared.NextInt64();', 'Random.Shared.NextInt64'],
  ])('reports %s', async (stmt, api) => {
    const found = await hits(cs(`      ${stmt}`));
    expect(found).toHaveLength(1);
    expect(found[0]!.cwe).toBe('CWE-330');
    expect(found[0]!.line).toBe(BODY_LINE);
    expect(found[0]!.evidence).toMatchObject({ api, language: 'csharp' });
    expect(found[0]!.fix).toContain('RandomNumberGenerator');
  });

  it('reports the generator methods of a Random field, once a line', async () => {
    const code = cs([
      '      var bytes = new byte[16];',
      '      _rng.NextBytes(bytes);',
      '      long l = _rng.NextInt64();',
      '      float f = _rng.NextSingle();',
    ].join('\n'), '    private readonly Random _rng = Random.Shared;');
    const lines = (await hits(code)).map((f) => f.line).sort((a, b) => a - b);
    expect(lines).toEqual([7, 8, 9]);
  });

  it.each([
    'int a = RandomNumberGenerator.GetInt32(n);',
    'var b = RandomNumberGenerator.GetBytes(32);',
    'using var rng = new RNGCryptoServiceProvider(); rng.GetBytes(new byte[16]);',
    'var s = Guid.NewGuid().ToString();',
  ])('is quiet for a cryptographic generator: %s', async (stmt) => {
    expect(await hits(cs(`      ${stmt}`))).toHaveLength(0);
  });

  it('is quiet for a Random-typed parameter (#612: unknown, not weak)', async () => {
    const code = [
      'using System;',
      'public class Dice {',
      '  public int Roll(Random rng, int sides) {',
      '    return rng.Next(sides);',
      '  }',
      '}',
      '',
    ].join('\n');
    expect(await hits(code, 'src/Dice.cs')).toHaveLength(0);
  });

  it('is quiet in a file that declares its own Random type', async () => {
    const code = [
      'namespace Game {',
      '  public class Random { public int Next(int n) => 4; }',
      '  public class Dice {',
      '    public int Roll() { var r = new Random(); return r.Next(6); }',
      '  }',
      '}',
      '',
    ].join('\n');
    expect(await hits(code, 'src/Game/Dice.cs')).toHaveLength(0);
  });

  it('is quiet in test files', async () => {
    const code = cs('      var r = new Random();');
    expect(await hits(code, 'tests/Accounts.Tests/TokensTests.cs')).toHaveLength(0);
  });

  it('keeps the other languages and predictable-secret as they are with the option on', async () => {
    const java = 'import java.util.Random;\nclass A { int f() { return new Random().nextInt(); } }\n';
    const off = ((await analyze(java, 'src/main/java/A.java', 'java')).findings ?? []).filter((f) => f.rule_id === RULE);
    const on = ((await analyze(java, 'src/main/java/A.java', 'java', { csharpWeakRandom: true })).findings ?? []).filter((f) => f.rule_id === RULE);
    expect(on).toEqual(off);
    expect(off.length).toBeGreaterThan(0);
    // predictable-secret calls the shared detector, which has no C#: a C# token
    // made from Random is reported once, by weak-random, with the option on.
    const secret = cs('      string resetToken = new Random().Next().ToString();');
    const all = await scan(secret);
    expect(all.filter((f) => f.rule_id === 'predictable-secret')).toHaveLength(0);
    expect(all.filter((f) => f.rule_id === RULE)).toHaveLength(1);
  });
});
