import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../../src/analyzer.js';

describe('plaintext-password-encoder', () => {
  beforeAll(async () => { await initAnalyzer(); });

  const lines = async (body: string, file = 'src/main/java/SecurityConfig.java'): Promise<number[]> => {
    const code = `import org.springframework.security.crypto.password.*;\nclass SecurityConfig {\n  @Bean PasswordEncoder encoder() {\n${body}\n  }\n}\n`;
    const { findings } = await analyze(code, file, 'java');
    return (findings ?? []).filter((f) => f.rule_id === 'plaintext-password-encoder').map((f) => f.line);
  };

  it('reports the encoder that keeps passwords as typed', async () => {
    expect(await lines('    return NoOpPasswordEncoder.getInstance();')).toEqual([4]);
    expect(await lines('    return (NoOpPasswordEncoder) NoOpPasswordEncoder.getInstance();')).toEqual([4]);
  });

  it('accepts a password hash, a named legacy entry and test code', async () => {
    expect(await lines('    return new BCryptPasswordEncoder();')).toEqual([]);
    expect(await lines('    encoders.put("noop", NoOpPasswordEncoder.getInstance());\n    return new DelegatingPasswordEncoder("bcrypt", encoders);')).toEqual([]);
    expect(await lines('    return NoOpPasswordEncoder.getInstance();', 'src/test/java/LoginTest.java')).toEqual([]);
  });

  it('reads the whole entry, however the map is laid out', async () => {
    expect(await lines('    return new DelegatingPasswordEncoder("bcrypt", Map.of(\n      "bcrypt", new BCryptPasswordEncoder(),\n      "scrypt", scrypt(),\n      "noop", NoOpPasswordEncoder.getInstance()));')).toEqual([]);
    expect(await lines('    encoders.put(\n      "noop",\n      NoOpPasswordEncoder.getInstance());\n    return delegating(encoders);')).toEqual([]);
    expect(await lines('    encoders.put(Ids.NOOP, NoOpPasswordEncoder.getInstance());\n    return delegating(encoders);')).toEqual([]);
    expect(await lines('    cache.put("a", 1);\n    return NoOpPasswordEncoder.getInstance();')).toEqual([5]);
    expect(await lines('    return provider(users, NoOpPasswordEncoder.getInstance());')).toEqual([4]);
  });
});
