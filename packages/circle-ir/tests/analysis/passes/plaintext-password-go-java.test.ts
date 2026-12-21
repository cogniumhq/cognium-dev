/**
 * Coverage growth for plaintext-password-storage (CWE-256, category: security).
 *
 * The committed suite exercises the JavaScript, Python-file-handle and
 * hash-suppression paths. The Go and Java write shapes (`os.WriteFile`,
 * `ioutil.WriteFile`, `f.WriteString` / `f.Write`, `Files.write` /
 * `Files.writeString`, `FileWriter.write`) and the `writelines` /
 * serializer (`pickle` / `json` / `yaml`) / redis variants had no pass-level
 * tests, so their refusals (non-credential values, non-matching receivers,
 * missing credential argument, redis at the wrong position) and their
 * positive boundaries were uncovered.
 */
import { describe, it, expect } from 'vitest';
import { PlaintextPasswordStoragePass } from '../../../src/analysis/passes/plaintext-password-storage-pass.js';
import type { SupportedLanguage } from '../../../src/types/index.js';
import { makeIR, makeCtx, call } from './_pass-fixtures.js';

const run = (calls: ReturnType<typeof call>[], language: SupportedLanguage, code = '') => {
  const ir = makeIR({
    meta: { circle_ir: '3.0', file: 'store', language, loc: 40, hash: '' },
    calls,
  });
  const ctx = makeCtx(ir, code, language);
  new PlaintextPasswordStoragePass().run(ctx);
  return ctx;
};

describe('PlaintextPasswordStoragePass — Go and Java write shapes', () => {
  it('flags os.WriteFile(name, password)', () => {
    const ctx = run(
      [call('os', 'WriteFile', [['"/tmp/u"'], ['password', 'password']])],
      'go',
    );
    expect(ctx.findings).toHaveLength(1);
    expect(ctx.findings[0].cwe).toBe('CWE-256');
    expect(ctx.findings[0].evidence?.api).toBe('os.WriteFile');
  });

  it('flags ioutil.WriteFile(name, password)', () => {
    const ctx = run(
      [call('ioutil', 'WriteFile', [['"/tmp/u"'], ['password', 'password']])],
      'go',
    );
    expect(ctx.findings).toHaveLength(1);
    expect(ctx.findings[0].evidence?.api).toBe('ioutil.WriteFile');
  });

  it('does not flag os.WriteFile for a non-credential value', () => {
    const ctx = run(
      [call('os', 'WriteFile', [['"/tmp/u"'], ['username', 'username']])],
      'go',
    );
    expect(ctx.findings).toHaveLength(0);
  });

  it('flags f.WriteString(password) on a file handle', () => {
    const ctx = run(
      [call('f', 'WriteString', [['password', 'password']])],
      'go',
    );
    expect(ctx.findings).toHaveLength(1);
    expect(ctx.findings[0].evidence?.api).toBe('<file>.WriteString');
  });

  it('flags f.Write(password bytes) on a file handle', () => {
    const ctx = run(
      [call('f', 'Write', [['password', 'password']])],
      'go',
    );
    expect(ctx.findings).toHaveLength(1);
  });

  it('flags Files.writeString(path, password) in Java', () => {
    const ctx = run(
      [call('Files', 'writeString', [['path'], ['password', 'password']])],
      'java',
    );
    expect(ctx.findings).toHaveLength(1);
    expect(ctx.findings[0].evidence?.api).toBe('Files.writeString');
  });

  it('flags Files.write(path, password) with a qualified Files receiver', () => {
    const ctx = run(
      [call('java.nio.file.Files', 'write', [['path'], ['secret', 'secret']])],
      'java',
    );
    expect(ctx.findings).toHaveLength(1);
  });

  it('flags FileWriter.write(password) in Java', () => {
    const ctx = run(
      [call('writer', 'write', [['password', 'password']])],
      'java',
    );
    expect(ctx.findings).toHaveLength(1);
    expect(ctx.findings[0].evidence?.api).toBe('writer.write');
  });

  it('does not flag a Java write on a receiver that is not storage', () => {
    // `console.write(password)` is not a persistence API; the writer /
    // file / stream heuristic must not match it.
    const ctx = run(
      [call('console', 'write', [['password', 'password']])],
      'java',
    );
    expect(ctx.findings).toHaveLength(0);
  });

  it('does not flag a Java FileWriter.write of a non-credential', () => {
    const ctx = run(
      [call('writer', 'write', [['username', 'username']])],
      'java',
    );
    expect(ctx.findings).toHaveLength(0);
  });

  it('does not flag when the credential argument is missing', () => {
    // `os.WriteFile` with only a path: no value at the credential position.
    const ctx = run([call('os', 'WriteFile', [['"/tmp/u"']])], 'go');
    expect(ctx.findings).toHaveLength(0);
  });
});

describe('PlaintextPasswordStoragePass — serializers, writelines, redis', () => {
  it('flags pickle.dump(password, f) in Python', () => {
    const ctx = run(
      [call('pickle', 'dump', [['password', 'password'], ['f']])],
      'python',
    );
    expect(ctx.findings).toHaveLength(1);
    expect(ctx.findings[0].evidence?.api).toBe('pickle.dump');
  });

  it('flags json.dumps of a credential in Python', () => {
    // Records current behaviour: `dumps` only serialises, it does not persist,
    // so this is arguably a false positive. If the pass narrows to `dump`,
    // update this case rather than treating it as a regression.
    const ctx = run(
      [call('json', 'dumps', [['password', 'password']])],
      'python',
    );
    expect(ctx.findings).toHaveLength(1);
  });

  it('flags yaml.dump(password, f) in Python', () => {
    const ctx = run(
      [call('yaml', 'dump', [['password', 'password'], ['f']])],
      'python',
    );
    expect(ctx.findings).toHaveLength(1);
    expect(ctx.findings[0].evidence?.api).toBe('yaml.dump');
  });

  it('flags writelines(passwords) on a Python file handle', () => {
    const ctx = run(
      [call('f', 'writelines', [['passwords', 'passwords']])],
      'python',
    );
    expect(ctx.findings).toHaveLength(1);
    expect(ctx.findings[0].evidence?.api).toBe('<file>.writelines');
  });

  it('flags redis.set(key, password) in Python', () => {
    const ctx = run(
      [call('redis', 'set', [['"k"'], ['password', 'password']])],
      'python',
    );
    expect(ctx.findings).toHaveLength(1);
    expect(ctx.findings[0].evidence?.api).toBe('redis.set');
  });

  it('flags redis.set(key, auth_token) in JavaScript', () => {
    const ctx = run(
      [call('redis', 'set', [['"k"'], ['auth_token', 'auth_token']])],
      'javascript',
    );
    expect(ctx.findings).toHaveLength(1);
  });

  it('does not flag redis.set when the credential is the key, not the value', () => {
    // redis.set reads the stored value at position 1; a credential-named key
    // at position 0 is not a stored secret.
    const ctx = run(
      [call('redis', 'set', [['password', 'password'], ['"v"']])],
      'python',
    );
    expect(ctx.findings).toHaveLength(0);
  });

  it('does not flag redis.get(key): nothing is stored', () => {
    // `get` is not one of the storing methods (set / setex / hset).
    const ctx = run(
      [call('redis', 'get', [['"k"'], ['password', 'password']])],
      'python',
    );
    expect(ctx.findings).toHaveLength(0);
  });

  it('does not flag fs.readFile: reading is not storing', () => {
    const ctx = run(
      [call('fs', 'readFile', [['"/tmp/u"'], ['password', 'password']])],
      'javascript',
    );
    expect(ctx.findings).toHaveLength(0);
  });
});
