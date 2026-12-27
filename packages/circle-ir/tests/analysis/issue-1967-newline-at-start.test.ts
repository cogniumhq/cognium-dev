/**
 * #1967: counting the rows above a prototype pollution finding never ended in a
 * file whose first character is a newline.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => {
  await initAnalyzer();
});

const SETTER = ['function set(o, path, value) {', '  var parts = path.split(".");', '  for (var i = 0; i < parts.length - 1; i++) {',
  '    o[parts[i]] = o[parts[i]] || {};', '    o = o[parts[i]];', '  }', '  o[parts[i]] = value;', '}', ''];

const rowsOf = async (code: string): Promise<number[]> => {
  const { findings } = await analyze(code, 'x.js', 'javascript', {});
  return (findings ?? []).filter((f) => f.cwe === 'CWE-1321').map((f) => f.line);
};

describe('#1967: a file that starts with a newline', () => {
  it.each([
    ['no empty row', '', 0],
    ['a newline', '\n', 1],
    ['a Windows newline', '\r\n', 1],
    ['three newlines', '\n\n\n', 3],
  ])('is read to the end and gives the right row: %s', async (_name, start, rows) => {
    const plain = await rowsOf(SETTER.join('\n'));
    expect(plain).toHaveLength(1);
    const eol = start.startsWith('\r') ? '\r\n' : '\n';
    expect(await rowsOf(start + SETTER.join(eol))).toEqual(plain.map((row) => row + rows));
  });
});
