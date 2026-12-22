/**
 * The C grammar ships in `wasm/` and `dist/wasm` (#1656).
 *
 * `analyze()` still reports C as unsupported until C analysis lands, so these
 * tests load the shipped wasm directly and parse a small C file.
 */

import { describe, it, expect } from 'vitest';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { disposeTree, extractParseStatus, loadLanguage, parse } from '../../src/core/index.js';

const here = dirname(fileURLToPath(import.meta.url));
const pkgRoot = join(here, '..', '..');
const sourceWasm = join(pkgRoot, 'wasm', 'tree-sitter-c.wasm');
const distWasm = join(pkgRoot, 'dist', 'wasm', 'tree-sitter-c.wasm');

const C_SOURCE = `#include <stdio.h>

int main(int argc, char **argv) {
    puts(argv[0]);
    return 0;
}
`;

function sha256(path: string): string {
  return createHash('sha256').update(readFileSync(path)).digest('hex');
}

describe('tree-sitter-c wasm (#1656)', () => {
  it('ships the C grammar in wasm/ and dist/wasm', () => {
    expect(existsSync(sourceWasm)).toBe(true);
    expect(existsSync(distWasm)).toBe(true);
    expect(sha256(distWasm)).toBe(sha256(sourceWasm));
  });

  it('loads and parses a clean C file', async () => {
    const language = await loadLanguage('c', distWasm);
    expect(language).toBeDefined();

    const tree = await parse(C_SOURCE, 'c');
    try {
      expect(tree.rootNode.type).toBe('translation_unit');
      expect(tree.rootNode.hasError).toBe(false);
      const status = extractParseStatus(tree);
      expect(status.success).toBe(true);
      expect(status.has_errors).toBe(false);
      expect(status.error_count).toBe(0);
      const main = tree.rootNode.descendantsOfType('function_definition')
        .find((node) => node.childForFieldName('declarator')?.text.includes('main'));
      expect(main).toBeDefined();
    } finally {
      disposeTree(tree);
    }
  });
});
