/**
 * cognium-dev#1307 — HTML/Vue inline <script> syntax errors are reported on the
 * file-level parse_status, not only on the outer markup tree.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';

describe('markup script parse_status (#1307 S-htmlvue)', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  it('reports partial when inline <script> has a syntax error (HTML)', async () => {
    const code = [
      '<!DOCTYPE html>',
      '<html><body>',
      '<script>',
      'const broken = ;',
      '</script>',
      '<p>after</p>',
      '</body></html>',
      '',
    ].join('\n');
    const ir = await analyze(code, 'page.html', 'html');
    expect(ir.parse_status?.state).toBe('partial');
    expect(ir.parse_status?.reason).toMatch(/syntax error in <script> block at line 3/);
    expect(ir.parse_status?.success).toBe(false);
  });

  it('reports partial when inline <script> has a syntax error (Vue SFC)', async () => {
    const code = [
      '<template><div>ok</div></template>',
      '<script>',
      'export default { setup() { const x = ; } }',
      '</script>',
      '',
    ].join('\n');
    const ir = await analyze(code, 'App.vue', 'vue');
    expect(ir.parse_status?.state).toBe('partial');
    expect(ir.parse_status?.reason).toMatch(/syntax error in <script> block/);
  });

  it('stays complete for a clean HTML file with valid script', async () => {
    const code = [
      '<html><body>',
      '<script>function ok() { return 1; }</script>',
      '</body></html>',
      '',
    ].join('\n');
    const ir = await analyze(code, 'clean.html', 'html');
    expect(ir.parse_status?.state).toBe('complete');
    expect(ir.parse_status?.reason).toBeUndefined();
  });
});