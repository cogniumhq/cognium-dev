/** A call resolves to a method of its own language, not to one that only shares the name. */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyzeProject, initAnalyzer } from '../../src/index.js';
import type { SupportedLanguage } from '../../src/index.js';

beforeAll(async () => { await initAnalyzer(); });

const script = `function redraw(el) {
  const state = el.settings('chart');
  document.getElementById('box').innerHTML = state;
}
`;
const paths = async (files: Array<[string, SupportedLanguage, string]>): Promise<string[]> =>
  (await analyzeProject(files.map(([filePath, language, code]) => ({ filePath, language, code })))).taint_paths
    .map((p) => `${p.source.file} -> ${p.sink.file}`);

describe('calls between files', () => {
  it('does not take a Python method for the target of a call in a page script', async () => {
    const store = 'import os\n\nclass Store:\n    def settings(self):\n        url = os.getenv("BASE_URL")\n        return url\n';
    expect(await paths([['app/store.py', 'python', store], ['static/chart.js', 'javascript', script]])).toEqual([]);
  });

  it('still follows a call from JavaScript into TypeScript', async () => {
    const store = 'export class Store {\n  settings(name: string) {\n    const v = location.hash.slice(1);\n    return v;\n  }\n}\n';
    expect(await paths([['static/store.ts', 'typescript', store], ['static/chart.js', 'javascript', script]]))
      .toContain('static/store.ts -> static/chart.js');
  });

  const admin = (from: string): string =>
    `from ${from} import draw\n\ndef page(request):\n    q = request.GET.get('q')\n    return draw(request, q)\n`;
  const widget = `from django.utils.safestring import mark_safe\n\nclass Box:\n    def draw(self, name, value):\n        return mark_safe('<b>' + value + '</b>')\n`;

  it('does not take a method for the target of a function imported from a library', async () => {
    expect(await paths([['shop/admin.py', 'python', admin('somelib.shortcuts')], ['shop/widgets.py', 'python', widget]])).toEqual([]);
  });

  it('still looks for a function imported from the project itself', async () => {
    expect(await paths([['shop/admin.py', 'python', admin('shop.shortcuts')], ['shop/widgets.py', 'python', widget]]))
      .toContain('shop/admin.py -> shop/widgets.py');
  });
});
