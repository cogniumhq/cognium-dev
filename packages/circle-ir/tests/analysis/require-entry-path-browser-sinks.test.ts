/**
 * A write into a browser page has no route or `main` above it: opening the page
 * is the entry. require-entry-path keeps those `xss` flows in a scan that also
 * holds a server. The other require-entry-path tests cover what it drops.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyzeProject, initAnalyzer } from '../../src/analyzer.js';

const SERVER = `import express from 'express'
const app = express()
function health (req, res) { res.json({ ok: true }) }
app.get('/health', health)
`;
const COMPONENT = `export class SearchComponent {
  constructor (private route: any, private sanitizer: any) {}
  show () {
    const term: string = this.route.snapshot.queryParams.q
    this.label = this.sanitizer.bypassSecurityTrustHtml(term)
  }
}
`;
describe('require-entry-path: browser sinks', () => {
  beforeAll(async () => { await initAnalyzer(); });

  it('keeps an xss flow into a page', async () => {
    const r = await analyzeProject([
      { code: SERVER, filePath: 'server.ts', language: 'typescript' },
      { code: COMPONENT, filePath: 'web/search.component.ts', language: 'typescript' },
    ], { projectProfile: 'application/web' as never });
    const flows = r.files.flatMap((f) => (f.analysis.taint.flows ?? []).map((x) => `${f.file}:${x.sink_type}:${x.sink_line}`));
    expect(flows).toContain('web/search.component.ts:xss:5');
  });
});
