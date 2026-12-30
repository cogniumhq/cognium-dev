/** Go html/template: a value given one of the package's trusted types is written into the page as it is. */
import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

const handler = (body: string, pkg = 'html/template') => `package web

import (
	"fmt"
	"net/http"
	"${pkg}"
	"github.com/microcosm-cc/bluemonday"
)

func show(w http.ResponseWriter, r *http.Request) {
	q := r.FormValue("q")
	${body}
}
`;
async function xss(code: string): Promise<boolean> {
  const ir = await analyze(code, 'show.go', 'go');
  return (ir.taint.flows ?? []).some(f => f.sink_type === 'xss');
}

beforeAll(async () => {
  await initAnalyzer();
});

describe('html/template trusted types', () => {
  it.each([
    'data["term"] = template.HTML(fmt.Sprintf("<b>%s</b>", q))',
    'x := template.HTML(r.FormValue("q"))\n\tuse(x)',
    'use(template.JS("var q = \'" + q + "\'"))',
    'use(template.URL(q))',
  ])('reports %s', async body => {
    expect(await xss(handler(body))).toBe(true);
  });

  it.each([
    'use(template.HTML("<b>" + template.HTMLEscapeString(q) + "</b>"))',
    'safe := bluemonday.UGCPolicy().Sanitize(q)\n\tuse(template.HTML(safe))',
    'n := len(q)\n\tuse(template.HTML(fmt.Sprintf("<b>%d</b>", n)))',
    'use(template.HTML("<b>fixed</b>"), q)',
    'use(template.HTMLEscapeString(q))',
  ])('is quiet for %s', async body => {
    expect(await xss(handler(body))).toBe(false);
  });

  it('is quiet for a package of another library with the same name', async () => {
    expect(await xss(handler('use(template.HTML(q))', 'example.com/ui/template'))).toBe(false);
  });
});
