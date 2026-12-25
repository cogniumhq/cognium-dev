import { describe, it, expect, beforeAll } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

/** Methods that are sinks in a Java library and ordinary names everywhere else. */
describe('names of Java library methods in other languages', () => {
  beforeAll(async () => { await initAnalyzer(); });

  const sinks = async (code: string, file: string, language: 'javascript' | 'python' | 'java'): Promise<string[]> =>
    (await analyze(code, file, language)).taint.sinks
      .filter((s) => ['xss', 'code_injection', 'path_traversal'].includes(s.type))
      .map((s) => `${s.type} ${s.method}`);

  const js = (body: string): string => `const express = require('express');
const app = express();
app.post('/f', (req, res) => {
  const value = req.body.value;
  ${body}
  res.json({ ok: true });
});
`;

  it.each([
    ['a schedule check', 'if (!cron.validate(value)) return res.sendStatus(400);'],
    ['a schema check', 'if (!schema.validator.isValid(value)) return res.sendStatus(400);'],
    ['a message topic', 'admin.createTopic(value);'],
    ['a click handler', 'menu.handleLink(value);'],
  ])('JavaScript: %s', async (_what, body) => {
    expect(await sinks(js(body), 'app.js', 'javascript')).toEqual([]);
  });

  it('Python: a form check', async () => {
    const code = 'from flask import request\n\ndef save(field, form):\n    name = request.form.get("name")\n    if name in request.form and not field.validate(name):\n        return None\n';
    expect(await sinks(code, 'app.py', 'python')).toEqual([]);
  });

  it('Java keeps them', async () => {
    const code = 'class A { void f(javax.servlet.http.HttpServletRequest request, Validator v) { String s = request.getParameter("s"); v.validate(s); } }';
    expect(await sinks(code, 'A.java', 'java')).toContain('xss validate');
  });
});
