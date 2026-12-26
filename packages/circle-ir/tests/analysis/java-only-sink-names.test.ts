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

  // Each call is a sink of the type in Java.
  const calls: Array<[call: string, sink: string]> = [
    ['cron.validate(value)', 'xss validate'],
    ['validator.isValid(value)', 'code_injection isValid'],
    ['validator.isValid(value)', 'xss isValid'],
    ['filter.isValid(value)', 'path_traversal isValid'],
    ['admin.createTopic(value)', 'path_traversal createTopic'],
    ['loader.resolveURI(value)', 'path_traversal resolveURI'],
    ['builder.forFile(value)', 'path_traversal forFile'],
    ['menu.handleLink(value)', 'xss handleLink'],
    ['menu.handleDiv(value)', 'xss handleDiv'],
    ['menu.handleImage(value)', 'xss handleImage'],
    ['menu.handleHyperlinks(value)', 'xss handleHyperlinks'],
    ['property.evaluateAttributeExpressions(value)', 'code_injection evaluateAttributeExpressions'],
  ];

  it.each(calls)('JavaScript: %s is no %s', async (call) => {
    expect(await sinks(js(`${call};`), 'app.js', 'javascript')).toEqual([]);
  });

  it.each(calls)('Java: %s is %s', async (call, sink) => {
    const code = `class A { void f(javax.servlet.http.HttpServletRequest request) throws Exception { String value = request.getParameter("s"); ${call}; } }`;
    expect(await sinks(code, 'A.java', 'java')).toContain(sink);
  });

  it('Python: a form check', async () => {
    const code = 'from flask import request\n\ndef save(field, form):\n    name = request.form.get("name")\n    if name in request.form and not field.validate(name):\n        return None\n';
    expect(await sinks(code, 'app.py', 'python')).toEqual([]);
  });

  it('JavaScript: ResourceValidationUtils.validate is not path_traversal', async () => {
    expect(await sinks(js('resourceValidationUtils.validate(value);'), 'app.js', 'javascript')).toEqual([]);
  });

  it('Python: ResourceValidationUtils.validate is not path_traversal', async () => {
    const code = 'from flask import request\n\nname = request.form.get("name")\nresourceValidationUtils.validate(name)\n';
    expect(await sinks(code, 'app.py', 'python')).toEqual([]);
  });

  it('Java: ResourceValidationUtils.validate is path_traversal', async () => {
    const code = 'class A { void f(javax.servlet.http.HttpServletRequest request) throws Exception { String value = request.getParameter("s"); ResourceValidationUtils.validate(value); } }';
    expect(await sinks(code, 'A.java', 'java')).toContain('path_traversal validate');
  });
});
