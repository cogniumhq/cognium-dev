/** Python: a word inside a literal format is text, also when a variable from the request has its name. */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const lines = async (...body: string[]): Promise<number[]> => {
  const code = ['import logging', 'from flask import request', 'logger = logging.getLogger(__name__)', 'def view(user):', '    document = request.args.get("document")', ...body.map(b => '    ' + b)].join('\n');
  return ((await analyze(code, 'view.py', 'python')).findings ?? []).filter(f => f.rule_id === 'format_string').map(f => f.line - 5);
};

describe('Python format_string: literal formats', () => {
  it.each([
    ['of a log call', ['logger.warning("cannot read document %s: %s", document, user)']],
    ['of a log call over several rows', ['logger.exception(', '    "backend rejected the request for "', '    "document %s: %s",', '    document,', '    user,', ')']],
    ['with names', ['message = (', '    "no access to document %(id)s"', '    % {"id": document}', ')']],
    ['in a translation', ['message = _("no access to document %s") % (document,)']],
    ['in a dict', ['message = {"ids": "no access to document %s" % user}']],
    ['with format', ['message = "see document.format(x) {}".format(document)']],
    ['in a comment', ['x = 1  # document % (a, b)']],
  ])('is none: %s', async (_name, body) => {
    expect(await lines(...body)).toEqual([]);
  });

  it.each([
    ['the value is the format', ['message = document % (user,)']],
    ['the value is the format, over two rows', ['message = (', '    document % (user,)', ')']],
    ['the value is formatted', ['message = document.format(user)']],
    ['the value is the format behind a literal', ['message = "document %s" % (document % user)']],
    ['the value is the format in an f-string', ['message = f"seen: {document % user}"']],
    ['the value is formatted in an f-string', ['message = f"seen: {document.format(user)}"']],
  ])('stays reported: %s', async (_name, body) => {
    expect((await lines(...body)).length).toBeGreaterThan(0);
  });
});
