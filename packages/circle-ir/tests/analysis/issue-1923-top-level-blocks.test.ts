/**
 * cognium-dev#1923 — statements inside a block at the top of a file (`if`,
 * `try`, loops, `switch`, bare braces) are read like those in a function: the
 * data-flow graph left them out, so a value read there had no definition.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

beforeAll(async () => { await initAnalyzer(); });

const HEAD = 'const params = new URLSearchParams(location.search);\nlet next = params.get("next");\nconst el = document.getElementById("out");\n';
const flows = async (code: string, type = 'xss'): Promise<number> =>
  (await analyze(code, 'page.js', 'javascript')).taint.flows.filter((f) => f.sink_type === type).length;

describe('#1923 blocks at the top of a file', () => {
  it.each([
    ['an if', 'if (next) {\n  el.innerHTML = next;\n}'],
    ['an if on one row', 'if (next) el.innerHTML = next;'],
    ['an if about something else', 'if (window.beta) {\n  el.innerHTML = next;\n}'],
    ['an else', 'if (!next) {\n  el.textContent = "";\n} else {\n  el.innerHTML = next;\n}'],
    ['an else if', 'if (!next) {\n  el.textContent = "";\n} else if (window.beta) {\n  el.innerHTML = next;\n}'],
    ['an if in an if', 'if (next) {\n  if (el) {\n    el.innerHTML = next;\n  }\n}'],
    ['a try', 'try {\n  el.innerHTML = next;\n} catch (e) {\n  console.log("x");\n}'],
    ['a catch', 'try {\n  start();\n} catch (e) {\n  el.innerHTML = next;\n}'],
    ['a finally', 'try {\n  start();\n} finally {\n  el.innerHTML = next;\n}'],
    ['a for of', 'for (const id of ["a", "b"]) {\n  document.getElementById(id).innerHTML = next;\n}'],
    ['a for', 'for (let i = 0; i < 2; i++) {\n  el.innerHTML = next;\n}'],
    ['a while', 'while (ready()) {\n  el.innerHTML = next;\n}'],
    ['a switch', 'switch (window.mode) {\n  case "a":\n    el.innerHTML = next;\n    break;\n}'],
    ['bare braces', '{\n  el.innerHTML = next;\n}'],
    ['a local of the block', 'if (next) {\n  const html = "<b>" + next + "</b>";\n  el.innerHTML = html;\n}'],
    ['a name set in the block and written below', 'let html = "";\nif (next) {\n  html += "<b>" + next + "</b>";\n}\nel.innerHTML = html;'],
    ['a name that is set to text below the block', 'if (next) {\n  el.innerHTML = next;\n}\nnext = "x";'],
    ['a name that is only set to text in one branch', 'if (window.beta) {\n  next = "x";\n}\nel.innerHTML = next;'],
  ])('reports a write in %s', async (_what, body) => {
    expect(await flows(HEAD + body)).toBeGreaterThan(0);
  });

  it('reports a command in an if of a Node script', async () => {
    expect(await flows('const { exec } = require("child_process");\nconst name = process.argv[2];\nconst cmd = "ls " + name;\nif (name) {\n  exec(cmd);\n}\n', 'command_injection')).toBeGreaterThan(0);
  });

  it.each([
    ['text', 'if (next) {\n  el.innerHTML = "<b>hello</b>";\n}'],
    ['the value as text', 'if (next) {\n  el.textContent = next;\n}'],
    ['a number', 'if (next) {\n  const n = parseInt(next, 10);\n  el.innerHTML = "<b>" + n + "</b>";\n}'],
    ['a cleaned value', 'if (next) {\n  el.innerHTML = DOMPurify.sanitize(next);\n}'],
    ['a name set to text before the block', 'next = "x";\nif (window.beta) {\n  el.innerHTML = next;\n}'],
    ['a name set to text in the block', 'if (next) {\n  next = "x";\n  el.innerHTML = next;\n}'],
    ['a name set to text in bare braces', '{\n  next = "x";\n}\nel.innerHTML = next;'],
    ['a name of the block', 'if (window.beta) {\n  const next = "x";\n  el.innerHTML = next;\n}'],
    ['a name that gets the value below the block', 'let html = "x";\nif (window.beta) {\n  el.innerHTML = html;\n}\nhtml = next;'],
  ])('is quiet for %s', async (_what, body) => {
    expect(await flows(HEAD + body)).toBe(0);
  });

  it('gives the reads in a block their definitions', async () => {
    const { dfg } = await analyze(`${HEAD}if (next) {\n  el.innerHTML = next;\n}\n`, 'page.js', 'javascript');
    const def = dfg.defs.find((d) => d.variable === 'next')!;
    expect(dfg.uses.filter((u) => u.variable === 'next').map((u) => [u.line, u.def_id])).toEqual([[4, def.id], [5, def.id]]);
  });
});
