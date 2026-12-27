/**
 * #1958: a helper that throws its parameter and uses the caught error in a
 * sink lets the parameter reach that sink.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/analyzer.js';

beforeAll(async () => {
  await initAnalyzer();
});

const reports = async (body: string): Promise<boolean> => {
  const r = await analyze(`const express = require('express');
const { exec } = require('child_process');
const { run } = require('./run');
const app = express();
function check(v) {
  if (!v) throw new Error('bad ' + v);
}
function fixed(v) {
  if (!v) throw new Error('bad');
}
function h(cmd) {
  ${body.replaceAll('\n', '\n  ')}
}
app.get('/x', (req, res) => {
  const key = req.query.cmd;
  res.json(h(key));
});
`, 'a.js', 'javascript', {});
  return (r.taint.flows ?? []).some((f) => !f.sanitized && f.sink_type === 'command_injection');
};

describe('#1958: the error caught in a helper', () => {
  it.each([
    ['thrown on one row', "try { throw new Error(cmd); } catch (e) { exec('ls ' + e.message); }"],
    ['thrown over rows', "try {\n  throw new Error(cmd);\n} catch (e) {\n  exec('ls ' + e.message);\n}"],
    ['the value itself', "try { throw cmd; } catch (e) { exec('ls ' + e); }"],
    ['a pattern', "try { throw new Error(cmd); } catch ({ message }) { exec('ls ' + message); }"],
    ['through a local', "try {\n  const err = new Error('no ' + cmd);\n  throw err;\n} catch (e) {\n  const m = e.message;\n  exec('ls ' + m);\n}"],
    ['thrown in an if', "try {\n  if (cmd) { throw new Error(cmd); }\n} catch (e) {\n  exec('ls ' + e.message);\n}"],
    ['thrown again by an inner catch', "try {\n  try { throw new Error(cmd); } catch (a) { throw a; }\n} catch (e) {\n  exec('ls ' + e.message);\n}"],
    ['thrown by a function of the file', "try { check(cmd); } catch (e) { exec('ls ' + e.message); }"],
    ['quoted by JSON.parse', "try { JSON.parse(cmd); } catch (e) { exec('ls ' + e.message); }"],
  ])('reports %s', async (_name, body) => {
    expect(await reports(body)).toBe(true);
  });

  it('reports a sink beside a call on its row that hands the value to another module', async () => {
    expect(await reports("run(cmd); exec('ls ' + cmd);")).toBe(true);
  });

  it.each([
    ['a fixed error', "try {\n  if (cmd === 'x') throw new Error('no');\n} catch (e) {\n  exec('ls ' + e.message);\n}"],
    ['an error thrown outside of the try', "if (cmd === 'x') throw new Error(cmd);\ntry { run('x'); } catch (e) { exec('ls ' + e.message); }"],
    ['an error thrown in the catch', "try { run('x'); } catch (e) {\n  exec('ls ' + e.message);\n  throw new Error(cmd);\n}"],
    ['a call of another module', "try { run(cmd); } catch (e) { exec('ls ' + e.message); }"],
    ['a number thrown', "try { throw new Error(Number(cmd)); } catch (e) { exec('ls ' + e.message); }"],
    ['a number made before', "const n = parseInt(cmd, 10);\ntry { throw new Error('no ' + n); } catch (e) { exec('ls ' + e.message); }"],
    ['a length', "try { throw new Error('bad ' + cmd.length); } catch (e) { exec('ls ' + e.message); }"],
    ['a listed value', "const v = ['a', 'b'].includes(cmd) ? cmd : 'a';\ntry { throw new Error(v); } catch (e) { exec('ls ' + e.message); }"],
    ['an entry of a table', "const v = { a: 'ls' }[cmd] || 'ls';\ntry { throw new Error(v); } catch (e) { exec('ls ' + e.message); }"],
    ['an error that an inner catch keeps', "try {\n  try { throw new Error(cmd); } catch (a) { }\n} catch (e) {\n  exec('ls ' + e.message);\n}"],
    ['a function that throws a fixed text', "try { fixed(cmd); } catch (e) { exec('ls ' + e.message); }"],
    ['the code of the error', "try { throw new Error(cmd); } catch (e) { exec('ls ' + e.code); }"],
    ['a number beside a call', "const n = Number(cmd); exec('ls ' + n);"],
    ['a number', "const n = Number(cmd);\nexec('ls ' + n);"],
    ['a try that only compares the value', "try {\n  if (cmd.startsWith('x')) run('x');\n} catch (e) {\n  exec('ls ' + e.message);\n}"],
  ])('is quiet about %s', async (_name, body) => {
    expect(await reports(body)).toBe(false);
  });
});
