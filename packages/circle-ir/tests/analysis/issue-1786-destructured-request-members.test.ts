/**
 * cognium-dev#1786: #1782 made `const { body } = req` a source, but some
 * request members that are sources when read directly were still not sources
 * when destructured: `ctx.headers`, `request.cookies`, `request.files`,
 * `request.path`, `req.hostname`, `req.ip`, `req.protocol` and `req.baseUrl`.
 *
 * Both forms now read one list, `JS_REQUEST_MEMBERS`, whose members and types
 * are those of the property sources in `DEFAULT_SOURCES`.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { initAnalyzer, analyze } from '../../src/analyzer.js';
import { DEFAULT_SOURCES } from '../../src/analysis/config-loader.js';
import { JS_REQUEST_MEMBERS } from '../../src/analysis/passes/language-sources-pass.js';

const HANDLERS: Record<string, (body: string) => string> = {
  req: (body) => `const express = require('express');
const { exec } = require('child_process');
const app = express();
app.post('/r', (req, res) => {
${body}
});
`,
  request: (body) => `const fastify = require('fastify')();
const { exec } = require('child_process');
fastify.post('/r', async (request, reply) => {
${body}
});
`,
  ctx: (body) => `const Router = require('koa-router');
const { exec } = require('child_process');
const router = new Router();
router.post('/r', async (ctx) => {
${body}
});
`,
};

const flowsOf = async (code: string): Promise<string[]> => {
  const ir = await analyze(code, 'r.js', 'javascript');
  return (ir.taint.flows ?? []).map((f) => `${f.sink_type}:${f.source_type}`).sort();
};

beforeAll(async () => {
  await initAnalyzer();
});

/** [object, member, whether the member is an object whose fields are read]. */
const MEMBERS: Array<[string, string, boolean]> = [
  ['ctx', 'headers', true],
  ['request', 'cookies', true],
  ['request', 'files', true],
  ['request', 'path', false],
  ['req', 'hostname', false],
  ['req', 'ip', false],
  ['req', 'protocol', false],
  ['req', 'baseUrl', false],
];

describe('#1786: a destructured request member is the same source as the member read', () => {
  for (const [object, member, isBag] of MEMBERS) {
    const handler = HANDLERS[object]!;
    const read = isBag ? 'v.name' : 'v';
    const direct = handler(`  const v = ${object}.${member};\n  exec('ls ' + ${read});`);
    const forms: Array<[string, string]> = [
      ['plain', `  const { ${member} } = ${object};\n  exec('ls ' + ${isBag ? `${member}.name` : member});`],
      ['renamed', `  const { ${member}: v } = ${object};\n  exec('ls ' + ${read});`],
    ];
    if (isBag) forms.push(['nested', `  const { ${member}: { name } } = ${object};\n  exec('ls ' + name);`]);
    for (const [form, body] of forms) {
      it(`${object}.${member}, ${form}`, async () => {
        const want = await flowsOf(direct);
        expect(want.some((f) => f.startsWith('command_injection:'))).toBe(true);
        expect(await flowsOf(handler(body))).toEqual(want);
      });
    }
  }
});

describe('#1786: names that are not request data stay clean', () => {
  const clean: Array<[string, string]> = [
    ['req', '  const { app, res: r, locals } = req;\n  exec(\'ls \' + app.name + r.name + locals.x);'],
    ['ctx', '  const { body, state } = ctx;\n  exec(\'ls \' + body.name + state.user);'],
    ['request', '  const { log, server } = request;\n  exec(\'ls \' + log.level + server.name);'],
    ['req', '  const { constructor, toString } = req;\n  exec(\'ls \' + constructor.name + toString.name);'],
  ];
  for (const [object, body] of clean) {
    it(`does not report ${body.split('\n')[0]!.trim()}`, async () => {
      expect(await flowsOf(HANDLERS[object]!(body))).toEqual([]);
    });
  }
});

describe('#1786: the shared list agrees with DEFAULT_SOURCES', () => {
  const jsApplies = (s: (typeof DEFAULT_SOURCES)[number]): boolean =>
    !s.languages || s.languages.includes('javascript');

  it('gives every listed member the type of its property source', () => {
    for (const [object, members] of JS_REQUEST_MEMBERS) {
      for (const [member, type] of members) {
        const entry = DEFAULT_SOURCES.find((s) => s.object === object && s.property === member && jsApplies(s));
        expect(entry, `${object}.${member}`).toBeDefined();
        expect(entry!.type, `${object}.${member}`).toBe(type);
      }
    }
  });

  it('lists every property source of `req` and `ctx`', () => {
    for (const s of DEFAULT_SOURCES) {
      if (!s.property || (s.object !== 'req' && s.object !== 'ctx') || !jsApplies(s)) continue;
      expect(JS_REQUEST_MEMBERS.get(s.object)?.get(s.property), `${s.object}.${s.property}`).toBe(s.type);
    }
  });
});
