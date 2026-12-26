/**
 * cognium-dev#1848 — a JS/TS value checked only against a pattern written
 * inline (`if (!/^[\w-]+$/.test(name)) return;`) gives command sinks the same
 * answer as a pattern with a name (`const re = …; if (!re.test(name))`, #1843 /
 * #1849): a pattern lets the name of any program through, so a shell that runs
 * it, or a list that a shell joins after `;` or `|`, keeps `command_injection`.
 * A value of safe characters is dangerous only where it is the program: the
 * first word, after `sh -c` or `env`, or after a separator under a shell. As
 * an argument it stays quiet, whatever the program (#1894 review).
 */

import { describe, it, beforeAll, expect } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

const INLINE = '  if (!/^[\\w-]+$/.test(name)) return;';
const NAMED = '  const re = /^[\\w-]+$/;\n  if (!re.test(name)) return;';

const handler = (check: string, sink: string): string => `const express = require('express');
const { spawn, exec, execFile } = require('child_process');
const z = require('zod');
const app = express();
app.get('/x/:name', (req, res) => {
  const name = req.params.name;
${check}
  ${sink}
  res.end();
});
`;

type Result = Awaited<ReturnType<typeof analyze>>;
const commandFlows = (r: Result) => (r.taint.flows ?? []).filter(f => f.sink_type === 'command_injection');

describe('cognium-dev #1848 an inline pattern check and a named one agree on command sinks', () => {
  beforeAll(async () => {
    await initAnalyzer();
  });

  const reported: Array<[string, string]> = [
    ['spawn with a shell and ";" before the value', 'spawn("ls", [";", name], { shell: true });'],
    ['spawn with a shell and "|" joined to the value', 'spawn("ls", ["|" + name], { shell: true });'],
    ['spawn with the value as the shell', 'spawn("ls", [name], { shell: name });'],
    ['spawn("sh", ["-c", name])', 'spawn("sh", ["-c", name]);'],
    ['exec("sh -c " + name)', 'exec("sh -c " + name);'],
    ['the value as the program, with a shell', 'spawn(name, [], { shell: true });'],
    ['exec(`env ${name}`)', 'exec(`env ${name}`);'],
  ];
  for (const [name, sink] of reported) {
    it(`reported, inline and named: ${name}`, async () => {
      const inline = await analyze(handler(INLINE, sink), 'h.js', 'javascript');
      const named = await analyze(handler(NAMED, sink), 'h.js', 'javascript');
      expect(commandFlows(inline).length).toBeGreaterThan(0);
      expect(commandFlows(named).length).toBeGreaterThan(0);
    });
  }

  const quiet: Array<[string, string]> = [
    ['spawn("ls", [name])', 'spawn("ls", [name]);'],
    ['exec("ls " + name)', 'exec("ls " + name);'],
    ['exec(`ls ${name}`)', 'exec(`ls ${name}`);'],
    ['spawn with { shell: false }', 'spawn("ls", [name], { shell: false });'],
    ['execFile("ls", [name])', 'execFile("ls", [name]);'],
  ];
  for (const [name, sink] of quiet) {
    it(`quiet, inline and named: ${name}`, async () => {
      const inline = await analyze(handler(INLINE, sink), 'h.js', 'javascript');
      const named = await analyze(handler(NAMED, sink), 'h.js', 'javascript');
      expect(commandFlows(inline)).toHaveLength(0);
      expect(commandFlows(named)).toHaveLength(0);
    });
  }

  it('exec with { shell: "/bin/bash" }: quiet, inline and named (#1858)', async () => {
    const sink = 'exec("ls " + name, { shell: "/bin/bash" });';
    const inline = await analyze(handler(INLINE, sink), 'h.js', 'javascript');
    const named = await analyze(handler(NAMED, sink), 'h.js', 'javascript');
    expect(commandFlows(inline)).toHaveLength(0);
    expect(commandFlows(named)).toHaveLength(0);
  });

  it('the throw form of the inline check', async () => {
    const r = await analyze(handler("  if (!/^[\\w-]+$/.test(name)) throw new Error('bad');", 'exec("sh -c " + name);'), 'h.js', 'javascript');
    expect(commandFlows(r).length).toBeGreaterThan(0);
  });

  it('the block form of the inline check', async () => {
    const check = '  if (!/^[\\w-]+$/.test(name)) {\n    res.status(400).end();\n    return;\n  }';
    const r = await analyze(handler(check, 'spawn("ls", [";", name], { shell: true });'), 'h.js', 'javascript');
    expect(commandFlows(r).length).toBeGreaterThan(0);
  });

  it('a zod pattern check before a shell list', async () => {
    const check = '  const p = z.string().regex(/^[\\w-]+$/).safeParse(name);\n  if (!p.success) return;';
    const r = await analyze(handler(check, "spawn('ls', [';', p.data], { shell: true });"), 'h.js', 'javascript');
    expect(commandFlows(r).length).toBeGreaterThan(0);
  });

  it('a pattern of fixed words is a list: the value may be the program', async () => {
    const r = await analyze(handler('  if (!/^(ls|pwd)$/.test(name)) return;', 'spawn(name, [], { shell: true });'), 'h.js', 'javascript');
    expect(commandFlows(r)).toHaveLength(0);
  });

  it('a literal list check: the value may be the program', async () => {
    const r = await analyze(handler("  if (!['ls', 'pwd'].includes(name)) return;", 'spawn(name, [], { shell: true });'), 'h.js', 'javascript');
    expect(commandFlows(r)).toHaveLength(0);
  });

  // #1894 review: a value limited to letters and digits is an argument here,
  // whatever program runs it. The inline form is quiet on all of these, as
  // main is. The named form clears it only in one simple command whose
  // program is known not to run its arguments ('quiet'); elsewhere it keeps
  // main's answer, which reports ('main').
  const SAFE_INLINE = '  if (!/^[a-z0-9]+$/.test(name)) return res.status(400).end();';
  const SAFE_NAMED = '  const re = /^[a-z0-9]+$/; if (!re.test(name)) return res.status(400).end();';
  const argumentOnly: Array<[string, string, 'quiet' | 'main']> = [
    ['exec("git log " + name)', "exec('git log ' + name, () => {});", 'quiet'],
    ['exec("sort -k " + name + " data.txt")', "exec('sort -k ' + name + ' data.txt', () => {});", 'main'],
    ['execSync("npm view " + name)', "require('child_process').execSync('npm view ' + name + ' version');", 'quiet'],
    ['exec("systemctl status " + name)', "exec('systemctl status ' + name);", 'quiet'],
    ['execFile("docker", ["logs", name])', "execFile('docker', ['logs', name], () => {});", 'quiet'],
    ['spawn("ls", [name], { shell: true })', "spawn('ls', [name], { shell: true });", 'quiet'],
    ['spawn with { shell: SH } and SH false', "const SH = false; spawn('git', ['log', name], { shell: SH });", 'quiet'],
    ['spawn with options in a local', "const opts = { cwd: '/tmp' }; spawn('git', ['log', name], opts);", 'quiet'],
    ['exec("tar ... /tmp/" + name + ".tgz")', 'exec(`tar -czf /tmp/${name}.tgz /data/${name}`, () => {});', 'main'],
    ['spawn("sh", ["-c", "git log " + name])', "spawn('sh', ['-c', 'git log ' + name]);", 'main'],
  ];
  for (const [label, sink, named] of argumentOnly) {
    it(`a value of letters and digits as an argument, inline quiet, named ${named}: ${label}`, async () => {
      const inline = await analyze(handler(SAFE_INLINE, sink), 'h.js', 'javascript');
      const byName = await analyze(handler(SAFE_NAMED, sink), 'h.js', 'javascript');
      expect(commandFlows(inline)).toHaveLength(0);
      if (named === 'quiet') expect(commandFlows(byName)).toHaveLength(0);
      else expect(commandFlows(byName).length).toBeGreaterThan(0);
    });
  }

  // #1894 review, round 3: the named form reports these, as main does: the
  // value is still the program, or the program may run it.
  const namedStillProgram: Array<[string, string]> = [
    ['after sudo -u', "exec('sudo -u app ' + name);"],
    ['after find -exec', "exec('find . -name x -exec ' + name + ' {} \\\\;');"],
    ['after an escaped newline', "exec('echo hi\\n' + name);"],
    ['after if … then', "exec('if true; then ' + name + '; fi');"],
    ['after while … do', "exec('while true; do ' + name + '; done');"],
    ['in a group', "exec('{ ' + name + '; }');"],
    ['after !', "exec('! ' + name);"],
    ['after ssh host', "exec('ssh host ' + name);"],
    ['after watch -n1', "exec('watch -n1 ' + name);"],
    ['as a git subcommand that is not listed', "exec('git checkout ' + name);"],
    ['as the value of an option', "exec('git log --format=' + name);"],
  ];
  for (const [label, sink] of namedStillProgram) {
    it(`reported in the named form, as on main: ${label}`, async () => {
      const r = await analyze(handler(SAFE_NAMED, sink), 'h.js', 'javascript');
      expect(commandFlows(r).length).toBeGreaterThan(0);
    });
  }

  const asProgram: Array<[string, string]> = [
    ['spawn("sh", ["-c", name])', "spawn('sh', ['-c', name]);"],
    ['spawn(name, [], { shell: true })', 'spawn(name, [], { shell: true });'],
    ['spawn("ls", [";", name], { shell: true })', "spawn('ls', [';', name], { shell: true });"],
    ['a second command after ";" in exec', "exec('git log; ' + name);"],
    ['a command in $( ) in exec', "exec('echo $(' + name + ')');"],
    ['after env and a variable', "exec('env A=1 ' + name);"],
    ['the program of execFile', 'execFile(name, []);'],
  ];
  for (const [label, sink] of asProgram) {
    it(`reported, inline and named, a value of letters and digits as the program: ${label}`, async () => {
      const inline = await analyze(handler(SAFE_INLINE, sink), 'h.js', 'javascript');
      const named = await analyze(handler(SAFE_NAMED, sink), 'h.js', 'javascript');
      expect(commandFlows(inline).length).toBeGreaterThan(0);
      expect(commandFlows(named).length).toBeGreaterThan(0);
    });
  }

  it('a pattern that lets a leading "-" through: inline as an argument stays quiet, as on main', async () => {
    const r = await analyze(handler(INLINE, "exec('git log ' + name, () => {});"), 'h.js', 'javascript');
    expect(commandFlows(r)).toHaveLength(0);
  });

  it('a pattern that lets a leading "-" through: the named form keeps its answer from main', async () => {
    // `--output=…` is no word of `[\w-]`, but `-` can still start an option, and main reports this.
    const r = await analyze(handler(NAMED, "exec('git log ' + name, () => {});"), 'h.js', 'javascript');
    expect(commandFlows(r).length).toBeGreaterThan(0);
  });

  it('a pattern with a space before a plain program stays quiet (#1332)', async () => {
    const r = await analyze(handler('  if (!/^[a-zA-Z0-9 _-]+$/.test(name)) return;', "exec('echo ' + name);"), 'h.js', 'javascript');
    expect(commandFlows(r)).toHaveLength(0);
  });
});
