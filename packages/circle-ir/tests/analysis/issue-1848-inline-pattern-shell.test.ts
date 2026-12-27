/**
 * cognium-dev#1848 — a JS/TS value checked only against a pattern written
 * inline (`if (!/^[\w-]+$/.test(name)) return;`) gives command sinks the same
 * answer as a pattern with a name (`const re = …; if (!re.test(name))`, #1843 /
 * #1849): a pattern lets the name of any program through, so a shell that runs
 * it, or a list that a shell joins after `;` or `|`, keeps `command_injection`.
 * A value of safe characters is dangerous only where it is the program: the
 * first word, after `sh -c`, `env` or `sudo -u app`, after a separator or a
 * keyword under a shell, or in a command that `find -exec`, `ssh host`,
 * `docker exec` or `npm run` runs. As an argument it stays quiet (#1894
 * review), and so does a separator inside quotes (#1910).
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

  // #1894 review, round 4: after an inline check the value is still the
  // program after a wrapper option that takes a value, after a shell keyword
  // or group, and in a command that a program runs from a later word.
  const inlineStillProgram: Array<[string, string]> = [
    ['after sudo -u', "exec('sudo -u app ' + name);"],
    ['after sudo -g', "exec('sudo -g staff ' + name);"],
    ['after nice -n 5', "exec('nice -n 5 ' + name);"],
    ['after timeout -s KILL 5', "exec('timeout -s KILL 5 ' + name);"],
    ['after env -u X', "exec('env -u X ' + name);"],
    ['after ionice -c 2', "exec('ionice -c 2 ' + name);"],
    ['after chroot and its directory', "exec('chroot /srv/jail ' + name);"],
    ['after xargs -I {}', "exec('ls | xargs -I {} ' + name + ' {}');"],
    ['after parallel', "exec('parallel ' + name + ' ::: a b');"],
    ['after if … then', "exec('if true; then ' + name + '; fi');"],
    ['after do', "exec('for f in a b; do ' + name + '; done');"],
    ['after else', "exec('if false; then ls; else ' + name + '; fi');"],
    ['after elif', "exec('if false; then ls; elif ' + name + '; then ls; fi');"],
    ['after while', "exec('while ' + name + '; do sleep 1; done');"],
    ['in a group', "exec('{ ' + name + '; }');"],
    ['after !', "exec('! ' + name);"],
    ['in a subshell', "exec('( ' + name + ' )');"],
    ['after an escaped newline', "exec('echo hi\\n' + name);"],
    ['after find -exec', "exec('find . -name x -exec ' + name + ' {} \\\\;');"],
    ['after find -execdir', "exec('find . -execdir ' + name + ' {} +');"],
    ['after find -ok', "exec('find . -ok ' + name + ' {} \\\\;');"],
    ['after ssh host', "exec('ssh host ' + name);"],
    ['after ssh with options and a host', "exec('ssh -p 22 -t host ' + name);"],
    ['after watch -n1', "exec('watch -n1 ' + name);"],
    ['after docker exec and a container', "exec('docker exec app ' + name);"],
    ['after docker run and an image', "exec('docker run --rm alpine ' + name);"],
    ['after kubectl exec and --', "exec('kubectl exec pod -- ' + name);"],
    ['as the code of node -e', "exec('node -e ' + name);"],
    ['after docker exec with options and a container', "exec('docker exec -it web ' + name);"],
    ['after a directory of programs', "exec('/usr/bin/' + name);"],
    ['after eval', "exec('eval ' + name);"],
    ['after source', "exec('source ' + name);"],
    ['after npx', "exec('npx ' + name);"],
    ['in $( ) inside double quotes', "exec('echo \"$(' + name + ')\"');"],
    ['in backticks inside double quotes', "exec('echo \"`' + name + '`\"');"],
    // #1894 review, round 6: still the program next to the forms that became quiet.
    ['after command', "exec('command ' + name);"],
    ['after command -p', "exec('command -p ' + name);"],
    ['after a closed $( ) and ;', "exec('echo \"$(date)\"; ' + name);"],
    ['after xargs -n1', "exec('ls | xargs -n1 ' + name);"],
    ['in $( ) inside arithmetic', "exec('echo $(( $(' + name + ') + 1 ))');"],
    ['in $( ) left open', "exec('echo $(' + name);"],
  ];
  for (const [label, sink] of inlineStillProgram) {
    it(`reported, inline and named, a value of letters and digits that can still be the program: ${label}`, async () => {
      const inline = await analyze(handler(SAFE_INLINE, sink), 'h.js', 'javascript');
      const named = await analyze(handler(SAFE_NAMED, sink), 'h.js', 'javascript');
      expect(commandFlows(inline).length).toBeGreaterThan(0);
      expect(commandFlows(named).length).toBeGreaterThan(0);
    });
  }

  // An argument stays quiet after an inline check, as on main, and so does a
  // separator inside quotes (#1910).
  const inlineArgument: Array<[string, string]> = [
    ['ls', "exec('ls ' + name);"],
    ['grep x', "exec('grep x ' + name);"],
    ['ping -c 1', "exec('ping -c 1 ' + name);"],
    ['ssh to the value as the host', "exec('ssh ' + name);"],
    ['ssh -p 22 to the value as the host', "exec('ssh -p 22 ' + name);"],
    ['sudo git log', "exec('sudo git log ' + name);"],
    ['timeout 5 git log', "exec('timeout 5 git log ' + name);"],
    ['find -name', "exec('find . -name ' + name);"],
    ['node with a script', "exec('node app.js ' + name);"],
    ['docker inspect', "exec('docker inspect ' + name);"],
    ['& inside double quotes', "exec('curl \"http://h/x?a=1&id=' + name + '\"');"],
    ['( inside double quotes', "exec('git commit -m \"release (' + name + ')\"');"],
    ['| inside double quotes', "exec('grep -E \"a|' + name + '\" f.txt');"],
    ['; inside single quotes', "exec(\"grep 'a;b' \" + name);"],
    // #1894 review, round 5: the value of a variable, an operand or option
    // value of a wrapper with a program after it, a container or pod name,
    // make and npm arguments, and `$(` inside single quotes.
    ['NODE_ENV= before npm run', "exec('NODE_ENV=' + name + ' npm run build');"],
    ['PORT= before node', "exec('PORT=' + name + ' node server.js');"],
    ['env FOO=', "exec('env FOO=' + name + ' ls');"],
    ['LANG=', "exec('LANG=' + name + ' ls');"],
    ['a template with a variable', 'exec(`NODE_ENV=${name} npm run build`);'],
    ['sudo -u and a program', "exec('sudo -u ' + name + ' ls');"],
    ['timeout and a program', "exec('timeout ' + name + ' ls');"],
    ['nice -n and a program', "exec('nice -n ' + name + ' ls');"],
    ['xargs -n and a program', "exec('ls | xargs -n ' + name + ' ls');"],
    ['chroot and a program', "exec('chroot ' + name + ' ls');"],
    ['the container of docker exec', "exec('docker exec ' + name + ' ls');"],
    ['the pod of kubectl exec', "exec('kubectl exec ' + name + ' -- ls');"],
    ['an argument of npm run', "exec('npm run build -- --env ' + name);"],
    ['make -C', "exec('make -C ' + name);"],
    ['make TARGET=', "exec('make TARGET=' + name);"],
    ['$( inside single quotes', 'exec("echo \'$(" + name + ")\'");'],
    // The value only picks among the project's own scripts, targets and images.
    ['an npm script', "exec('npm run ' + name);"],
    ['a make target', "exec('make ' + name);"],
    ['the image of docker run', "exec('docker run ' + name);"],
    ['the script of node', "exec('node ' + name);"],
    ['the script of python3', "exec('python3 ' + name + '.py');"],
    ['the script of bash', "exec('bash scripts/' + name + '.sh');"],
    ['execFile of node', "execFile('node', [name]);"],
    ['a file in this directory', "exec('./' + name);"],
    ['a script in a folder', "exec('scripts/' + name + '.sh');"],
    // #1894 review, round 6: `command -v` only looks a name up; the text after
    // a closed substitution goes on with the command around it; arithmetic
    // runs nothing; `-n1` holds its own value, so the next word is the program.
    ['command -v', "exec('command -v ' + name);"],
    ['command -V', "exec('command -V ' + name);"],
    ['command -v and a group', "exec('command -v ' + name + ' 2>/dev/null && { echo >&1 ' + name + '; exit 0; }');"],
    ['spawn of command -v', "spawn('command', ['-v', name], { shell: true });"],
    ['after $( ) in double quotes', "exec('echo \"$(date) ' + name + '\"');"],
    ['after backticks', "exec('echo `date` ' + name);"],
    ['after $( ) at the start', "exec('$(which ls) ' + name);"],
    ['in arithmetic', "exec('echo $((' + name + ' + 1))');"],
    ['after xargs -n1 echo', "exec('cat list | xargs -n1 echo ' + name);"],
    ['after watch -n1 ls', "exec('watch -n1 ls ' + name);"],
  ];
  for (const [label, sink] of inlineArgument) {
    it(`a value of letters and digits as an argument stays quiet inline: ${label}`, async () => {
      const r = await analyze(handler(SAFE_INLINE, sink), 'h.js', 'javascript');
      expect(commandFlows(r)).toHaveLength(0);
    });
  }

  // #1910: in the named form the word after an option is its value, not an
  // argument of the listed subcommand, so it keeps main's answer.
  const namedOptionValue: Array<[string, string]> = [
    ['git log --output', "exec('git log --output ' + name);"],
    ['systemctl status -H', "exec('systemctl status -H ' + name);"],
    ['docker inspect -f', "exec('docker inspect -f ' + name + ' x');"],
    ['npm view --registry', "exec('npm view lodash --registry ' + name);"],
  ];
  for (const [label, sink] of namedOptionValue) {
    it(`reported in the named form, the value of an option: ${label}`, async () => {
      const r = await analyze(handler(SAFE_NAMED, sink), 'h.js', 'javascript');
      expect(commandFlows(r).length).toBeGreaterThan(0);
    });
  }

  it('the named form still clears a listed subcommand after --', async () => {
    const r = await analyze(handler(SAFE_NAMED, "exec('git log -- ' + name);"), 'h.js', 'javascript');
    expect(commandFlows(r)).toHaveLength(0);
  });

  // #1910: a pattern with a long count still lets a leading "-" through when
  // its first character class has one; the named form then keeps main's answer.
  const dashedCounts: Array<[string, string, boolean]> = [
    ['[\\w-]{4,}', '/^[\\w-]{4,}$/', true],
    ['[0-9a-f-]{36}', '/^[0-9a-f-]{36}$/', true],
    ['[\\w.-]{5,12}', '/^[\\w.-]{5,12}$/', true],
    ['an optional first class with a "-"', '/^[-a-z]?[a-z0-9]{8,}$/', true],
    ['[a-z0-9]{4,}', '/^[a-z0-9]{4,}$/', false],
    ['[a-z][a-z0-9-]{3,}', '/^[a-z][a-z0-9-]{3,}$/', false],
  ];
  for (const [label, pattern, dashed] of dashedCounts) {
    it(`named form, ${label}: ${dashed ? 'reported, a leading "-" gets through' : 'quiet, no leading "-"'}`, async () => {
      const check = `  const re = ${pattern}; if (!re.test(name)) return res.status(400).end();`;
      const r = await analyze(handler(check, "exec('git log ' + name);"), 'h.js', 'javascript');
      if (dashed) expect(commandFlows(r).length).toBeGreaterThan(0);
      else expect(commandFlows(r)).toHaveLength(0);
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
