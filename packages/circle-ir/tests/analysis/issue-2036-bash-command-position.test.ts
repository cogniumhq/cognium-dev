import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../src/index.js';

beforeAll(async () => {
  await initAnalyzer();
});

const commandInjectionMethods = async (source: string) => {
  const r = await analyze(source, 'job.sh', 'bash');
  return r.taint.sinks.filter(s => s.type === 'command_injection').map(s => s.method);
};

describe('issue #2036 — tainted command word (not only argv)', () => {
  it('reports when a tainted positional is the command name', async () => {
    const script = `#!/bin/bash
x="$1"
"$x" --version
`;
    const methods = await commandInjectionMethods(script);
    expect(methods).toContain('"$x"');
  });

  it('reports when $1 from io_input is invoked as the command', async () => {
    const script = `#!/bin/bash
"$1" --version
`;
    const methods = await commandInjectionMethods(script);
    expect(methods).toContain('"$1"');
  });

  it('does not report when the command variable is a fixed literal', async () => {
    const script = `#!/bin/bash
tool=git
"$tool" --version
`;
    const methods = await commandInjectionMethods(script);
    expect(methods).not.toContain('"$tool"');
  });

  it('still reports exec with tainted argv (existing path)', async () => {
    const script = `#!/bin/bash
exec "$1"
`;
    const methods = await commandInjectionMethods(script);
    expect(methods).toContain('exec');
  });

  it('reports braced expansion in the command word ("${x}")', async () => {
    const script = `#!/bin/bash
x="$1"
"\${x}" y
`;
    const methods = await commandInjectionMethods(script);
    expect(methods).toContain('"\${x}"');
  });

  it('reports shift then invoke via stored positional as command name', async () => {
    const script = `#!/bin/bash
cmd="$1"
shift
"$cmd" "$@"
`;
    const methods = await commandInjectionMethods(script);
    expect(methods).toContain('"$cmd"');
  });

  it('stays quiet for exec forwarding "$@"', async () => {
    const script = `#!/bin/bash
exec "$@"
`;
    const methods = await commandInjectionMethods(script);
    expect(methods).not.toContain('exec');
  });

  it('stays quiet when "$@" is the sole command (argument forwarding)', async () => {
    const script = `#!/bin/bash
"$@"
`;
    const methods = await commandInjectionMethods(script);
    expect(methods).not.toContain('"$@"');
  });

  it('does not treat a backslash-escaped dollar as expansion', async () => {
    const script = `#!/bin/bash
"\\$1" --version
`;
    const methods = await commandInjectionMethods(script);
    expect(methods).not.toContain('"\\$1"');
  });
});