/** Bash: `/tmp` has to be the shared directory, a removed file is not created, and a request to the machine itself crosses no network. */
import { beforeAll, describe, expect, it } from 'vitest';
import { analyze, initAnalyzer } from '../../../src/analyzer.js';

beforeAll(async () => { await initAnalyzer(); });

const has = async (row: string, rule: string): Promise<boolean> =>
  ((await analyze(`#!/bin/bash\n${row}\n`, 'job.sh', 'bash')).findings ?? []).some(f => f.rule_id === rule);

describe('Bash predictable-temp-file', () => {
  it.each([
    'mkdir -p ../tmp/src', './tmp/run.sh > log', 'mv a ../../tmp/src/', 'cp a "$HOME/tmp/x"', 'cp a "$ROOT"/tmp/x', 'cp a ${ROOT}/tmp/x', 'cp a ~/tmp/x', 'cp a build/tmp/x',
    'rm -rf /tmp/*', 'rm -rf /tmp/build /var/tmp/*', 'sudo rm -f /tmp/app.sock', 'if true; then rm /tmp/x; fi', "trap 'rm -f /tmp/lock' EXIT",
  ])('is none: %s', async row => {
    expect(await has(row, 'predictable-temp-file')).toBe(false);
  });

  it.each([
    'echo x > /tmp/app.log', 'echo x >/tmp/app.log', 'cp a "/tmp/x"', "cp a '/tmp/x'", 'out="/var/tmp/app/"', 'curl -o/tmp/x https://example.com/x', 'curl -o "/tmp/x" https://example.com/x',
    'rm -rf /tmp/build && mkdir /tmp/build', 'rm -v x > /tmp/app.log', 'cp ../tmp/a /tmp/a', 'cp "$A" "/tmp/x"', 'tool --out=/tmp/x', 'tool file:///tmp/x', 'confirm /tmp/x',
  ])('stays reported: %s', async row => {
    expect(await has(row, 'predictable-temp-file')).toBe(true);
  });
});

describe('Bash cleartext-transmission', () => {
  it.each([
    'curl -s http://localhost/', 'curl -s "http://localhost:8080/healthz"', 'curl -s http://127.0.0.1:$PORT/health', 'wget -q http://[::1]:8080', 'curl http://169.254.169.254/latest/meta-data/',
  ])('is none: %s', async row => {
    expect(await has(row, 'cleartext-transmission')).toBe(false);
  });

  it.each([
    'curl http://example.com/x', 'curl http://localhost.example.com/x', 'curl http://localhost@example.com/x', 'curl http://127.0.0.1:80@example.com/x', 'curl http://$HOST/x',
    'curl -x http://localhost:3128 http://example.com/x', 'curl http://localhost$SUFFIX/x', 'curl http://169.254.1.1/x',
  ])('stays reported: %s', async row => {
    expect(await has(row, 'cleartext-transmission')).toBe(true);
  });
});
